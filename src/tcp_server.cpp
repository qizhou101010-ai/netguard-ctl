#include "netguard_ctl/tcp_server.hpp"

#include <chrono>
#include <thread>
#include <utility>

namespace netguard_ctl {

TcpServer::TcpServer(EventLoop* base_loop, TcpServerConfig config)
    : base_loop_(base_loop),
      config_(std::move(config)),
      thread_pool_(std::make_unique<EventLoopThreadPool>(base_loop_, config_.sub_loop_options)) {
    config_.watermarks.validate();
    thread_pool_->setThreadNum(config_.io_threads);
    thread_pool_->setCpuPinList(config_.io_cpu_pins);

    if (!config_.reuse_port || config_.io_threads == 0) {
        main_acceptor_ = std::make_unique<Acceptor>(
            base_loop_, config_.listen_ip, config_.port, config_.reuse_port, config_.backlog);
        main_acceptor_->setNewConnectionCallback(
            [this](int sockfd, const std::string& peer_addr) {
                onNewConnection(sockfd, peer_addr);
            });
    }
}

TcpServer::~TcpServer() {
    if (started_.load(std::memory_order_acquire) && !stopped_.load(std::memory_order_acquire)) {
        stop();
    }
}

void TcpServer::start() {
    if (started_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    base_loop_->runInLoopSync([this]() {
        thread_pool_->start(thread_init_cb_);
        if (config_.reuse_port && config_.io_threads > 0) {
            auto loops = thread_pool_->allSubLoops();
            uint16_t chosen_port = config_.port;
            for (EventLoop* lp : loops) {
                lp->runInLoopSync([this, lp, &chosen_port]() {
                    auto acc = std::make_unique<Acceptor>(
                        lp, config_.listen_ip, chosen_port, /*reuse_port=*/true, config_.backlog);
                    if (chosen_port == 0) {
                        chosen_port = acc->boundPort();
                    }
                    acc->setNewConnectionCallback(
                        [this, lp](int sockfd, const std::string& peer_addr) {
                            onNewConnectionOnLoop(lp, sockfd, peer_addr);
                        });
                    acc->listen();
                    reuseport_acceptors_.push_back(std::move(acc));
                });
            }
        } else if (main_acceptor_) {
            main_acceptor_->listen();
        }
    });
}

void TcpServer::stop(std::chrono::milliseconds graceful_drain_timeout) {
    if (!started_.load(std::memory_order_acquire)) {
        return;
    }
    if (stopped_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    // Step 1: Stop accepting new connections (remove listen fd).
    if (main_acceptor_) {
        base_loop_->runInLoopSync([this]() { main_acceptor_->stop(); });
    }
    if (!reuseport_acceptors_.empty()) {
        auto loops = thread_pool_->allSubLoops();
        for (std::size_t i = 0; i < loops.size() && i < reuseport_acceptors_.size(); ++i) {
            loops[i]->runInLoopSync([this, i]() { reuseport_acceptors_[i]->stop(); });
        }
        reuseport_acceptors_.clear();
    }

    // Step 2: Close all active connections on their owning loops.
    auto snapshot_connections = [this]() {
        std::vector<TcpConnectionPtr> list;
        std::lock_guard<std::mutex> lk(conn_mutex_);
        list.reserve(connections_.size());
        for (const auto& kv : connections_) {
            list.push_back(kv.second);
        }
        return list;
    };

    auto conns = snapshot_connections();
    if (graceful_drain_timeout.count() > 0 && !conns.empty()) {
        for (auto& conn : conns) {
            conn->shutdown();
        }
        const auto deadline = std::chrono::steady_clock::now() + graceful_drain_timeout;
        while (active_connections_.load(std::memory_order_acquire) > 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        // Force-close any remaining slow clients past the drain deadline.
        auto remaining = snapshot_connections();
        for (auto& conn : remaining) {
            conn->forceClose();
        }
    } else {
        for (auto& conn : conns) {
            conn->forceClose();
        }
    }

    // Synchronize all loops so queued forceClose() and connectDestroyed() functors run cleanly.
    auto loops = thread_pool_->allSubLoops();
    if (loops.empty()) {
        // R1 mode: run two sync barriers on base_loop_ (1st drains forceClose, 2nd drains connectDestroyed).
        if (!base_loop_->isInLoopThread()) {
            base_loop_->runInLoopSync([]() {});
            base_loop_->runInLoopSync([]() {});
        }
    } else {
        for (EventLoop* lp : loops) {
            lp->runInLoopSync([]() {});
            lp->runInLoopSync([]() {});
        }
    }

    // Step 3 & 4: Quit and join all Sub-Reactor threads.
    thread_pool_->stopAndJoinAll();
}

void TcpServer::onNewConnection(int sockfd, const std::string& peer_addr) {
    base_loop_->assertInLoopThread();
    EventLoop* io_loop = thread_pool_->getNextLoop();
    onNewConnectionOnLoop(io_loop, sockfd, peer_addr);
}

void TcpServer::onNewConnectionOnLoop(EventLoop* io_loop,
                                      int sockfd,
                                      const std::string& peer_addr) {
    const uint64_t id = next_conn_id_.fetch_add(1, std::memory_order_relaxed);
    std::string name = "conn-" + std::to_string(id);

    TcpConnectionPtr conn = TcpConnection::create(
        io_loop,
        id,
        std::move(name),
        sockfd,
        peer_addr,
        config_.watermarks,
        config_.timeouts);

    conn->setConnectionCallback(conn_cb_);
    conn->setMessageCallback(message_cb_);
    conn->setHalfCloseCallback(half_close_cb_);
    conn->setWriteCompleteCallback(write_complete_cb_);
    conn->setLowWaterCallback(low_water_cb_);
    conn->setErrorCallback(error_cb_);
    conn->setIdleTimeoutCallback(idle_timeout_cb_);
    conn->setAssemblyTimeoutCallback(assembly_timeout_cb_);

    conn->setHighWaterCallback([this](TcpConnectionPtr c, std::size_t pending) {
        high_water_total_.fetch_add(1, std::memory_order_relaxed);
        if (high_water_cb_) {
            high_water_cb_(std::move(c), pending);
        }
    });

    conn->setCloseCallback([this](TcpConnectionPtr c) { removeConnection(std::move(c)); });

    {
        std::lock_guard<std::mutex> lk(conn_mutex_);
        connections_.emplace(id, conn);
    }
    active_connections_.fetch_add(1, std::memory_order_release);

    // Contract C3: EPOLL_CTL_ADD happens exclusively inside the target Sub-Reactor thread.
    io_loop->runInLoop([conn]() { conn->connectEstablished(); });
}

void TcpServer::removeConnection(TcpConnectionPtr conn) {
    {
        std::lock_guard<std::mutex> lk(conn_mutex_);
        auto it = connections_.find(conn->id());
        if (it != connections_.end()) {
            connections_.erase(it);
            active_connections_.fetch_sub(1, std::memory_order_release);
        }
    }

    // Contract C2: Defer connectDestroyed via queueInLoop capturing shared_ptr by value
    // so connection stays alive through current callback and expires once loop returns to poll.
    EventLoop* io_loop = conn->getLoop();
    io_loop->queueInLoop([conn = std::move(conn)]() { conn->connectDestroyed(); });
}

uint16_t TcpServer::boundPort() const noexcept {
    if (main_acceptor_) {
        return main_acceptor_->boundPort();
    }
    if (!reuseport_acceptors_.empty() && reuseport_acceptors_[0]) {
        return reuseport_acceptors_[0]->boundPort();
    }
    return config_.port;
}

uint64_t TcpServer::acceptEmfileTotal() const noexcept {
    uint64_t total = 0;
    if (main_acceptor_) {
        total += main_acceptor_->acceptEmfileTotal();
    }
    for (const auto& acc : reuseport_acceptors_) {
        if (acc) {
            total += acc->acceptEmfileTotal();
        }
    }
    return total;
}

std::vector<EventLoop*> TcpServer::subLoops() const {
    return thread_pool_->allSubLoops();
}

}  // namespace netguard_ctl
