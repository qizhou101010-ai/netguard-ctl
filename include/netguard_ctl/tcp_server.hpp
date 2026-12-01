#pragma once

#include "netguard_ctl/acceptor.hpp"
#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/tcp_connection.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace netguard_ctl {

struct TcpServerConfig {
    std::string listen_ip = "127.0.0.1";
    uint16_t port = 0;
    std::size_t io_threads = 0;  // 0 = R1 (single reactor on base_loop), N > 0 = RN
    bool reuse_port = false;     // Optional RN/reuseport mode (default false)
    int backlog = 4096;
    std::vector<int> io_cpu_pins;
    EventLoopOptions sub_loop_options{};
    WaterMarkConfig watermarks{};
    ConnectionTimeoutConfig timeouts{};
};

// Multi-Reactor TCP server managing Acceptor, Sub-Reactor pool, connection map,
// and strict ordered shutdown.
class TcpServer {
public:
    TcpServer(EventLoop* base_loop, TcpServerConfig config);
    ~TcpServer();

    TcpServer(const TcpServer&) = delete;
    TcpServer& operator=(const TcpServer&) = delete;

    void setConnectionCallback(TcpConnection::ConnectionCallback cb) { conn_cb_ = std::move(cb); }
    void setMessageCallback(TcpConnection::MessageCallback cb) { message_cb_ = std::move(cb); }
    void setHalfCloseCallback(TcpConnection::HalfCloseCallback cb) {
        half_close_cb_ = std::move(cb);
    }
    void setWriteCompleteCallback(TcpConnection::WriteCompleteCallback cb) {
        write_complete_cb_ = std::move(cb);
    }
    void setHighWaterCallback(TcpConnection::HighWaterCallback cb) {
        high_water_cb_ = std::move(cb);
    }
    void setLowWaterCallback(TcpConnection::LowWaterCallback cb) { low_water_cb_ = std::move(cb); }
    void setErrorCallback(TcpConnection::ErrorCallback cb) { error_cb_ = std::move(cb); }
    void setIdleTimeoutCallback(TcpConnection::TimeoutCallback cb) {
        idle_timeout_cb_ = std::move(cb);
    }
    void setAssemblyTimeoutCallback(TcpConnection::TimeoutCallback cb) {
        assembly_timeout_cb_ = std::move(cb);
    }
    void setThreadInitCallback(EventLoopThread::ThreadInitCallback cb) {
        thread_init_cb_ = std::move(cb);
    }

    // Start Sub-Reactor threads and begin accepting connections.
    void start();

    // Ordered shutdown:
    //   1. Stop Acceptor (remove listen fd).
    //   2. Close all connections on their owning loops (graceful drain if timeout > 0, else forceClose).
    //   3. Quit & join all Sub-Reactor threads (base_loop itself is owned by caller).
    void stop(std::chrono::milliseconds graceful_drain_timeout = std::chrono::milliseconds(0));

    [[nodiscard]] uint16_t boundPort() const noexcept;
    [[nodiscard]] std::size_t connectionCount() const noexcept {
        return active_connections_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t acceptEmfileTotal() const noexcept;
    [[nodiscard]] uint64_t highWaterTotal() const noexcept {
        return high_water_total_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::vector<EventLoop*> subLoops() const;
    [[nodiscard]] EventLoop* baseLoop() const noexcept { return base_loop_; }

private:
    void onNewConnection(int sockfd, const std::string& peer_addr);
    void onNewConnectionOnLoop(EventLoop* io_loop, int sockfd, const std::string& peer_addr);
    void removeConnection(TcpConnectionPtr conn);
    void removeConnectionInBaseLoop(TcpConnectionPtr conn);

    EventLoop* base_loop_;
    TcpServerConfig config_;
    std::unique_ptr<EventLoopThreadPool> thread_pool_;

    // Standard single acceptor (R1 and RN without SO_REUSEPORT), or per-loop acceptors if reuse_port.
    std::unique_ptr<Acceptor> main_acceptor_;
    std::vector<std::unique_ptr<Acceptor>> reuseport_acceptors_;

    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};
    std::atomic<uint64_t> next_conn_id_{1};
    std::atomic<std::size_t> active_connections_{0};
    std::atomic<uint64_t> high_water_total_{0};

    // Guarded by base_loop_ thread (or per-loop map in reuse_port mode, guarded by conn_mutex_).
    std::mutex conn_mutex_;
    std::unordered_map<uint64_t, TcpConnectionPtr> connections_;

    TcpConnection::ConnectionCallback conn_cb_;
    TcpConnection::MessageCallback message_cb_;
    TcpConnection::HalfCloseCallback half_close_cb_;
    TcpConnection::WriteCompleteCallback write_complete_cb_;
    TcpConnection::HighWaterCallback high_water_cb_;
    TcpConnection::LowWaterCallback low_water_cb_;
    TcpConnection::ErrorCallback error_cb_;
    TcpConnection::TimeoutCallback idle_timeout_cb_;
    TcpConnection::TimeoutCallback assembly_timeout_cb_;
    EventLoopThread::ThreadInitCallback thread_init_cb_;
};

}  // namespace netguard_ctl
