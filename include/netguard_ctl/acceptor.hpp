#pragma once

#include "netguard_ctl/channel.hpp"

#include <netinet/in.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace netguard_ctl {

class EventLoop;

// Non-blocking ET TCP acceptor using accept4(SOCK_NONBLOCK | SOCK_CLOEXEC).
// - Loops accept4 until EAGAIN; retries on EINTR / ECONNABORTED.
// - On EMFILE / ENFILE: stops loop immediately (no spin), increments accept_emfile_total_,
//   and enqueues listen channel into pending_ready_ with backoff so backlog drains once fds free.
class Acceptor {
public:
    using NewConnectionCallback =
        std::function<void(int sockfd, const std::string& peer_addr)>;

    Acceptor(EventLoop* loop,
             const std::string& listen_ip,
             uint16_t port,
             bool reuse_port = false,
             int backlog = 4096);
    ~Acceptor();

    Acceptor(const Acceptor&) = delete;
    Acceptor& operator=(const Acceptor&) = delete;

    void setNewConnectionCallback(NewConnectionCallback cb) {
        new_conn_cb_ = std::move(cb);
    }

    void listen();
    void stop();

    [[nodiscard]] bool listening() const noexcept { return listening_; }
    [[nodiscard]] uint16_t boundPort() const noexcept { return bound_port_; }
    [[nodiscard]] int listenFd() const noexcept { return accept_fd_; }
    [[nodiscard]] uint64_t acceptEmfileTotal() const noexcept {
        return accept_emfile_total_.load(std::memory_order_acquire);
    }

private:
    void handleRead();

    EventLoop* loop_;
    int accept_fd_{-1};
    uint16_t bound_port_{0};
    int backlog_{4096};
    bool listening_{false};

    std::shared_ptr<int> tie_sentinel_;
    std::unique_ptr<Channel> accept_channel_;
    NewConnectionCallback new_conn_cb_;
    std::atomic<uint64_t> accept_emfile_total_{0};
};

}  // namespace netguard_ctl
