#include "netguard_ctl/acceptor.hpp"
#include "netguard_ctl/event_loop.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace netguard_ctl {

Acceptor::Acceptor(EventLoop* loop,
                   const std::string& listen_ip,
                   uint16_t port,
                   bool reuse_port,
                   int backlog)
    : loop_(loop),
      backlog_(backlog),
      tie_sentinel_(std::make_shared<int>(1)) {
    accept_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (accept_fd_ < 0) {
        throw std::runtime_error(std::string("socket() failed: ") + std::strerror(errno));
    }

    int opt = 1;
    ::setsockopt(accept_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (reuse_port) {
#ifdef SO_REUSEPORT
        ::setsockopt(accept_fd_, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
#endif
    }

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (listen_ip.empty() || listen_ip == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, listen_ip.c_str(), &addr.sin_addr) != 1) {
        ::close(accept_fd_);
        accept_fd_ = -1;
        throw std::invalid_argument("Invalid listen IP: " + listen_ip);
    }

    if (::bind(accept_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) < 0) {
        const int err = errno;
        ::close(accept_fd_);
        accept_fd_ = -1;
        throw std::runtime_error(std::string("bind() failed: ") + std::strerror(err));
    }

    struct sockaddr_in bound {};
    socklen_t bound_len = sizeof(bound);
    if (::getsockname(accept_fd_, reinterpret_cast<struct sockaddr*>(&bound), &bound_len) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    }

    accept_channel_ = std::make_unique<Channel>(loop_, accept_fd_, /*edge_triggered=*/true);
    accept_channel_->tie(tie_sentinel_);
    accept_channel_->setReadCallback([this]() { handleRead(); });
}

Acceptor::~Acceptor() {
    if (accept_channel_) {
        if (loop_->isInLoopThread()) {
            stop();
        }
    }
    if (accept_fd_ >= 0) {
        ::close(accept_fd_);
        accept_fd_ = -1;
    }
}

void Acceptor::listen() {
    loop_->assertInLoopThread();
    if (listening_) {
        return;
    }
    if (::listen(accept_fd_, backlog_) < 0) {
        throw std::runtime_error(std::string("listen() failed: ") + std::strerror(errno));
    }
    listening_ = true;
    accept_channel_->enableReading();
}

void Acceptor::stop() {
    loop_->assertInLoopThread();
    listening_ = false;
    if (accept_channel_) {
        accept_channel_->disableAll();
        accept_channel_->remove();
        accept_channel_.reset();
    }
    if (accept_fd_ >= 0) {
        ::close(accept_fd_);
        accept_fd_ = -1;
    }
}

void Acceptor::handleRead() {
    loop_->assertInLoopThread();
    while (listening_ && accept_fd_ >= 0) {
        struct sockaddr_in peer {};
        socklen_t peer_len = sizeof(peer);
        const int connfd = ::accept4(
            accept_fd_,
            reinterpret_cast<struct sockaddr*>(&peer),
            &peer_len,
            SOCK_NONBLOCK | SOCK_CLOEXEC);

        if (connfd >= 0) {
            int nodelay = 1;
            ::setsockopt(connfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

            char ip_buf[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf));
            std::string peer_addr =
                std::string(ip_buf) + ":" + std::to_string(ntohs(peer.sin_port));

            if (new_conn_cb_) {
                new_conn_cb_(connfd, peer_addr);
            } else {
                ::close(connfd);
            }
            continue;
        }

        const int err = errno;
        if (err == EAGAIN || err == EWOULDBLOCK) {
            break;
        }
        if (err == EINTR || err == ECONNABORTED) {
            continue;
        }
        if (err == EMFILE || err == ENFILE) {
            // Contract C1: Do NOT spin on accept4. Increment counter and re-enqueue
            // listen channel into pending_ready_ with backoff so backlog drains once fds free.
            accept_emfile_total_.fetch_add(1, std::memory_order_release);
            if (accept_channel_) {
                loop_->enqueuePendingReady(
                    accept_channel_.get(), Channel::kPendingRead, /*backoff=*/true);
            }
            break;
        }
        break;
    }
}

}  // namespace netguard_ctl
