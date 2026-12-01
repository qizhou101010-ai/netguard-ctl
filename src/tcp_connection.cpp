#include "netguard_ctl/tcp_connection.hpp"
#include "netguard_ctl/event_loop.hpp"

#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace netguard_ctl {

void WaterMarkConfig::validate() const {
    if (!(0 < low_water_mark && low_water_mark < high_water_mark && high_water_mark < hard_cap)) {
        throw std::invalid_argument(
            "WaterMarkConfig must satisfy 0 < low_water_mark < high_water_mark < hard_cap");
    }
}

TcpConnectionPtr TcpConnection::create(EventLoop* loop,
                                       uint64_t conn_id,
                                       std::string name,
                                       int sockfd,
                                       std::string peer_addr,
                                       WaterMarkConfig watermarks,
                                       ConnectionTimeoutConfig timeouts) {
    watermarks.validate();
    auto conn = std::make_shared<TcpConnection>(
        PrivateTag{},
        loop,
        conn_id,
        std::move(name),
        sockfd,
        std::move(peer_addr),
        watermarks,
        timeouts);
    // Contract C2: tie happens strictly AFTER shared_ptr ownership is established.
    conn->channel_->tie(conn);
    return conn;
}

TcpConnection::TcpConnection(PrivateTag,
                             EventLoop* loop,
                             uint64_t conn_id,
                             std::string name,
                             int sockfd,
                             std::string peer_addr,
                             WaterMarkConfig watermarks,
                             ConnectionTimeoutConfig timeouts)
    : loop_(loop),
      conn_id_(conn_id),
      name_(std::move(name)),
      sockfd_(sockfd),
      peer_addr_(std::move(peer_addr)),
      watermarks_(watermarks),
      timeouts_(timeouts),
      channel_(std::make_unique<Channel>(loop, sockfd, /*edge_triggered=*/true)) {
    channel_->setReadCallback([this]() { handleRead(); });
    channel_->setWriteCallback([this]() { handleWrite(); });
    channel_->setCloseCallback([this]() { handleClose(); });
    channel_->setErrorCallback([this]() { handleError(); });
}

TcpConnection::~TcpConnection() {
    magic_ = kDeadMagic;
    if (destroy_magic_observer_ != nullptr) {
        destroy_magic_observer_->store(kDeadMagic, std::memory_order_release);
    }
    cancelTimers();
    if (sockfd_ >= 0) {
        ::close(sockfd_);
        sockfd_ = -1;
    }
}

void TcpConnection::connectEstablished() {
    loop_->assertInLoopThread();
    TcpConnectionPtr guard = shared_from_this();
    state_.store(State::kConnected, std::memory_order_release);
    channel_->enableReading();

    if (timeouts_.idle_ticks > 0) {
        noteByte();
    }

    if (conn_cb_) {
        conn_cb_(guard);
    }
}

void TcpConnection::connectDestroyed() {
    loop_->assertInLoopThread();
    if (destroyed_) {
        return;
    }
    destroyed_ = true;
    cancelTimers();

    TcpConnectionPtr guard = shared_from_this();
    if (state_.load(std::memory_order_acquire) != State::kDisconnected) {
        state_.store(State::kDisconnected, std::memory_order_release);
        channel_->disableAll();
        if (conn_cb_) {
            conn_cb_(guard);
        }
    }
    channel_->remove();
    if (sockfd_ >= 0) {
        ::close(sockfd_);
        sockfd_ = -1;
    }
}

void TcpConnection::send(const void* data, std::size_t len) {
    if (len == 0) {
        return;
    }
    if (state_.load(std::memory_order_acquire) != State::kConnected) {
        return;
    }
    if (loop_->isInLoopThread()) {
        sendInLoop(data, len);
    } else {
        // Capture shared_from_this() by value (never raw this) so lifetime extends safely across threads.
        std::string copy(static_cast<const char*>(data), len);
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self), buf = std::move(copy)]() {
            self->sendInLoop(buf.data(), buf.size());
        });
    }
}

void TcpConnection::send(std::string&& data) {
    if (data.empty()) {
        return;
    }
    if (state_.load(std::memory_order_acquire) != State::kConnected) {
        return;
    }
    if (loop_->isInLoopThread()) {
        sendInLoop(data.data(), data.size());
    } else {
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self), buf = std::move(data)]() {
            self->sendInLoop(buf.data(), buf.size());
        });
    }
}

void TcpConnection::shutdown() {
    if (loop_->isInLoopThread()) {
        shutdownInLoop();
    } else {
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self)]() { self->shutdownInLoop(); });
    }
}

void TcpConnection::forceClose() {
    if (loop_->isInLoopThread()) {
        forceCloseInLoop();
    } else {
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self)]() { self->forceCloseInLoop(); });
    }
}

void TcpConnection::pauseRead() {
    if (loop_->isInLoopThread()) {
        pauseReadInLoop();
    } else {
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self)]() { self->pauseReadInLoop(); });
    }
}

void TcpConnection::resumeRead() {
    if (loop_->isInLoopThread()) {
        resumeReadInLoop();
    } else {
        TcpConnectionPtr self = shared_from_this();
        loop_->queueInLoop([self = std::move(self)]() { self->resumeReadInLoop(); });
    }
}

void TcpConnection::pauseReadInLoop() {
    loop_->assertInLoopThread();
    if (app_read_paused_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    refreshReadInterest(false);
}

void TcpConnection::resumeReadInLoop() {
    loop_->assertInLoopThread();
    if (!app_read_paused_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    refreshReadInterest(/*enqueue_pending_on_enable=*/true);
}

void TcpConnection::refreshReadInterest(bool enqueue_pending_on_enable) {
    if (state_.load(std::memory_order_acquire) == State::kDisconnected || sockfd_ < 0) {
        return;
    }
    const bool want_read = !write_throttled_.load(std::memory_order_acquire) &&
                           !app_read_paused_.load(std::memory_order_acquire) &&
                           !peer_half_closed_.load(std::memory_order_acquire);
    if (want_read) {
        if (!channel_->isReading()) {
            channel_->enableReading();
        }
        if (enqueue_pending_on_enable) {
            loop_->enqueuePendingReady(channel_.get(), Channel::kPendingRead, false);
        }
    } else {
        if (channel_->isReading()) {
            channel_->disableReading();
        }
    }
}

void TcpConnection::scheduleBufferedMessageDelivery() {
    loop_->assertInLoopThread();
    TcpConnectionPtr self = shared_from_this();
    loop_->queueInLoop([self = std::move(self)]() {
        if (self->state_.load(std::memory_order_acquire) == State::kDisconnected) {
            return;
        }
        if (self->app_read_paused_.load(std::memory_order_acquire) ||
            self->write_throttled_.load(std::memory_order_acquire)) {
            return;
        }
        if (self->input_buffer_.readableBytes() > 0 && self->message_cb_) {
            self->message_cb_(self, &self->input_buffer_);
        }
    });
}

void TcpConnection::noteByte() {
    loop_->assertInLoopThread();
    if (timeouts_.idle_ticks == 0 ||
        state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }
    std::weak_ptr<TcpConnection> weak_self = shared_from_this();
    loop_->timingWheel().schedule(&idle_node_, timeouts_.idle_ticks, [weak_self]() {
        if (auto self = weak_self.lock()) {
            if (self->state_.load(std::memory_order_acquire) != State::kDisconnected) {
                if (self->idle_timeout_cb_) {
                    self->idle_timeout_cb_(self);
                } else {
                    self->forceCloseInLoop();
                }
            }
        }
    });
}

void TcpConnection::armAssemblyDeadline() {
    loop_->assertInLoopThread();
    if (timeouts_.assembly_ticks == 0 || assembly_node_.isArmed() ||
        state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }
    std::weak_ptr<TcpConnection> weak_self = shared_from_this();
    loop_->timingWheel().schedule(&assembly_node_, timeouts_.assembly_ticks, [weak_self]() {
        if (auto self = weak_self.lock()) {
            if (self->state_.load(std::memory_order_acquire) != State::kDisconnected) {
                if (self->assembly_timeout_cb_) {
                    self->assembly_timeout_cb_(self);
                } else {
                    self->forceCloseInLoop();
                }
            }
        }
    });
}

void TcpConnection::disarmAssemblyDeadline() {
    loop_->assertInLoopThread();
    if (assembly_node_.isArmed()) {
        loop_->timingWheel().cancel(&assembly_node_);
    }
}

void TcpConnection::cancelTimers() noexcept {
    if (idle_node_.isArmed()) {
        loop_->timingWheel().cancel(&idle_node_);
    }
    if (assembly_node_.isArmed()) {
        loop_->timingWheel().cancel(&assembly_node_);
    }
}

ssize_t TcpConnection::sendmsgChunk(const void* data, std::size_t len, int* saved_errno) {
    const std::size_t chunk = std::min(len, kQuantumBytes);
    struct iovec iov {};
    iov.iov_base = const_cast<void*>(data);
    iov.iov_len = chunk;

    struct msghdr msg {};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    sendmsg_calls_.fetch_add(1, std::memory_order_relaxed);
    const ssize_t n = ::sendmsg(sockfd_, &msg, MSG_NOSIGNAL);
    if (n < 0 && saved_errno != nullptr) {
        *saved_errno = errno;
    }
    return n;
}

void TcpConnection::sendInLoop(const void* data, std::size_t len) {
    loop_->assertInLoopThread();
    if (len == 0) {
        return;
    }
    TcpConnectionPtr guard = shared_from_this();
    if (state_.load(std::memory_order_acquire) != State::kConnected || sockfd_ < 0) {
        return;
    }

    const auto* bytes = static_cast<const char*>(data);
    std::size_t written = 0;
    bool hit_eagain = false;

    // Direct write path (at most 1 write quantum = 64KiB, at most 2 sendmsg calls)
    // only when output buffer is empty and we are not waiting for EPOLLOUT.
    if (output_buffer_.readableBytes() == 0 && !channel_->isWriting()) {
        std::size_t remaining_quantum = std::min(len, kQuantumBytes);
        int calls = 0;
        while (remaining_quantum > 0 && calls < 2) {
            ++calls;
            int saved_errno = 0;
            const ssize_t n = sendmsgChunk(bytes + written, remaining_quantum, &saved_errno);
            if (n > 0) {
                const auto sent = static_cast<std::size_t>(n);
                written += sent;
                remaining_quantum -= sent;
                continue;
            }
            if (n < 0) {
                if (saved_errno == EINTR) {
                    --calls;
                    continue;
                }
                if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                    hit_eagain = true;
                    break;
                }
                handleErrorWithErrno(saved_errno);
                return;
            }
            break;
        }
    }

    const std::size_t remaining = len - written;
    if (remaining == 0) {
        finishWriteDrain(guard);
        return;
    }

    // Contract C4: Check hard cap C BEFORE reserving/appending. Never allocate past C.
    const std::size_t cur_pending = output_buffer_.readableBytes();
    if (cur_pending > watermarks_.hard_cap || remaining > watermarks_.hard_cap - cur_pending) {
        forceCloseInLoop();
        return;
    }

    output_buffer_.append(bytes + written, remaining);
    output_pending_bytes_.store(output_buffer_.readableBytes(), std::memory_order_release);

    checkHighWater(guard);
    if (state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }

    if (hit_eagain) {
        // Frozen constant: arm EPOLLOUT only when output buffer is non-empty AND sendmsg hit EAGAIN.
        if (!channel_->isWriting()) {
            channel_->enableWriting();
        }
    } else if (!channel_->isWriting()) {
        // Write quantum exhausted without EAGAIN: socket remains writable, ET will not emit
        // a new EPOLLOUT edge, so enqueue into pending_ready_ for next quantum.
        loop_->enqueuePendingReady(channel_.get(), Channel::kPendingWrite, false);
    }
}

void TcpConnection::checkHighWater(const TcpConnectionPtr& guard) {
    const std::size_t pending = output_buffer_.readableBytes();
    if (!write_throttled_.load(std::memory_order_acquire) &&
        pending >= watermarks_.high_water_mark) {
        write_throttled_.store(true, std::memory_order_release);
        high_water_count_.fetch_add(1, std::memory_order_release);
        refreshReadInterest(false);
        if (high_water_cb_) {
            high_water_cb_(guard, pending);
        }
    }
}

void TcpConnection::checkLowWater(const TcpConnectionPtr& guard) {
    const std::size_t pending = output_buffer_.readableBytes();
    if (write_throttled_.load(std::memory_order_acquire) &&
        pending <= watermarks_.low_water_mark) {
        write_throttled_.store(false, std::memory_order_release);
        low_water_count_.fetch_add(1, std::memory_order_release);
        refreshReadInterest(/*enqueue_pending_on_enable=*/true);
        if (low_water_cb_) {
            low_water_cb_(guard, pending);
        }
    }
}

void TcpConnection::finishWriteDrain(const TcpConnectionPtr& guard) {
    if (write_complete_cb_) {
        write_complete_cb_(guard);
    }
    if (state_.load(std::memory_order_acquire) == State::kDisconnecting &&
        output_buffer_.readableBytes() == 0) {
        if (!local_half_closed_ && sockfd_ >= 0) {
            ::shutdown(sockfd_, SHUT_WR);
            local_half_closed_ = true;
        }
        if (peer_half_closed_.load(std::memory_order_acquire)) {
            handleClose();
        }
    }
}

void TcpConnection::handleRead() {
    loop_->assertInLoopThread();
    TcpConnectionPtr guard = shared_from_this();
    if (state_.load(std::memory_order_acquire) == State::kDisconnected || sockfd_ < 0) {
        return;
    }
    if (peer_half_closed_.load(std::memory_order_acquire)) {
        return;
    }

    std::size_t remaining_quantum = kQuantumBytes;
    std::size_t total_read = 0;
    bool saw_eof = false;
    bool hit_eagain = false;
    int read_err = 0;

    while (remaining_quantum > 0) {
        int saved_errno = 0;
        const ssize_t n = input_buffer_.readFd(sockfd_, remaining_quantum, &saved_errno);
        if (n > 0) {
            const auto got = static_cast<std::size_t>(n);
            total_read += got;
            remaining_quantum -= got;
            // Full read or short read: continue until EAGAIN, EOF, or quantum exhaustion.
            continue;
        }
        if (n == 0) {
            saw_eof = true;
            break;
        }
        if (saved_errno == EINTR) {
            continue;
        }
        if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
            hit_eagain = true;
            break;
        }
        read_err = saved_errno;
        break;
    }

    if (!hit_eagain && !saw_eof && read_err == 0 && remaining_quantum == 0) {
        loop_->enqueuePendingReady(channel_.get(), Channel::kPendingRead, false);
    }

    // Deliver all received bytes before processing EOF or socket error.
    if (total_read > 0) {
        noteByte();
        if (message_cb_) {
            message_cb_(guard, &input_buffer_);
        }
    }

    if (state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }

    if (read_err != 0) {
        handleErrorWithErrno(read_err);
        return;
    }

    if (saw_eof) {
        peer_half_closed_.store(true, std::memory_order_release);
        channel_->disableReading();
        if (half_close_cb_) {
            half_close_cb_(guard);
            if (state_.load(std::memory_order_acquire) == State::kDisconnecting &&
                output_buffer_.readableBytes() == 0) {
                if (!local_half_closed_ && sockfd_ >= 0) {
                    ::shutdown(sockfd_, SHUT_WR);
                    local_half_closed_ = true;
                }
                handleClose();
            }
        } else {
            if (output_buffer_.readableBytes() == 0) {
                if (!local_half_closed_ && sockfd_ >= 0) {
                    ::shutdown(sockfd_, SHUT_WR);
                    local_half_closed_ = true;
                }
                handleClose();
            } else {
                State expected = State::kConnected;
                state_.compare_exchange_strong(
                    expected, State::kDisconnecting, std::memory_order_acq_rel);
            }
        }
    }
}

void TcpConnection::handleWrite() {
    loop_->assertInLoopThread();
    TcpConnectionPtr guard = shared_from_this();
    if (state_.load(std::memory_order_acquire) == State::kDisconnected || sockfd_ < 0) {
        return;
    }

    if (output_buffer_.readableBytes() == 0) {
        if (channel_->isWriting()) {
            channel_->disableWriting();
        }
        return;
    }

    std::size_t remaining_quantum = std::min(output_buffer_.readableBytes(), kQuantumBytes);
    bool hit_eagain = false;
    int calls = 0;

    while (remaining_quantum > 0 && output_buffer_.readableBytes() > 0 && calls < 2) {
        ++calls;
        int saved_errno = 0;
        const std::size_t to_send = std::min(remaining_quantum, output_buffer_.readableBytes());
        const ssize_t n = sendmsgChunk(output_buffer_.peek(), to_send, &saved_errno);
        if (n > 0) {
            const auto sent = static_cast<std::size_t>(n);
            output_buffer_.retrieve(sent);
            remaining_quantum -= sent;
            output_pending_bytes_.store(output_buffer_.readableBytes(), std::memory_order_release);
            continue;
        }
        if (n < 0) {
            if (saved_errno == EINTR) {
                --calls;
                continue;
            }
            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                hit_eagain = true;
                break;
            }
            handleErrorWithErrno(saved_errno);
            return;
        }
        break;
    }

    checkLowWater(guard);
    if (state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }

    if (output_buffer_.readableBytes() == 0) {
        if (channel_->isWriting()) {
            channel_->disableWriting();
        }
        finishWriteDrain(guard);
    } else if (hit_eagain) {
        if (!channel_->isWriting()) {
            channel_->enableWriting();
        }
    } else {
        // Still more bytes and did not hit EAGAIN: schedule next write quantum via pending_ready_.
        loop_->enqueuePendingReady(channel_.get(), Channel::kPendingWrite, false);
    }
}

void TcpConnection::shutdownInLoop() {
    loop_->assertInLoopThread();
    TcpConnectionPtr guard = shared_from_this();
    const State cur = state_.load(std::memory_order_acquire);
    if (cur != State::kConnected) {
        return;
    }
    state_.store(State::kDisconnecting, std::memory_order_release);
    if (output_buffer_.readableBytes() == 0) {
        if (!local_half_closed_ && sockfd_ >= 0) {
            ::shutdown(sockfd_, SHUT_WR);
            local_half_closed_ = true;
        }
        if (peer_half_closed_.load(std::memory_order_acquire)) {
            handleClose();
        }
    }
}

void TcpConnection::forceCloseInLoop() {
    loop_->assertInLoopThread();
    const State cur = state_.load(std::memory_order_acquire);
    if (cur == State::kDisconnected) {
        return;
    }
    handleClose();
}

void TcpConnection::handleClose() {
    loop_->assertInLoopThread();
    if (close_dispatched_) {
        return;
    }
    close_dispatched_ = true;

    TcpConnectionPtr guard = shared_from_this();
    state_.store(State::kDisconnected, std::memory_order_release);
    cancelTimers();

    // Tear-down order (Contract C2): disableAll + removeChannel BEFORE closeCallback & connectDestroyed.
    channel_->disableAll();
    channel_->remove();
    if (sockfd_ >= 0) {
        ::close(sockfd_);
        sockfd_ = -1;
    }

    if (conn_cb_) {
        conn_cb_(guard);
    }
    if (close_cb_) {
        close_cb_(guard);
    } else {
        // Even standalone connections without TcpServer defer connectDestroyed via queueInLoop
        // so weak_ptr stays alive through the end of the current callback and expires once loop waits.
        loop_->queueInLoop([guard]() { guard->connectDestroyed(); });
    }
}

void TcpConnection::handleError() {
    loop_->assertInLoopThread();
    int err = 0;
    if (sockfd_ >= 0) {
        socklen_t len = sizeof(err);
        if (::getsockopt(sockfd_, SOL_SOCKET, SO_ERROR, &err, &len) < 0) {
            err = errno;
        }
    }
    handleErrorWithErrno(err != 0 ? err : ECONNRESET);
}

void TcpConnection::handleErrorWithErrno(int err) {
    loop_->assertInLoopThread();
    if (state_.load(std::memory_order_acquire) == State::kDisconnected) {
        return;
    }
    TcpConnectionPtr guard = shared_from_this();
    if (error_cb_) {
        error_cb_(guard, err);
    }
    handleClose();
}

}  // namespace netguard_ctl
