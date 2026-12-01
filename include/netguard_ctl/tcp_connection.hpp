#pragma once

#include "netguard_ctl/buffer.hpp"
#include "netguard_ctl/channel.hpp"
#include "netguard_ctl/timing_wheel.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace netguard_ctl {

class EventLoop;
class TcpConnection;

using TcpConnectionPtr = std::shared_ptr<TcpConnection>;

struct WaterMarkConfig {
    std::size_t low_water_mark = 64 * 1024;
    std::size_t high_water_mark = 256 * 1024;
    std::size_t hard_cap = 4 * 1024 * 1024;

    void validate() const;
};

struct ConnectionTimeoutConfig {
    // Number of timing-wheel ticks (0 disables the corresponding timer).
    uint64_t idle_ticks = 0;
    uint64_t assembly_ticks = 0;
};

// Non-blocking ET TCP connection with strict lifetime protection and bounded buffers.
// - Constructed exclusively via TcpConnection::create() so Channel::tie(shared_from_this())
//   is guaranteed to happen after shared_ptr ownership is established.
// - Enforces <= 64KiB per-activation read and write quanta with pending_ready_ re-enqueue.
// - Supports read half-close (EPOLLRDHUP / EOF -> drain -> onHalfClose -> write remains open).
// - Hysteretic output watermark throttling [L, H] + zero-reserve hard cap C forceClose.
// - Embedded intrusive timing-wheel nodes for idle timeout and assembly deadline.
class TcpConnection : public std::enable_shared_from_this<TcpConnection> {
private:
    struct PrivateTag {};

public:
    enum class State : uint8_t {
        kConnecting = 0,
        kConnected,
        kDisconnecting,
        kDisconnected,
    };

    static constexpr std::size_t kQuantumBytes = 65536;  // 64 KiB
    static constexpr uint32_t kAliveMagic = 0xCAFEBABEU;
    static constexpr uint32_t kDeadMagic = 0x0000DEADU;

    using ConnectionCallback = std::function<void(TcpConnectionPtr)>;
    using MessageCallback = std::function<void(TcpConnectionPtr, Buffer*)>;
    using HalfCloseCallback = std::function<void(TcpConnectionPtr)>;
    using WriteCompleteCallback = std::function<void(TcpConnectionPtr)>;
    using HighWaterCallback = std::function<void(TcpConnectionPtr, std::size_t)>;
    using LowWaterCallback = std::function<void(TcpConnectionPtr, std::size_t)>;
    using CloseCallback = std::function<void(TcpConnectionPtr)>;
    using ErrorCallback = std::function<void(TcpConnectionPtr, int)>;
    using TimeoutCallback = std::function<void(TcpConnectionPtr)>;

    static TcpConnectionPtr create(EventLoop* loop,
                                   uint64_t conn_id,
                                   std::string name,
                                   int sockfd,
                                   std::string peer_addr,
                                   WaterMarkConfig watermarks = {},
                                   ConnectionTimeoutConfig timeouts = {});

    // Public only with PrivateTag so std::make_shared works while preventing external construction.
    TcpConnection(PrivateTag,
                  EventLoop* loop,
                  uint64_t conn_id,
                  std::string name,
                  int sockfd,
                  std::string peer_addr,
                  WaterMarkConfig watermarks,
                  ConnectionTimeoutConfig timeouts);
    ~TcpConnection();

    TcpConnection(const TcpConnection&) = delete;
    TcpConnection& operator=(const TcpConnection&) = delete;

    // Lifecycle transitions (called on owning EventLoop thread).
    void connectEstablished();
    void connectDestroyed();

    // Data & closing operations (safe to call from any thread).
    void send(const void* data, std::size_t len);
    void send(std::string_view sv) { send(sv.data(), sv.size()); }
    void send(const char* cstr) { send(std::string_view(cstr)); }
    void send(const std::string& data) { send(data.data(), data.size()); }
    void send(std::string&& data);

    // Graceful half-close of write side once output buffer drains.
    void shutdown();

    // Immediate idempotent tear-down.
    void forceClose();

    // Application-level read pause/resume (e.g. HTTP pipeline backpressure).
    // Independent of write high-water throttling; resume re-enqueues pending_ready_.
    void pauseRead();
    void resumeRead();

    // Timing wheel controls (loop thread only).
    // noteByte() refreshes idle deadline ONLY; never extends assembly deadline.
    void noteByte();
    void armAssemblyDeadline();
    void disarmAssemblyDeadline();

    // Callbacks (set before connectEstablished or inside loop thread).
    void setConnectionCallback(ConnectionCallback cb) { conn_cb_ = std::move(cb); }
    void setMessageCallback(MessageCallback cb) { message_cb_ = std::move(cb); }
    void setHalfCloseCallback(HalfCloseCallback cb) { half_close_cb_ = std::move(cb); }
    void setWriteCompleteCallback(WriteCompleteCallback cb) { write_complete_cb_ = std::move(cb); }
    void setHighWaterCallback(HighWaterCallback cb) { high_water_cb_ = std::move(cb); }
    void setLowWaterCallback(LowWaterCallback cb) { low_water_cb_ = std::move(cb); }
    void setCloseCallback(CloseCallback cb) { close_cb_ = std::move(cb); }
    void setErrorCallback(ErrorCallback cb) { error_cb_ = std::move(cb); }
    void setIdleTimeoutCallback(TimeoutCallback cb) { idle_timeout_cb_ = std::move(cb); }
    void setAssemblyTimeoutCallback(TimeoutCallback cb) { assembly_timeout_cb_ = std::move(cb); }

    // Arbitrary per-connection protocol context.
    void setContext(std::shared_ptr<void> ctx) { context_ = std::move(ctx); }
    [[nodiscard]] const std::shared_ptr<void>& context() const noexcept { return context_; }

    // Optional observer written with kDeadMagic inside ~TcpConnection() for C2 tests.
    void setDestroyMagicObserver(std::atomic<uint32_t>* observer) noexcept {
        destroy_magic_observer_ = observer;
    }

    // Accessors.
    [[nodiscard]] EventLoop* getLoop() const noexcept { return loop_; }
    [[nodiscard]] uint64_t id() const noexcept { return conn_id_; }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] const std::string& peerAddress() const noexcept { return peer_addr_; }
    [[nodiscard]] int fd() const noexcept { return sockfd_; }
    [[nodiscard]] State state() const noexcept { return state_.load(std::memory_order_acquire); }
    [[nodiscard]] bool isConnected() const noexcept { return state() == State::kConnected; }
    [[nodiscard]] bool isPeerHalfClosed() const noexcept {
        return peer_half_closed_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool isWriteThrottled() const noexcept {
        return write_throttled_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool isReadPaused() const noexcept {
        return app_read_paused_.load(std::memory_order_acquire) ||
               write_throttled_.load(std::memory_order_acquire);
    }
    [[nodiscard]] bool isChannelReading() const noexcept { return channel_->isReading(); }
    [[nodiscard]] bool isChannelWriting() const noexcept { return channel_->isWriting(); }
    [[nodiscard]] uint32_t magic() const noexcept { return magic_; }

    [[nodiscard]] std::size_t outputPendingBytes() const noexcept {
        return output_pending_bytes_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t sendmsgCalls() const noexcept {
        return sendmsg_calls_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t highWaterCount() const noexcept {
        return high_water_count_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t lowWaterCount() const noexcept {
        return low_water_count_.load(std::memory_order_acquire);
    }
    [[nodiscard]] Buffer* inputBuffer() noexcept { return &input_buffer_; }

    // Allow control plane to re-trigger parsing on buffered bytes after pipeline resume.
    void scheduleBufferedMessageDelivery();

private:
    void handleRead();
    void handleWrite();
    void handleClose();
    void handleError();
    void handleErrorWithErrno(int err);

    void sendInLoop(const void* data, std::size_t len);
    void shutdownInLoop();
    void forceCloseInLoop();
    void pauseReadInLoop();
    void resumeReadInLoop();

    void refreshReadInterest(bool enqueue_pending_on_enable);
    void checkHighWater(const TcpConnectionPtr& guard);
    void checkLowWater(const TcpConnectionPtr& guard);
    void finishWriteDrain(const TcpConnectionPtr& guard);
    void cancelTimers() noexcept;

    ssize_t sendmsgChunk(const void* data, std::size_t len, int* saved_errno);

    EventLoop* loop_;
    const uint64_t conn_id_;
    const std::string name_;
    int sockfd_;
    const std::string peer_addr_;
    WaterMarkConfig watermarks_;
    ConnectionTimeoutConfig timeouts_;

    std::atomic<State> state_{State::kConnecting};
    std::unique_ptr<Channel> channel_;
    Buffer input_buffer_;
    Buffer output_buffer_;

    std::atomic<bool> peer_half_closed_{false};
    bool local_half_closed_{false};
    std::atomic<bool> write_throttled_{false};
    std::atomic<bool> app_read_paused_{false};
    bool close_dispatched_{false};
    bool destroyed_{false};

    std::atomic<std::size_t> output_pending_bytes_{0};
    std::atomic<uint64_t> sendmsg_calls_{0};
    std::atomic<uint64_t> high_water_count_{0};
    std::atomic<uint64_t> low_water_count_{0};

    WheelNode idle_node_;
    WheelNode assembly_node_;

    ConnectionCallback conn_cb_;
    MessageCallback message_cb_;
    HalfCloseCallback half_close_cb_;
    WriteCompleteCallback write_complete_cb_;
    HighWaterCallback high_water_cb_;
    LowWaterCallback low_water_cb_;
    CloseCallback close_cb_;
    ErrorCallback error_cb_;
    TimeoutCallback idle_timeout_cb_;
    TimeoutCallback assembly_timeout_cb_;

    std::shared_ptr<void> context_;
    uint32_t magic_{kAliveMagic};
    std::atomic<uint32_t>* destroy_magic_observer_{nullptr};
};

}  // namespace netguard_ctl
