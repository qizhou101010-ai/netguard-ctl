#pragma once

#include <sys/epoll.h>

#include <cstdint>
#include <functional>
#include <memory>

namespace netguard_ctl {

class EventLoop;

// Wraps a single file descriptor's epoll registration, weak_ptr lifetime tie,
// and pending_ready_ quantum dispatch inside its owning EventLoop thread.
class Channel {
public:
    using EventCallback = std::function<void()>;

    static constexpr uint8_t kPendingRead = 1U;
    static constexpr uint8_t kPendingWrite = 2U;

    Channel(EventLoop* loop, int fd, bool edge_triggered = true);
    ~Channel();

    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;

    void setReadCallback(EventCallback cb) { read_callback_ = std::move(cb); }
    void setWriteCallback(EventCallback cb) { write_callback_ = std::move(cb); }
    void setCloseCallback(EventCallback cb) { close_callback_ = std::move(cb); }
    void setErrorCallback(EventCallback cb) { error_callback_ = std::move(cb); }

    // Tie this Channel to its owner (e.g. TcpConnection) via weak_ptr so the owner
    // stays alive for the full duration of handleEvent() / handlePendingReady().
    void tie(const std::shared_ptr<void>& obj);

    void handleEvent();
    void handlePendingReady(uint8_t mask);

    void enableReading();
    void disableReading();
    void enableWriting();
    void disableWriting();
    void disableAll();
    void remove();

    [[nodiscard]] int fd() const noexcept { return fd_; }
    [[nodiscard]] uint32_t events() const noexcept { return events_; }
    [[nodiscard]] uint32_t revents() const noexcept { return revents_; }
    void setRevents(uint32_t revents) noexcept { revents_ = revents; }

    [[nodiscard]] bool isNoneEvent() const noexcept { return events_ == 0; }
    [[nodiscard]] bool isReading() const noexcept { return (events_ & EPOLLIN) != 0; }
    [[nodiscard]] bool isWriting() const noexcept { return (events_ & EPOLLOUT) != 0; }
    [[nodiscard]] bool isEdgeTriggered() const noexcept { return edge_triggered_; }

    [[nodiscard]] bool isAddedToEpoll() const noexcept { return added_to_epoll_; }
    void setAddedToEpoll(bool added) noexcept { added_to_epoll_ = added; }

    [[nodiscard]] EventLoop* ownerLoop() const noexcept { return loop_; }

    // Used by EventLoop to deduplicate pending_ready_ entries.
    [[nodiscard]] uint8_t pendingMask() const noexcept { return pending_mask_; }
    void setPendingMask(uint8_t m) noexcept { pending_mask_ = m; }

private:
    void update();
    void handleEventWithGuard();
    void handlePendingReadyWithGuard(uint8_t mask);

    EventLoop* loop_;
    const int fd_;
    const bool edge_triggered_;

    uint32_t events_{0};
    uint32_t revents_{0};
    bool added_to_epoll_{false};
    bool removed_{false};
    uint8_t pending_mask_{0};

    std::weak_ptr<void> tie_;
    bool tied_{false};

    EventCallback read_callback_;
    EventCallback write_callback_;
    EventCallback close_callback_;
    EventCallback error_callback_;
};

}  // namespace netguard_ctl
