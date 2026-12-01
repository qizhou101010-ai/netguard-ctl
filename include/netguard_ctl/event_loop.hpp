#pragma once

#include "netguard_ctl/timing_wheel.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace netguard_ctl {

class Channel;
class EPollPoller;

struct EventLoopOptions {
    // timerfd tick interval in ms. Set to 0 to disable timerfd (for pure fake-clock wheel tests).
    uint32_t timer_tick_ms = 50;
    std::size_t wheel_size = 512;
};

// One-Loop-Per-Thread event loop implementing the frozen 6-step ET + pending_ready_ contract:
//   1. Block in epoll_wait only when pending_ready_ and pending functors are empty and !quit.
//   2. Dispatch active channels (each connection capped at 1 read quantum + 1 write quantum).
//   3. timerfd (level-triggered) reads uint64 expirations and advances timing wheel by all ticks.
//   4. Swap and run functors queued prior to this batch; newly queued functors wait for next batch.
//   5. Process one quantum of pending_ready_, then next iteration calls epoll_wait(0).
//   6. loop() exits only when quit_ is set AND pending functors queue is empty.
class EventLoop {
public:
    using Functor = std::function<void()>;

    explicit EventLoop(EventLoopOptions options = {});
    ~EventLoop();

    EventLoop(const EventLoop&) = delete;
    EventLoop& operator=(const EventLoop&) = delete;

    void loop();
    void quit();

    // Execute immediately if called in loop thread; otherwise queue + wakeup.
    void runInLoop(Functor cb);

    // Always append to pending functors queue and ring eventfd doorbell if cross-thread
    // or inside doPendingFunctors() or quitting. Never elides doorbell when queue non-empty.
    void queueInLoop(Functor cb);

    // Block caller until cb finishes running in loop thread (cannot be called on dead loop).
    void runInLoopSync(Functor cb);

    void wakeup();

    void updateChannel(Channel* channel);
    void removeChannel(Channel* channel);

    // Enqueue a channel for next quantum dispatch in pending_ready_. Loop-thread only.
    void enqueuePendingReady(Channel* channel, uint8_t mask, bool backoff = false);

    // Re-arm / configure timerfd tick interval (loop-thread only, or before loop() starts).
    void setTimerTickMs(uint32_t tick_ms);

    // Manually advance timing wheel ticks (for fake-clock unit tests, loop-thread only).
    void advanceWheelTicks(uint64_t ticks);

    [[nodiscard]] IntrusiveTimingWheel& timingWheel() noexcept { return timing_wheel_; }
    [[nodiscard]] const IntrusiveTimingWheel& timingWheel() const noexcept { return timing_wheel_; }

    [[nodiscard]] bool isInLoopThread() const noexcept {
        return std::this_thread::get_id() == thread_id_;
    }
    void assertInLoopThread() const;

    [[nodiscard]] std::thread::id threadId() const noexcept { return thread_id_; }
    [[nodiscard]] bool isLooping() const noexcept {
        return looping_.load(std::memory_order_acquire);
    }

    // Observability for C3 / C4 tests (TSan-safe).
    [[nodiscard]] uint64_t timerTicksApplied() const noexcept {
        return timer_ticks_applied_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t pollIterations() const noexcept {
        return poll_iterations_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::thread::id lastUpdateChannelThreadId() const;
    [[nodiscard]] uint64_t updateChannelCalls() const noexcept;

    [[nodiscard]] uint32_t timerTickMs() const noexcept { return timer_tick_ms_; }

    // Set optional callback invoked once per timer tick advance (for C1 EMFILE timer check).
    void setOnTimerTickCallback(std::function<void(uint64_t)> cb);

    // Ensure SIGPIPE is ignored process-wide.
    static void ignoreSigPipeOnce();

private:
    struct PendingReadyEntry {
        Channel* channel{nullptr};
        uint8_t mask{0};
        bool backoff{false};
    };

    void handleWakeupRead();
    void handleTimerRead();
    void doPendingFunctors();
    void dispatchPendingReady();
    [[nodiscard]] bool hasPendingFunctors() const;
    [[nodiscard]] bool hasNonBackoffPendingReady() const noexcept;
    void setupTimerFd(uint32_t tick_ms);

    const std::thread::id thread_id_;
    std::unique_ptr<EPollPoller> poller_;

    int wakeup_fd_{-1};
    std::unique_ptr<Channel> wakeup_channel_;

    int timer_fd_{-1};
    std::unique_ptr<Channel> timer_channel_;
    uint32_t timer_tick_ms_{50};
    IntrusiveTimingWheel timing_wheel_;
    std::atomic<uint64_t> timer_ticks_applied_{0};
    std::function<void(uint64_t)> on_timer_tick_cb_;

    std::atomic<bool> looping_{false};
    std::atomic<bool> quit_{false};
    std::atomic<uint64_t> poll_iterations_{0};
    bool calling_pending_functors_{false};

    std::vector<Channel*> active_channels_;
    std::vector<PendingReadyEntry> pending_ready_;
    std::vector<PendingReadyEntry> dispatching_ready_;
    std::vector<PendingReadyEntry>* current_pending_batch_{nullptr};

    mutable std::mutex functor_mutex_;
    std::vector<Functor> pending_functors_;
    std::vector<Functor> executing_functors_;
};

}  // namespace netguard_ctl
