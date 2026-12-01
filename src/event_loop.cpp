#include "netguard_ctl/event_loop.hpp"
#include "netguard_ctl/channel.hpp"
#include "netguard_ctl/epoll_poller.hpp"

#include <sys/eventfd.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string>

namespace netguard_ctl {

void EventLoop::ignoreSigPipeOnce() {
    static std::once_flag flag;
    std::call_once(flag, []() { ::signal(SIGPIPE, SIG_IGN); });
}

EventLoop::EventLoop(EventLoopOptions options)
    : thread_id_(std::this_thread::get_id()),
      poller_(std::make_unique<EPollPoller>(this)),
      timer_tick_ms_(options.timer_tick_ms),
      timing_wheel_(options.wheel_size) {
    ignoreSigPipeOnce();

    // Level-triggered eventfd (EFD_NONBLOCK | EFD_CLOEXEC, without EFD_SEMAPHORE).
    wakeup_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wakeup_fd_ < 0) {
        throw std::runtime_error(std::string("eventfd failed: ") + std::strerror(errno));
    }
    wakeup_channel_ = std::make_unique<Channel>(this, wakeup_fd_, /*edge_triggered=*/false);
    wakeup_channel_->setReadCallback([this]() { handleWakeupRead(); });
    wakeup_channel_->enableReading();

    setupTimerFd(timer_tick_ms_);
}

EventLoop::~EventLoop() {
    if (timer_channel_) {
        timer_channel_->disableAll();
        timer_channel_->remove();
        timer_channel_.reset();
    }
    if (timer_fd_ >= 0) {
        ::close(timer_fd_);
        timer_fd_ = -1;
    }

    if (wakeup_channel_) {
        wakeup_channel_->disableAll();
        wakeup_channel_->remove();
        wakeup_channel_.reset();
    }
    if (wakeup_fd_ >= 0) {
        ::close(wakeup_fd_);
        wakeup_fd_ = -1;
    }
}

void EventLoop::setupTimerFd(uint32_t tick_ms) {
    timer_tick_ms_ = tick_ms;

    if (timer_channel_) {
        timer_channel_->disableAll();
        timer_channel_->remove();
        timer_channel_.reset();
    }
    if (timer_fd_ >= 0) {
        ::close(timer_fd_);
        timer_fd_ = -1;
    }

    if (tick_ms == 0) {
        return;
    }

    // Level-triggered timerfd.
    timer_fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (timer_fd_ < 0) {
        throw std::runtime_error(std::string("timerfd_create failed: ") + std::strerror(errno));
    }

    struct itimerspec its {};
    its.it_interval.tv_sec = static_cast<time_t>(tick_ms / 1000U);
    its.it_interval.tv_nsec = static_cast<long>((tick_ms % 1000U) * 1000000UL);
    its.it_value = its.it_interval;

    if (::timerfd_settime(timer_fd_, 0, &its, nullptr) < 0) {
        ::close(timer_fd_);
        timer_fd_ = -1;
        throw std::runtime_error(std::string("timerfd_settime failed: ") + std::strerror(errno));
    }

    timer_channel_ = std::make_unique<Channel>(this, timer_fd_, /*edge_triggered=*/false);
    timer_channel_->setReadCallback([this]() { handleTimerRead(); });
    timer_channel_->enableReading();
}

void EventLoop::setTimerTickMs(uint32_t tick_ms) {
    assertInLoopThread();
    setupTimerFd(tick_ms);
}

void EventLoop::advanceWheelTicks(uint64_t ticks) {
    assertInLoopThread();
    if (ticks == 0) {
        return;
    }
    timing_wheel_.advance(ticks);
    timer_ticks_applied_.fetch_add(ticks, std::memory_order_release);
    if (on_timer_tick_cb_) {
        on_timer_tick_cb_(ticks);
    }
}

void EventLoop::setOnTimerTickCallback(std::function<void(uint64_t)> cb) {
    assertInLoopThread();
    on_timer_tick_cb_ = std::move(cb);
}

void EventLoop::assertInLoopThread() const {
    if (!isInLoopThread()) {
        throw std::logic_error("EventLoop method called from non-owning thread");
    }
}

void EventLoop::loop() {
    assertInLoopThread();
    looping_.store(true, std::memory_order_release);

    while (true) {
        // Step 6: quit only returns when quit_ is set AND pending functors queue is empty.
        if (quit_.load(std::memory_order_acquire) && !hasPendingFunctors()) {
            break;
        }

        // Step 1: Block in epoll_wait only when pending_ready_, pending functors, and quit are clear.
        int timeout_ms = 10000;
        if (quit_.load(std::memory_order_acquire) || hasPendingFunctors()) {
            timeout_ms = 0;
        } else if (!pending_ready_.empty()) {
            timeout_ms = hasNonBackoffPendingReady() ? 0 : 5;
        }

        active_channels_.clear();
        poller_->poll(timeout_ms, &active_channels_);

        // Steps 2 & 3: Handle active channels (1 read/write quantum per connection; LT timerfd/eventfd).
        for (Channel* ch : active_channels_) {
            ch->handleEvent();
        }

        // Step 4: Swap and execute functors queued prior to this batch.
        doPendingFunctors();

        // Step 5: Process one quantum for pending_ready_; re-enqueued channels wait for next epoll_wait(0).
        if (!pending_ready_.empty()) {
            dispatchPendingReady();
        }

        poll_iterations_.fetch_add(1, std::memory_order_release);
    }

    looping_.store(false, std::memory_order_release);
}

void EventLoop::quit() {
    quit_.store(true, std::memory_order_release);
    if (!isInLoopThread()) {
        wakeup();
    }
}

void EventLoop::runInLoop(Functor cb) {
    if (isInLoopThread()) {
        cb();
    } else {
        queueInLoop(std::move(cb));
    }
}

void EventLoop::queueInLoop(Functor cb) {
    const bool in_loop = isInLoopThread();
    {
        std::lock_guard<std::mutex> lk(functor_mutex_);
        pending_functors_.push_back(std::move(cb));
    }

    // Contract C3: Unlock BEFORE ringing eventfd; ALWAYS ring on cross-thread queueInLoop
    // (never elide doorbell when queue was already non-empty). Also ring if queued inside
    // doPendingFunctors() or while quitting so the wakeup is guaranteed observable.
    if (!in_loop || calling_pending_functors_ || quit_.load(std::memory_order_acquire)) {
        wakeup();
    }
}

void EventLoop::runInLoopSync(Functor cb) {
    if (isInLoopThread()) {
        cb();
        return;
    }
    struct SyncState {
        std::mutex m;
        std::condition_variable cv;
        bool done{false};
    };
    auto state = std::make_shared<SyncState>();
    queueInLoop([state, fn = std::move(cb)]() {
        fn();
        std::lock_guard<std::mutex> lk(state->m);
        state->done = true;
        state->cv.notify_one();
    });
    std::unique_lock<std::mutex> lk(state->m);
    state->cv.wait(lk, [&]() { return state->done; });
}

void EventLoop::wakeup() {
    const uint64_t one = 1;
    while (true) {
        const ssize_t n = ::write(wakeup_fd_, &one, sizeof(one));
        if (n == sizeof(one)) {
            return;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            // EAGAIN means counter is already saturated (non-zero); doorbell is still armed.
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            }
        }
        return;
    }
}

void EventLoop::handleWakeupRead() {
    uint64_t count = 0;
    while (true) {
        const ssize_t n = ::read(wakeup_fd_, &count, sizeof(count));
        if (n >= 0 || errno != EINTR) {
            break;
        }
    }
}

void EventLoop::handleTimerRead() {
    uint64_t expirations = 0;
    while (true) {
        const ssize_t n = ::read(timer_fd_, &expirations, sizeof(expirations));
        if (n == sizeof(expirations)) {
            if (expirations > 0) {
                timing_wheel_.advance(expirations);
                timer_ticks_applied_.fetch_add(expirations, std::memory_order_release);
                if (on_timer_tick_cb_) {
                    on_timer_tick_cb_(expirations);
                }
            }
            return;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return;
    }
}

void EventLoop::updateChannel(Channel* channel) {
    assertInLoopThread();
    poller_->updateChannel(channel);
}

void EventLoop::removeChannel(Channel* channel) {
    assertInLoopThread();
    // Scrub channel from both queued pending_ready_ and any actively dispatching batch.
    for (auto& entry : pending_ready_) {
        if (entry.channel == channel) {
            entry.channel = nullptr;
            entry.mask = 0;
        }
    }
    if (current_pending_batch_ != nullptr) {
        for (auto& entry : *current_pending_batch_) {
            if (entry.channel == channel) {
                entry.channel = nullptr;
                entry.mask = 0;
            }
        }
    }
    channel->setPendingMask(0);
    poller_->removeChannel(channel);
}

void EventLoop::enqueuePendingReady(Channel* channel, uint8_t mask, bool backoff) {
    assertInLoopThread();
    if (channel == nullptr || mask == 0) {
        return;
    }
    if (channel->pendingMask() != 0) {
        for (auto& entry : pending_ready_) {
            if (entry.channel == channel) {
                entry.mask |= mask;
                entry.backoff = entry.backoff && backoff;
                channel->setPendingMask(entry.mask);
                return;
            }
        }
    }
    channel->setPendingMask(mask);
    pending_ready_.push_back(PendingReadyEntry{channel, mask, backoff});
}

void EventLoop::doPendingFunctors() {
    executing_functors_.clear();
    calling_pending_functors_ = true;
    {
        std::lock_guard<std::mutex> lk(functor_mutex_);
        executing_functors_.swap(pending_functors_);
    }

    for (auto& fn : executing_functors_) {
        fn();
    }
    executing_functors_.clear();
    calling_pending_functors_ = false;
}

void EventLoop::dispatchPendingReady() {
    dispatching_ready_.clear();
    dispatching_ready_.swap(pending_ready_);

    for (auto& entry : dispatching_ready_) {
        if (entry.channel != nullptr) {
            entry.channel->setPendingMask(0);
        }
    }

    current_pending_batch_ = &dispatching_ready_;
    struct BatchGuard {
        std::vector<PendingReadyEntry>** slot;
        ~BatchGuard() { *slot = nullptr; }
    } guard{&current_pending_batch_};

    for (std::size_t i = 0; i < dispatching_ready_.size(); ++i) {
        Channel* ch = dispatching_ready_[i].channel;
        const uint8_t mask = dispatching_ready_[i].mask;
        if (ch == nullptr || mask == 0) {
            continue;
        }
        ch->handlePendingReady(mask);
    }
    dispatching_ready_.clear();
}

bool EventLoop::hasPendingFunctors() const {
    std::lock_guard<std::mutex> lk(functor_mutex_);
    return !pending_functors_.empty();
}

bool EventLoop::hasNonBackoffPendingReady() const noexcept {
    for (const auto& entry : pending_ready_) {
        if (entry.channel != nullptr && !entry.backoff) {
            return true;
        }
    }
    return false;
}

std::thread::id EventLoop::lastUpdateChannelThreadId() const {
    return poller_->lastUpdateThreadId();
}

uint64_t EventLoop::updateChannelCalls() const noexcept {
    return poller_->updateChannelCalls();
}

}  // namespace netguard_ctl
