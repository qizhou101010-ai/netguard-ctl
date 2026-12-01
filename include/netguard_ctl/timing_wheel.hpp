#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <vector>

namespace netguard_ctl {

class IntrusiveTimingWheel;

// Intrusive doubly-linked timer node embedded directly inside connection objects.
// - Zero heap allocation on schedule/reschedule/cancel.
// - O(1) cancel is safe even when invoked from inside another node's timeout callback
//   that belongs to the exact same expiring wheel slot.
class WheelNode {
public:
    using Callback = std::function<void()>;

    WheelNode() = default;
    ~WheelNode();

    WheelNode(const WheelNode&) = delete;
    WheelNode& operator=(const WheelNode&) = delete;

    [[nodiscard]] bool isArmed() const noexcept { return armed_; }

private:
    friend class IntrusiveTimingWheel;

    IntrusiveTimingWheel* wheel_{nullptr};
    WheelNode* prev_{nullptr};
    WheelNode* next_{nullptr};
    std::size_t bucket_idx_{0};
    uint64_t remaining_rounds_{0};
    bool armed_{false};
    bool in_draining_{false};
    Callback callback_;
};

// Single-threaded O(1) intrusive hashed timing wheel.
// Can be driven either by EventLoop's timerfd expirations or directly by fake ticks in unit tests.
class IntrusiveTimingWheel {
public:
    explicit IntrusiveTimingWheel(std::size_t wheel_size = 512);
    ~IntrusiveTimingWheel();

    IntrusiveTimingWheel(const IntrusiveTimingWheel&) = delete;
    IntrusiveTimingWheel& operator=(const IntrusiveTimingWheel&) = delete;

    // Schedule (or reschedule) node to fire after delay_ticks ticks (delay_ticks == 0 treated as 1).
    void schedule(WheelNode* node, uint64_t delay_ticks, WheelNode::Callback cb);

    // O(1) cancel; safe both when node is in a regular bucket or in the currently draining bucket.
    void cancel(WheelNode* node) noexcept;

    // Advance the wheel by `ticks` steps (applying each slot's expirations in order).
    void advance(uint64_t ticks);

    [[nodiscard]] uint64_t currentTick() const noexcept { return current_tick_; }
    [[nodiscard]] uint64_t timerTicksApplied() const noexcept { return timer_ticks_applied_; }
    [[nodiscard]] std::size_t activeCount() const noexcept { return active_count_; }

private:
    void tickOnce();
    void unlinkNode(WheelNode* node) noexcept;
    void pushFront(WheelNode*& head, WheelNode* node) noexcept;

    std::vector<WheelNode*> buckets_;
    WheelNode* draining_head_{nullptr};
    uint64_t current_tick_{0};
    uint64_t timer_ticks_applied_{0};
    std::size_t active_count_{0};
};

}  // namespace netguard_ctl
