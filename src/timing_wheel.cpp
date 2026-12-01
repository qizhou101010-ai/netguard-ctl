#include "netguard_ctl/timing_wheel.hpp"

#include <stdexcept>

namespace netguard_ctl {

WheelNode::~WheelNode() {
    if (armed_ && wheel_ != nullptr) {
        wheel_->cancel(this);
    }
}

IntrusiveTimingWheel::IntrusiveTimingWheel(std::size_t wheel_size)
    : buckets_(wheel_size, nullptr) {
    if (wheel_size == 0) {
        throw std::invalid_argument("IntrusiveTimingWheel wheel_size must be > 0");
    }
}

IntrusiveTimingWheel::~IntrusiveTimingWheel() {
    auto detach_list = [](WheelNode*& head) {
        WheelNode* cur = head;
        while (cur != nullptr) {
            WheelNode* next = cur->next_;
            cur->wheel_ = nullptr;
            cur->prev_ = nullptr;
            cur->next_ = nullptr;
            cur->armed_ = false;
            cur->in_draining_ = false;
            cur->callback_ = nullptr;
            cur = next;
        }
        head = nullptr;
    };

    for (WheelNode*& head : buckets_) {
        detach_list(head);
    }
    detach_list(draining_head_);
    active_count_ = 0;
}

void IntrusiveTimingWheel::pushFront(WheelNode*& head, WheelNode* node) noexcept {
    node->prev_ = nullptr;
    node->next_ = head;
    if (head != nullptr) {
        head->prev_ = node;
    }
    head = node;
}

void IntrusiveTimingWheel::unlinkNode(WheelNode* node) noexcept {
    if (!node->armed_ || node->wheel_ != this) {
        return;
    }

    WheelNode*& head = node->in_draining_ ? draining_head_ : buckets_[node->bucket_idx_];
    if (node->prev_ != nullptr) {
        node->prev_->next_ = node->next_;
    } else if (head == node) {
        head = node->next_;
    }
    if (node->next_ != nullptr) {
        node->next_->prev_ = node->prev_;
    }

    node->prev_ = nullptr;
    node->next_ = nullptr;
    node->armed_ = false;
    node->in_draining_ = false;
    node->wheel_ = nullptr;
    if (active_count_ > 0) {
        --active_count_;
    }
}

void IntrusiveTimingWheel::schedule(WheelNode* node, uint64_t delay_ticks, WheelNode::Callback cb) {
    if (node == nullptr) {
        return;
    }
    if (node->armed_ && node->wheel_ != nullptr) {
        node->wheel_->cancel(node);
    }
    if (delay_ticks == 0) {
        delay_ticks = 1;
    }

    const std::size_t wheel_sz = buckets_.size();
    const uint64_t target_tick = current_tick_ + delay_ticks;
    const std::size_t bucket = static_cast<std::size_t>(target_tick % wheel_sz);
    const uint64_t rounds = (delay_ticks - 1) / wheel_sz;

    node->wheel_ = this;
    node->bucket_idx_ = bucket;
    node->remaining_rounds_ = rounds;
    node->armed_ = true;
    node->in_draining_ = false;
    node->callback_ = std::move(cb);

    pushFront(buckets_[bucket], node);
    ++active_count_;
}

void IntrusiveTimingWheel::cancel(WheelNode* node) noexcept {
    if (node == nullptr || !node->armed_ || node->wheel_ != this) {
        return;
    }
    unlinkNode(node);
    node->callback_ = nullptr;
}

void IntrusiveTimingWheel::advance(uint64_t ticks) {
    for (uint64_t i = 0; i < ticks; ++i) {
        tickOnce();
    }
}

void IntrusiveTimingWheel::tickOnce() {
    ++current_tick_;
    ++timer_ticks_applied_;

    const std::size_t slot = static_cast<std::size_t>(current_tick_ % buckets_.size());
    WheelNode* list = buckets_[slot];
    buckets_[slot] = nullptr;

    // Partition expired nodes into draining_head_ and re-insert multi-round nodes into buckets_[slot].
    WheelNode* cur = list;
    while (cur != nullptr) {
        WheelNode* next = cur->next_;
        cur->prev_ = nullptr;
        cur->next_ = nullptr;

        if (cur->remaining_rounds_ > 0) {
            --cur->remaining_rounds_;
            cur->in_draining_ = false;
            pushFront(buckets_[slot], cur);
        } else {
            cur->in_draining_ = true;
            pushFront(draining_head_, cur);
        }
        cur = next;
    }

    // Drain expired nodes. Because draining_head_ is tracked on the wheel,
    // any callback that cancels itself or another node in the exact same slot
    // safely unlinks it in O(1) before the loop reaches it.
    while (draining_head_ != nullptr) {
        WheelNode* node = draining_head_;
        unlinkNode(node);
        WheelNode::Callback cb = std::move(node->callback_);
        node->callback_ = nullptr;
        if (cb) {
            cb();
        }
    }
}

}  // namespace netguard_ctl
