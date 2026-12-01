#include "netguard_ctl/channel.hpp"
#include "netguard_ctl/event_loop.hpp"

#include <cassert>

namespace netguard_ctl {

Channel::Channel(EventLoop* loop, int fd, bool edge_triggered)
    : loop_(loop), fd_(fd), edge_triggered_(edge_triggered) {}

Channel::~Channel() {
    assert(!added_to_epoll_);
}

void Channel::tie(const std::shared_ptr<void>& obj) {
    tie_ = obj;
    tied_ = true;
}

void Channel::enableReading() {
    if (edge_triggered_) {
        events_ |= (EPOLLIN | EPOLLRDHUP | EPOLLET);
    } else {
        events_ |= EPOLLIN;
    }
    update();
}

void Channel::disableReading() {
    events_ &= ~(EPOLLIN | EPOLLRDHUP);
    if ((events_ & (EPOLLIN | EPOLLOUT | EPOLLPRI)) == 0) {
        events_ = 0;
    }
    update();
}

void Channel::enableWriting() {
    if (edge_triggered_) {
        events_ |= (EPOLLOUT | EPOLLET);
    } else {
        events_ |= EPOLLOUT;
    }
    update();
}

void Channel::disableWriting() {
    events_ &= ~EPOLLOUT;
    if ((events_ & (EPOLLIN | EPOLLOUT | EPOLLPRI)) == 0) {
        events_ = 0;
    }
    update();
}

void Channel::disableAll() {
    events_ = 0;
    update();
}

void Channel::remove() {
    removed_ = true;
    loop_->removeChannel(this);
}

void Channel::update() {
    removed_ = false;
    loop_->updateChannel(this);
}

void Channel::handleEvent() {
    if (tied_) {
        std::shared_ptr<void> guard = tie_.lock();
        if (!guard) {
            return;
        }
        handleEventWithGuard();
    } else {
        handleEventWithGuard();
    }
}

void Channel::handleEventWithGuard() {
    // Contract C1: When EPOLLIN | EPOLLRDHUP | EPOLLERR arrive together,
    // drain kernel receive bytes first before handling half-close or error.
    if (revents_ & (EPOLLIN | EPOLLPRI | EPOLLRDHUP)) {
        if (read_callback_) {
            read_callback_();
        }
    }

    if (removed_) {
        return;
    }

    if (revents_ & EPOLLOUT) {
        if (write_callback_) {
            write_callback_();
        }
    }

    if (removed_) {
        return;
    }

    if (revents_ & EPOLLERR) {
        // Defer error tear-down if we still have unread buffered bytes queued for next quantum.
        if ((pending_mask_ & kPendingRead) == 0 && error_callback_) {
            error_callback_();
        }
    }

    if (removed_) {
        return;
    }

    if ((revents_ & EPOLLHUP) && !(revents_ & EPOLLIN)) {
        if ((pending_mask_ & kPendingRead) == 0 && close_callback_) {
            close_callback_();
        }
    }
}

void Channel::handlePendingReady(uint8_t mask) {
    if (tied_) {
        std::shared_ptr<void> guard = tie_.lock();
        if (!guard) {
            return;
        }
        handlePendingReadyWithGuard(mask);
    } else {
        handlePendingReadyWithGuard(mask);
    }
}

void Channel::handlePendingReadyWithGuard(uint8_t mask) {
    if ((mask & kPendingRead) != 0) {
        if (!removed_ && isReading() && read_callback_) {
            read_callback_();
        }
    }

    if ((mask & kPendingWrite) != 0) {
        // Write-quantum re-enqueue does NOT require EPOLLOUT to be armed, and remains valid
        // even after peer half-close disables EPOLLIN (leaving epoll events_ == 0).
        if (!removed_ && write_callback_) {
            write_callback_();
        }
    }
}

}  // namespace netguard_ctl
