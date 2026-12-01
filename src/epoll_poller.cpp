#include "netguard_ctl/epoll_poller.hpp"
#include "netguard_ctl/channel.hpp"
#include "netguard_ctl/event_loop.hpp"

#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>

namespace netguard_ctl {

EPollPoller::EPollPoller(EventLoop* owner_loop)
    : owner_loop_(owner_loop), events_(128) {
    epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        throw std::runtime_error(std::string("epoll_create1 failed: ") + std::strerror(errno));
    }
}

EPollPoller::~EPollPoller() {
    if (epoll_fd_ >= 0) {
        ::close(epoll_fd_);
        epoll_fd_ = -1;
    }
}

int EPollPoller::poll(int timeout_ms, std::vector<Channel*>* active_channels) {
    owner_loop_->assertInLoopThread();
    const int n = ::epoll_wait(
        epoll_fd_, events_.data(), static_cast<int>(events_.size()), timeout_ms);
    if (n > 0) {
        for (int i = 0; i < n; ++i) {
            auto* ch = static_cast<Channel*>(events_[static_cast<std::size_t>(i)].data.ptr);
            ch->setRevents(events_[static_cast<std::size_t>(i)].events);
            active_channels->push_back(ch);
        }
        if (static_cast<std::size_t>(n) == events_.size()) {
            events_.resize(events_.size() * 2);
        }
        return n;
    }
    if (n < 0 && errno != EINTR) {
        throw std::runtime_error(std::string("epoll_wait failed: ") + std::strerror(errno));
    }
    return 0;
}

void EPollPoller::updateChannel(Channel* channel) {
    owner_loop_->assertInLoopThread();
    {
        std::lock_guard<std::mutex> lk(thread_id_mutex_);
        last_update_thread_id_ = std::this_thread::get_id();
    }
    update_calls_.fetch_add(1, std::memory_order_release);

    if (!channel->isAddedToEpoll()) {
        if (!channel->isNoneEvent()) {
            epollCtl(EPOLL_CTL_ADD, channel);
            channel->setAddedToEpoll(true);
        }
    } else {
        if (channel->isNoneEvent()) {
            epollCtl(EPOLL_CTL_DEL, channel);
            channel->setAddedToEpoll(false);
        } else {
            epollCtl(EPOLL_CTL_MOD, channel);
        }
    }
}

void EPollPoller::removeChannel(Channel* channel) {
    owner_loop_->assertInLoopThread();
    if (channel->isAddedToEpoll()) {
        epollCtl(EPOLL_CTL_DEL, channel);
        channel->setAddedToEpoll(false);
    }
}

void EPollPoller::epollCtl(int op, Channel* channel) {
    struct epoll_event ev {};
    ev.events = channel->events();
    ev.data.ptr = channel;
    if (::epoll_ctl(epoll_fd_, op, channel->fd(), &ev) < 0) {
        if (op == EPOLL_CTL_DEL && (errno == ENOENT || errno == EBADF)) {
            return;
        }
        throw std::runtime_error(std::string("epoll_ctl failed: ") + std::strerror(errno));
    }
}

std::thread::id EPollPoller::lastUpdateThreadId() const {
    std::lock_guard<std::mutex> lk(thread_id_mutex_);
    return last_update_thread_id_;
}

}  // namespace netguard_ctl
