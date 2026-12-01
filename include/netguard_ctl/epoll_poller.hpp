#pragma once

#include <sys/epoll.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <thread>
#include <vector>

namespace netguard_ctl {

class Channel;
class EventLoop;

// Linux epoll wrapper strictly owned by a single EventLoop thread.
class EPollPoller {
public:
    explicit EPollPoller(EventLoop* owner_loop);
    ~EPollPoller();

    EPollPoller(const EPollPoller&) = delete;
    EPollPoller& operator=(const EPollPoller&) = delete;

    // Wait for events up to timeout_ms and append ready Channel* to active_channels.
    // Returns number of events received (>= 0).
    int poll(int timeout_ms, std::vector<Channel*>* active_channels);

    void updateChannel(Channel* channel);
    void removeChannel(Channel* channel);

    [[nodiscard]] std::thread::id lastUpdateThreadId() const;
    [[nodiscard]] uint64_t updateChannelCalls() const noexcept {
        return update_calls_.load(std::memory_order_acquire);
    }

private:
    void epollCtl(int op, Channel* channel);

    EventLoop* owner_loop_;
    int epoll_fd_{-1};
    std::vector<struct epoll_event> events_;

    mutable std::mutex thread_id_mutex_;
    std::thread::id last_update_thread_id_{};
    std::atomic<uint64_t> update_calls_{0};
};

}  // namespace netguard_ctl
