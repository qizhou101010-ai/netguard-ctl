#pragma once

#include "netguard_ctl/event_loop.hpp"

#include <condition_variable>
#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace netguard_ctl {

// Owns a dedicated std::thread running a single EventLoop, with optional Linux CPU pinning.
class EventLoopThread {
public:
    using ThreadInitCallback = std::function<void(EventLoop*)>;

    explicit EventLoopThread(EventLoopOptions options = {},
                             std::string name = {},
                             int pin_cpu = -1,
                             ThreadInitCallback init_cb = {});
    ~EventLoopThread();

    EventLoopThread(const EventLoopThread&) = delete;
    EventLoopThread& operator=(const EventLoopThread&) = delete;

    EventLoop* startLoop();
    void stopAndJoin();

    [[nodiscard]] EventLoop* loop() const noexcept { return loop_; }
    [[nodiscard]] const std::string& name() const noexcept { return name_; }

    static bool pinCurrentThreadToCpu(int cpu_id);

private:
    void threadFunc();

    EventLoopOptions options_;
    std::string name_;
    int pin_cpu_{-1};
    ThreadInitCallback init_cb_;

    EventLoop* loop_{nullptr};
    bool started_{false};
    bool joined_{false};
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable cv_;
};

// Fixed-size pool of Sub-Reactor EventLoopThreads with round-robin dispatch.
// When num_threads == 0, operates in R1 (single-Reactor) mode returning base_loop.
class EventLoopThreadPool {
public:
    explicit EventLoopThreadPool(EventLoop* base_loop,
                                 EventLoopOptions sub_options = {});
    ~EventLoopThreadPool();

    EventLoopThreadPool(const EventLoopThreadPool&) = delete;
    EventLoopThreadPool& operator=(const EventLoopThreadPool&) = delete;

    void setThreadNum(std::size_t num_threads) { num_threads_ = num_threads; }
    void setCpuPinList(std::vector<int> cpu_ids) { cpu_pins_ = std::move(cpu_ids); }

    void start(const EventLoopThread::ThreadInitCallback& init_cb = {});
    void stopAndJoinAll();

    // Round-robin selection (called on main Reactor thread).
    EventLoop* getNextLoop();

    // Return index (0..N-1 for Sub-Reactors, or 0 for R1 base_loop).
    std::size_t getNextLoopIndex(EventLoop** out_loop);

    [[nodiscard]] std::vector<EventLoop*> allSubLoops() const;
    [[nodiscard]] std::size_t numThreads() const noexcept { return num_threads_; }

private:
    EventLoop* base_loop_;
    EventLoopOptions sub_options_;
    std::size_t num_threads_{0};
    std::vector<int> cpu_pins_;
    std::size_t next_{0};
    bool started_{false};

    std::vector<std::unique_ptr<EventLoopThread>> threads_;
    std::vector<EventLoop*> loops_;
};

}  // namespace netguard_ctl
