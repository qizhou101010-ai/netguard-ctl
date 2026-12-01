#include "netguard_ctl/event_loop_thread.hpp"

#include <pthread.h>
#include <sched.h>

namespace netguard_ctl {

bool EventLoopThread::pinCurrentThreadToCpu(int cpu_id) {
    if (cpu_id < 0) {
        return true;
    }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu_id, &set);
    return ::pthread_setaffinity_np(::pthread_self(), sizeof(set), &set) == 0;
}

EventLoopThread::EventLoopThread(EventLoopOptions options,
                                 std::string name,
                                 int pin_cpu,
                                 ThreadInitCallback init_cb)
    : options_(options),
      name_(std::move(name)),
      pin_cpu_(pin_cpu),
      init_cb_(std::move(init_cb)) {}

EventLoopThread::~EventLoopThread() {
    stopAndJoin();
}

EventLoop* EventLoopThread::startLoop() {
    started_ = true;
    thread_ = std::thread([this]() { threadFunc(); });

    std::unique_lock<std::mutex> lk(mutex_);
    cv_.wait(lk, [this]() { return loop_ != nullptr; });
    return loop_;
}

void EventLoopThread::stopAndJoin() {
    if (!started_ || joined_) {
        return;
    }
    {
        // Hold mutex_ across loop_->quit() so threadFunc() cannot exit and destroy
        // EventLoop (closing wakeup_fd_) while wakeup() is writing to wakeup_fd_.
        std::lock_guard<std::mutex> lk(mutex_);
        if (loop_ != nullptr) {
            loop_->quit();
        }
    }
    if (thread_.joinable()) {
        thread_.join();
    }
    joined_ = true;
}

void EventLoopThread::threadFunc() {
    if (pin_cpu_ >= 0) {
        pinCurrentThreadToCpu(pin_cpu_);
    }

    EventLoop loop(options_);
    if (init_cb_) {
        init_cb_(&loop);
    }

    {
        std::lock_guard<std::mutex> lk(mutex_);
        loop_ = &loop;
        cv_.notify_one();
    }

    loop.loop();

    {
        std::lock_guard<std::mutex> lk(mutex_);
        loop_ = nullptr;
    }
}

EventLoopThreadPool::EventLoopThreadPool(EventLoop* base_loop, EventLoopOptions sub_options)
    : base_loop_(base_loop), sub_options_(sub_options) {}

EventLoopThreadPool::~EventLoopThreadPool() {
    stopAndJoinAll();
}

void EventLoopThreadPool::start(const EventLoopThread::ThreadInitCallback& init_cb) {
    base_loop_->assertInLoopThread();
    if (started_) {
        return;
    }
    started_ = true;
    for (std::size_t i = 0; i < num_threads_; ++i) {
        int pin = -1;
        if (i < cpu_pins_.size()) {
            pin = cpu_pins_[i];
        }
        auto t = std::make_unique<EventLoopThread>(
            sub_options_, "sub-reactor-" + std::to_string(i), pin, init_cb);
        EventLoop* lp = t->startLoop();
        threads_.push_back(std::move(t));
        loops_.push_back(lp);
    }
    if (num_threads_ == 0 && init_cb) {
        init_cb(base_loop_);
    }
}

void EventLoopThreadPool::stopAndJoinAll() {
    for (auto& t : threads_) {
        if (t) {
            t->stopAndJoin();
        }
    }
    threads_.clear();
    loops_.clear();
    started_ = false;
}

EventLoop* EventLoopThreadPool::getNextLoop() {
    EventLoop* lp = nullptr;
    getNextLoopIndex(&lp);
    return lp;
}

std::size_t EventLoopThreadPool::getNextLoopIndex(EventLoop** out_loop) {
    if (loops_.empty()) {
        if (out_loop != nullptr) {
            *out_loop = base_loop_;
        }
        return 0;
    }
    const std::size_t idx = next_;
    next_ = (next_ + 1) % loops_.size();
    if (out_loop != nullptr) {
        *out_loop = loops_[idx];
    }
    return idx;
}

std::vector<EventLoop*> EventLoopThreadPool::allSubLoops() const {
    return loops_;
}

}  // namespace netguard_ctl
