#include "netguard_ctl/async_logger.hpp"
#include "netguard_ctl/event_loop_thread.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <stdexcept>

namespace netguard_ctl {

namespace {

uint64_t monotonicNowNs() noexcept {
    struct timespec ts {};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

const char* levelToStr(uint8_t lvl) noexcept {
    switch (static_cast<LogLevel>(lvl)) {
        case LogLevel::kWarn:
            return "WARN";
        case LogLevel::kError:
            return "ERROR";
        case LogLevel::kInfo:
        default:
            return "INFO";
    }
}

void writeAllFd(int fd, const char* data, std::size_t len, bool do_fsync) noexcept {
    if (fd < 0 || len == 0) {
        return;
    }
    std::size_t off = 0;
    while (off < len) {
        const ssize_t n = ::write(fd, data + off, len - off);
        if (n > 0) {
            off += static_cast<std::size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (do_fsync) {
        ::fsync(fd);
    }
}

}  // namespace

AsyncLogger::AsyncLogger(LoggerConfig config)
    : config_(std::move(config)) {
    if (config_.mode != LogMode::kOff && !config_.file_path.empty()) {
        file_fd_ = ::open(config_.file_path.c_str(),
                          O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC,
                          0644);
        if (file_fd_ < 0) {
            throw std::runtime_error(
                "AsyncLogger failed to open " + config_.file_path + ": " + std::strerror(errno));
        }
    }

    if (config_.mode == LogMode::kAsync) {
        notify_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (notify_fd_ < 0) {
            if (file_fd_ >= 0) {
                ::close(file_fd_);
                file_fd_ = -1;
            }
            throw std::runtime_error(std::string("AsyncLogger eventfd failed: ") +
                                     std::strerror(errno));
        }
    }
}

AsyncLogger::~AsyncLogger() {
    stop();
    if (notify_fd_ >= 0) {
        ::close(notify_fd_);
        notify_fd_ = -1;
    }
    if (file_fd_ >= 0) {
        ::close(file_fd_);
        file_fd_ = -1;
    }
}

std::size_t AsyncLogger::registerProducer() {
    if (started_.load(std::memory_order_acquire)) {
        throw std::logic_error("registerProducer() must be called before start()");
    }
    const std::size_t id = queues_.size();
    queues_.push_back(std::make_unique<SpscQueue<LogRecord>>(config_.queue_capacity));
    return id;
}

void AsyncLogger::setConsumerPaused(bool paused) noexcept {
    consumer_paused_.store(paused, std::memory_order_release);
    if (!paused) {
        ringDoorbell();
    }
}

void AsyncLogger::start() {
    if (started_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    if (config_.mode == LogMode::kAsync) {
        consumer_thread_ = std::thread([this]() { consumerLoop(); });
    }
}

void AsyncLogger::stop() {
    if (stop_called_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    // Contract C3: Release-store producers_done_ = true BEFORE ringing consumer doorbell.
    producers_done_.store(true, std::memory_order_release);
    consumer_paused_.store(false, std::memory_order_release);
    ringDoorbell();

    if (consumer_thread_.joinable()) {
        consumer_thread_.join();
    }
}

void AsyncLogger::ringDoorbell() noexcept {
    if (notify_fd_ < 0) {
        return;
    }
    const uint64_t one = 1;
    while (true) {
        const ssize_t n = ::write(notify_fd_, &one, sizeof(one));
        if (n == sizeof(one)) {
            return;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return;
    }
}

std::size_t AsyncLogger::formatRecord(const LogRecord& rec, char* out, std::size_t out_cap) noexcept {
    const int n = std::snprintf(
        out,
        out_cap,
        "%llu %s p=%u c=%llu code=%u val=%llu %.*s\n",
        static_cast<unsigned long long>(rec.ts_ns),
        levelToStr(rec.level),
        rec.producer_id,
        static_cast<unsigned long long>(rec.conn_id),
        rec.code,
        static_cast<unsigned long long>(rec.value),
        static_cast<int>(rec.msg_len),
        rec.msg);
    if (n <= 0) {
        return 0;
    }
    return std::min(static_cast<std::size_t>(n), out_cap - 1);
}

void AsyncLogger::log(std::size_t producer_id,
                      LogLevel level,
                      uint64_t conn_id,
                      uint32_t code,
                      uint64_t value,
                      std::string_view msg) noexcept {
    if (config_.mode == LogMode::kOff) {
        return;
    }

    LogRecord rec {};
    rec.ts_ns = monotonicNowNs();
    rec.conn_id = conn_id;
    rec.producer_id = static_cast<uint32_t>(producer_id);
    rec.code = code;
    rec.value = value;
    rec.level = static_cast<uint8_t>(level);
    const std::size_t copy_len = std::min(msg.size(), sizeof(rec.msg));
    rec.msg_len = static_cast<uint8_t>(copy_len);
    if (copy_len > 0) {
        std::memcpy(rec.msg, msg.data(), copy_len);
    }

    if (config_.mode == LogMode::kSync) {
        char line[256];
        const std::size_t len = formatRecord(rec, line, sizeof(line));
        log_enqueued_total_.fetch_add(1, std::memory_order_relaxed);
        writeFormatted(line, len);
        log_written_total_.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // Lasync: strict non-blocking SPSC push on producer's dedicated queue.
    if (producer_id >= queues_.size()) {
        log_drop_total_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (!queues_[producer_id]->try_push(rec)) {
        log_drop_total_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    log_enqueued_total_.fetch_add(1, std::memory_order_relaxed);
}

void AsyncLogger::writeFormatted(const char* data, std::size_t len) {
    if (len == 0) {
        return;
    }
    if (file_fd_ >= 0) {
        writeAllFd(file_fd_, data, len, config_.fsync_each_write);
    }
    if (sink_cb_) {
        sink_cb_(std::string_view(data, len));
    }
}

void AsyncLogger::drainAllQueues() {
    std::string batch;
    batch.reserve(65536);
    char line[256];
    uint64_t batch_count = 0;

    auto flush_batch = [&]() {
        if (!batch.empty()) {
            if (file_fd_ >= 0) {
                writeAllFd(file_fd_, batch.data(), batch.size(), config_.fsync_each_write);
            }
            batch.clear();
        }
        if (batch_count > 0) {
            log_written_total_.fetch_add(batch_count, std::memory_order_release);
            batch_count = 0;
        }
    };

    bool any_popped = true;
    while (any_popped) {
        any_popped = false;
        for (auto& q : queues_) {
            LogRecord rec {};
            std::size_t popped_from_q = 0;
            // Drain up to 256 per queue per sweep to keep per-producer order & fairness.
            while (popped_from_q < 256 && q->try_pop(rec)) {
                any_popped = true;
                ++popped_from_q;
                const std::size_t len = formatRecord(rec, line, sizeof(line));
                if (sink_cb_) {
                    sink_cb_(std::string_view(line, len));
                }
                if (file_fd_ >= 0) {
                    if (config_.fsync_each_write) {
                        writeAllFd(file_fd_, line, len, true);
                    } else {
                        batch.append(line, len);
                        if (batch.size() >= 60000) {
                            writeAllFd(file_fd_, batch.data(), batch.size(), false);
                            batch.clear();
                        }
                    }
                }
                ++batch_count;
            }
        }
    }
    flush_batch();
}

void AsyncLogger::consumerLoop() {
    if (config_.pin_cpu >= 0) {
        EventLoopThread::pinCurrentThreadToCpu(config_.pin_cpu);
    }

    struct pollfd pfd {};
    pfd.fd = notify_fd_;
    pfd.events = POLLIN;

    while (true) {
        const bool paused = consumer_paused_.load(std::memory_order_acquire);
        const bool done = producers_done_.load(std::memory_order_acquire);

        if (!paused || done) {
            const uint32_t delay_ms = consumer_delay_ms_.exchange(0, std::memory_order_acq_rel);
            if (delay_ms > 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
            }
            drainAllQueues();
        }

        if (producers_done_.load(std::memory_order_acquire)) {
            // Final drain guaranteed to see all records pushed before producers joined.
            drainAllQueues();
            break;
        }

        const int rc = ::poll(&pfd, 1, 2);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            uint64_t val = 0;
            while (::read(notify_fd_, &val, sizeof(val)) < 0 && errno == EINTR) {
            }
        }
    }
}

}  // namespace netguard_ctl
