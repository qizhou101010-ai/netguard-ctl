#pragma once

#include "netguard_ctl/spsc_queue.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace netguard_ctl {

enum class LogMode : uint8_t {
    kOff = 0,    // L0: logging disabled
    kSync = 1,   // Lsync: format & write(O_APPEND) directly on I/O thread
    kAsync = 2,  // Lasync: non-blocking push to per-Reactor SpscQueue, formatted on background thread
};

enum class LogLevel : uint8_t {
    kInfo = 0,
    kWarn = 1,
    kError = 2,
};

// Trivially copyable fixed-size log record for zero-allocation SPSC transfer.
struct LogRecord {
    uint64_t ts_ns;
    uint64_t conn_id;
    uint32_t producer_id;
    uint32_t code;
    uint64_t value;
    uint8_t level;
    uint8_t msg_len;
    char msg[94];
};
static_assert(std::is_trivially_copyable_v<LogRecord>, "LogRecord must be POD");
static_assert(sizeof(LogRecord) == 128, "LogRecord should be 2 cache lines");

struct LoggerConfig {
    LogMode mode = LogMode::kAsync;
    std::string file_path;          // Empty = discard output after formatting (for in-memory sink/tests)
    bool fsync_each_write = false;  // */fsync mode for M3 comparison
    std::size_t queue_capacity = 4096;  // Power of 2 per producer
    int pin_cpu = -1;               // Pin consumer thread outside I/O cpuset
};

// Multi-producer (via N dedicated SpscQueue instances, one per Reactor) single-consumer logger.
// - Producer I/O threads ONLY do non-blocking try_push; on full, increment log_drop_total_ and return.
// - Formatting happens exclusively on the consumer thread (in Lasync mode).
// - Shutdown contract: caller joins all I/O producer threads first, then calls stop(),
//   which release-stores producers_done_ = true, rings consumer eventfd, drains all queues, and joins.
class AsyncLogger {
public:
    using SinkCallback = std::function<void(std::string_view formatted_line)>;

    explicit AsyncLogger(LoggerConfig config = {});
    ~AsyncLogger();

    AsyncLogger(const AsyncLogger&) = delete;
    AsyncLogger& operator=(const AsyncLogger&) = delete;

    // Register a producer queue before start(). Returns producer index (0..N-1).
    std::size_t registerProducer();

    // Optional custom sink called in addition to file write (for unit test inspection).
    void setSinkCallback(SinkCallback cb) { sink_cb_ = std::move(cb); }

    // Test hook: pause consumer draining or inject artificial delay (C3 shutdown tests).
    void setConsumerPaused(bool paused) noexcept;
    void setConsumerBatchDelayMs(uint32_t delay_ms) noexcept {
        consumer_delay_ms_.store(delay_ms, std::memory_order_release);
    }

    void start();

    // MUST be called AFTER all producer I/O threads have stopped pushing / been joined.
    // Release-stores producers_done_, rings consumer eventfd, drains remaining records, and joins.
    void stop();

    // Hot-path log call from producer_id's owning I/O thread. Non-blocking in Lasync mode.
    void log(std::size_t producer_id,
             LogLevel level,
             uint64_t conn_id,
             uint32_t code,
             uint64_t value,
             std::string_view msg) noexcept;

    [[nodiscard]] LogMode mode() const noexcept { return config_.mode; }
    [[nodiscard]] uint64_t logDropTotal() const noexcept {
        return log_drop_total_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t logEnqueuedTotal() const noexcept {
        return log_enqueued_total_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t logWrittenTotal() const noexcept {
        return log_written_total_.load(std::memory_order_acquire);
    }

    static std::size_t formatRecord(const LogRecord& rec, char* out, std::size_t out_cap) noexcept;

private:
    void consumerLoop();
    void drainAllQueues();
    void writeFormatted(const char* data, std::size_t len);
    void ringDoorbell() noexcept;

    LoggerConfig config_;
    int file_fd_{-1};
    int notify_fd_{-1};

    std::vector<std::unique_ptr<SpscQueue<LogRecord>>> queues_;
    SinkCallback sink_cb_;

    std::atomic<bool> started_{false};
    std::atomic<bool> producers_done_{false};
    std::atomic<bool> stop_called_{false};
    std::atomic<bool> consumer_paused_{false};
    std::atomic<uint32_t> consumer_delay_ms_{0};

    std::atomic<uint64_t> log_drop_total_{0};
    std::atomic<uint64_t> log_enqueued_total_{0};
    std::atomic<uint64_t> log_written_total_{0};

    std::thread consumer_thread_;
};

}  // namespace netguard_ctl
