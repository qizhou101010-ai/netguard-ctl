#pragma once

#include "netguard_ctl/async_logger.hpp"
#include "netguard_ctl/binary_codec.hpp"
#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/fixed_ring.hpp"
#include "netguard_ctl/http_codec.hpp"
#include "netguard_ctl/tcp_server.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace netguard_ctl {

struct ControlPlaneConfig {
    TcpServerConfig server{};
    LoggerConfig logger{};
    BinaryCodecConfig binary{};
    HttpCodecConfig http{};

    int accept_cpu_pin = -1;
    uint32_t main_timer_tick_ms = 50;
    std::size_t http_pipeline_high = 16;   // Pause EPOLLIN when parsed-unreplied >= 16
    std::size_t http_pipeline_resume = 8;  // Resume EPOLLIN + pending_ready_ when <= 8
    bool log_per_request = false;          // Enable fixed-length per-request logging (M3 L0/Lsync/Lasync)
    std::size_t allowlist_ring_slots = 1024;
    std::size_t allowlist_ring_bytes = 4 * 1024 * 1024;  // 4 MiB total preallocated across I/O shards
    std::size_t alerts_ring_slots = 1024;
    std::size_t alerts_ring_bytes = 2 * 1024 * 1024;     // 2 MiB total preallocated across I/O shards
};

// Thread-safe responder handle passed to custom HTTP handlers (supports both sync and deferred replies).
class HttpResponder {
public:
    using SendFn = std::function<void(HttpResponse)>;

    HttpResponder() = default;
    explicit HttpResponder(SendFn fn) : send_fn_(std::move(fn)) {}

    void reply(HttpResponse resp);

    [[nodiscard]] bool replied() const noexcept { return replied_; }

private:
    SendFn send_fn_;
    bool replied_{false};
};

// Single-port dual-protocol security control-plane server:
// - Auto-locks protocol after first 4 bytes (NG01 -> Binary RPC; HTTP verb -> HTTP/1.1; else close).
// - Enforces timing-wheel idle & assembly deadlines, watermark throttling + hard cap,
//   HTTP pipeline backpressure (16 / 8), and per-Reactor SPSC async logging.
// - Provides default stub routes (/healthz, /api/v1/alerts, /metrics, /api/v1/allowlist)
//   plus custom async HTTP/Binary hooks for tests and live policy/alert integration.
class ControlPlaneServer {
public:
    using HttpHandler =
        std::function<void(TcpConnectionPtr, HttpRequest, HttpResponder)>;
    using BinaryHandler =
        std::function<void(TcpConnectionPtr, const BinaryFrame&)>;

    explicit ControlPlaneServer(ControlPlaneConfig config = {});
    ~ControlPlaneServer();

    ControlPlaneServer(const ControlPlaneServer&) = delete;
    ControlPlaneServer& operator=(const ControlPlaneServer&) = delete;

    // Optional overrides before start().
    void setCustomHttpHandler(HttpHandler handler) { custom_http_handler_ = std::move(handler); }
    void setCustomBinaryHandler(BinaryHandler handler) {
        custom_binary_handler_ = std::move(handler);
    }

    void start();

    // Strict 6-step shutdown:
    //   1. Stop Acceptor; 2. Close connections (graceful or immediate);
    //   3. Quit Sub-Reactors; 4. Join all I/O + main Reactor threads;
    //   5. Release-store producers_done_ & ring logger doorbell; 6. Drain & join logger thread.
    void stop(std::chrono::milliseconds graceful_drain_timeout = std::chrono::milliseconds(0));

    [[nodiscard]] uint16_t boundPort() const noexcept;
    [[nodiscard]] std::size_t connectionCount() const noexcept;
    [[nodiscard]] uint64_t highWaterTotal() const noexcept;
    [[nodiscard]] uint64_t acceptEmfileTotal() const noexcept;
    [[nodiscard]] uint64_t httpRequestsTotal() const noexcept;
    [[nodiscard]] uint64_t binaryFramesTotal() const noexcept;
    [[nodiscard]] AsyncLogger* logger() noexcept { return logger_.get(); }
    [[nodiscard]] EventLoop* mainLoop() noexcept { return main_loop_; }
    [[nodiscard]] TcpServer* tcpServer() noexcept { return server_.get(); }
    [[nodiscard]] const ShardedFixedRing* alertsRing() const noexcept { return alerts_ring_.get(); }
    [[nodiscard]] const ShardedFixedRing* allowlistRing() const noexcept {
        return allowlist_ring_.get();
    }

    // Default stub router used when no custom HTTP handler is installed.
    HttpResponse handleDefaultHttpRoute(const HttpRequest& req);

private:
    enum class Protocol : uint8_t {
        kUndetermined = 0,
        kBinary = 1,
        kHttp = 2,
    };

    struct QueuedReply {
        uint64_t seq{0};
        HttpResponse response;
        bool head_only{false};
        bool keep_alive{true};
    };

    struct ConnectionSession {
        explicit ConnectionSession(const HttpCodecConfig& http_cfg) : http_parser(http_cfg) {
            ready_replies.reserve(16);
        }

        Protocol proto{Protocol::kUndetermined};
        HttpParser http_parser;
        uint64_t next_req_seq{0};
        uint64_t next_send_seq{0};
        std::size_t in_flight_http{0};
        bool closing_after_response{false};
        bool draining_buffered{false};
        std::vector<QueuedReply> ready_replies;
    };

    void onConnection(TcpConnectionPtr conn);
    void onMessage(TcpConnectionPtr conn, Buffer* buf);
    void onHalfClose(TcpConnectionPtr conn);
    void processBinary(const TcpConnectionPtr& conn,
                       const std::shared_ptr<ConnectionSession>& sess,
                       Buffer* buf);
    void processHttp(const TcpConnectionPtr& conn,
                     const std::shared_ptr<ConnectionSession>& sess,
                     Buffer* buf);
    void sendHttpErrorAndClose(const TcpConnectionPtr& conn,
                               const std::shared_ptr<ConnectionSession>& sess,
                               int status_code);
    void finishHttpReply(const TcpConnectionPtr& conn,
                         const std::shared_ptr<ConnectionSession>& sess,
                         uint64_t seq,
                         bool head_only,
                         bool keep_alive,
                         HttpResponse resp);
    std::size_t producerIdForLoop(EventLoop* loop) const noexcept;
    std::size_t shardIdForLoop(EventLoop* loop) const noexcept;
    HttpResponse handleDefaultHttpRouteOnShard(std::size_t shard_id, const HttpRequest& req);

    struct alignas(64) ShardCounter {
        std::atomic<uint64_t> http_requests{0};
        std::atomic<uint64_t> binary_frames{0};
    };

    ControlPlaneConfig config_;
    std::size_t num_shards_{1};
    std::unique_ptr<ShardCounter[]> shard_counters_;
    std::unique_ptr<AsyncLogger> logger_;
    std::unique_ptr<EventLoopThread> main_loop_thread_;
    EventLoop* main_loop_{nullptr};
    std::unique_ptr<TcpServer> server_;

    // Populated during start() before connections arrive; read-only afterward.
    std::unordered_map<EventLoop*, std::size_t> loop_to_producer_;

    std::atomic<bool> started_{false};
    std::atomic<bool> stopped_{false};

    HttpHandler custom_http_handler_;
    BinaryHandler custom_binary_handler_;

    // Per-Reactor sharded preallocated fixed-slot rings (zero cross-Reactor contention on write,
    // lock-free snapshot concatenation on GET /api/v1/alerts).
    std::unique_ptr<ShardedFixedRing> alerts_ring_;
    std::unique_ptr<ShardedFixedRing> allowlist_ring_;
};

}  // namespace netguard_ctl
