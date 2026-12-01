#include "netguard_ctl/control_plane.hpp"
#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/tcp_server.hpp"
#include "netguard_ctl/timing_wheel.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace netguard_ctl;
using namespace netguard_ctl::test;

// Contract C4 — Slow client watermark hysteresis [L, H], zero-reserve hard cap C,
// pending_ready_ resume after throttle, intrusive timing wheel, timerfd multi-expiration,
// and Slowloris assembly deadline vs idle timeout.
TEST(NgCtl_C4, Explode_WaterAndWheel) {
    constexpr std::size_t kL = 16 * 1024;    // 16 KiB
    constexpr std::size_t kH = 64 * 1024;    // 64 KiB
    constexpr std::size_t kC = 1024 * 1024;  // 1 MiB

    // -------------------------------------------------------------------------
    // Subcase 1a: Hard cap C enforcement (0 -> C in 1KiB steps, peer never reads).
    // onHighWater == 1, onLowWater == 0, outputPendingBytes() <= C always,
    // crossing C closes connection with VmRSS delta < 8MiB.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c4-s1a");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        cfg.watermarks = {kL, kH, kC};
        TcpServer server(loop, cfg);

        std::mutex mu;
        TcpConnectionPtr sconn;
        std::atomic<int> hw_calls{0};
        std::atomic<int> lw_calls{0};
        std::atomic<bool> closed{false};

        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                int min_buf = 2048;
                ::setsockopt(conn->fd(), SOL_SOCKET, SO_SNDBUF, &min_buf, sizeof(min_buf));
                std::lock_guard<std::mutex> lk(mu);
                sconn = conn;
            } else {
                closed.store(true, std::memory_order_release);
            }
        });
        server.setHighWaterCallback([&](TcpConnectionPtr, std::size_t) {
            hw_calls.fetch_add(1, std::memory_order_release);
        });
        server.setLowWaterCallback([&](TcpConnectionPtr, std::size_t) {
            lw_calls.fetch_add(1, std::memory_order_release);
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);
        int min_buf = 2048;
        ::setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &min_buf, sizeof(min_buf));

        ASSERT_TRUE(waitUntil([&]() {
            std::lock_guard<std::mutex> lk(mu);
            return sconn != nullptr;
        }));

        TcpConnectionPtr conn;
        {
            std::lock_guard<std::mutex> lk(mu);
            conn = sconn;
        }

        const uint64_t rss_before = readVmRssKiB();
        std::string chunk(1024, 'S');
        bool hit_close = false;
        std::size_t max_pending_seen = 0;

        loop->runInLoopSync([&]() {
            for (int i = 0; i < 4096; ++i) {
                if (!conn->isConnected()) {
                    hit_close = true;
                    break;
                }
                conn->send(chunk);
                const std::size_t p = conn->outputPendingBytes();
                if (p > max_pending_seen) {
                    max_pending_seen = p;
                }
                EXPECT_LE(p, kC);
                if (!conn->isConnected()) {
                    hit_close = true;
                    break;
                }
            }
        });

        const uint64_t rss_after = readVmRssKiB();
        ASSERT_GT(rss_before, 0ULL);
        ASSERT_GT(rss_after, 0ULL);
        EXPECT_TRUE(hit_close);
        EXPECT_TRUE(closed.load(std::memory_order_acquire));
        EXPECT_EQ(hw_calls.load(std::memory_order_acquire), 1);
        EXPECT_EQ(lw_calls.load(std::memory_order_acquire), 0);
        EXPECT_LE(max_pending_seen, kC);
        EXPECT_LT(rss_after, rss_before + 8192ULL)
            << "rss_before=" << rss_before << " rss_after=" << rss_after;

        conn.reset();
        {
            std::lock_guard<std::mutex> lk(mu);
            sconn.reset();
        }
        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 1b + 2: Watermark hysteresis (high -> drain -> low -> refill -> high=2)
    // AND throttled peer writes 100KiB, then after resume (no new edge) server drains 100KiB.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c4-s1b2");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        cfg.watermarks = {kL, kH, kC};
        TcpServer server(loop, cfg);

        std::mutex mu;
        TcpConnectionPtr sconn;
        std::atomic<int> hw_calls{0};
        std::atomic<int> lw_calls{0};
        std::atomic<std::size_t> recv_from_peer{0};

        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                int min_sbuf = 64 * 1024;
                int big_rbuf = 512 * 1024;
                ::setsockopt(conn->fd(), SOL_SOCKET, SO_SNDBUF, &min_sbuf, sizeof(min_sbuf));
                ::setsockopt(conn->fd(), SOL_SOCKET, SO_RCVBUF, &big_rbuf, sizeof(big_rbuf));
                std::lock_guard<std::mutex> lk(mu);
                sconn = conn;
            }
        });
        server.setMessageCallback([&](TcpConnectionPtr, Buffer* buf) {
            recv_from_peer.fetch_add(buf->readableBytes(), std::memory_order_release);
            buf->retrieveAll();
        });
        server.setHighWaterCallback([&](TcpConnectionPtr, std::size_t) {
            hw_calls.fetch_add(1, std::memory_order_release);
        });
        server.setLowWaterCallback([&](TcpConnectionPtr, std::size_t) {
            lw_calls.fetch_add(1, std::memory_order_release);
        });
        server.start();

        // Set SO_RCVBUF=128KiB (>= 2x loopback 64KB MSS) BEFORE connect() so TCP advertises
        // a matching window without triggering Linux SWS 200ms zero-window persist stalls.
        int cfd = connectBlocking(server.boundPort(), "127.0.0.1", 512 * 1024, 128 * 1024);
        ASSERT_GE(cfd, 0);

        ASSERT_TRUE(waitUntil([&]() {
            std::lock_guard<std::mutex> lk(mu);
            return sconn != nullptr;
        }));

        TcpConnectionPtr conn;
        {
            std::lock_guard<std::mutex> lk(mu);
            conn = sconn;
        }

        // Fill output buffer past H (64KiB) to 512KiB (< C=1MiB) so even after loopback
        // asynchronously moves bytes into cfd's 256KiB kernel SO_RCVBUF, output_buffer_
        // remains solidly above H (> 256KiB) and throttled until peer starts reading.
        std::string chunk(1024, 'T');
        std::size_t total_sent_wave1 = 0;
        loop->runInLoopSync([&]() {
            while (conn->outputPendingBytes() < 512 * 1024) {
                conn->send(chunk);
                total_sent_wave1 += chunk.size();
            }
        });
        std::this_thread::sleep_for(std::chrono::milliseconds(15));

        EXPECT_EQ(hw_calls.load(std::memory_order_acquire), 1);
        EXPECT_EQ(lw_calls.load(std::memory_order_acquire), 0);
        EXPECT_TRUE(conn->isWriteThrottled());
        EXPECT_GE(conn->outputPendingBytes(), kH);

        // While throttled (EPOLLIN stripped), peer sends 100KiB and then stops writing!
        constexpr std::size_t kPeerBurst = 100 * 1024;
        ASSERT_TRUE(sendAll(cfd, std::string(kPeerBurst, 'I')));
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        // Server must NOT have read while throttled.
        EXPECT_EQ(recv_from_peer.load(std::memory_order_acquire), 0U);

        // Now peer drains wave 1 -> server drops <= L, triggers onLowWater == 1,
        // re-enables EPOLLIN and puts conn in pending_ready_ so 100KiB is drained without new edge!
        std::string drained1;
        ASSERT_TRUE(recvExact(cfd, &drained1, total_sent_wave1, 2000));

        ASSERT_TRUE(waitUntil([&]() { return lw_calls.load(std::memory_order_acquire) == 1; }));
        EXPECT_EQ(hw_calls.load(std::memory_order_acquire), 1);
        ASSERT_TRUE(waitUntil([&]() { return recv_from_peer.load(std::memory_order_acquire) == kPeerBurst; },
                              std::chrono::milliseconds(2000)));

        // Refill past H again -> onHighWater must become 2.
        loop->runInLoopSync([&]() {
            while (conn->outputPendingBytes() < kH + 32 * 1024) {
                conn->send(chunk);
            }
        });
        EXPECT_EQ(hw_calls.load(std::memory_order_acquire), 2);

        conn.reset();
        {
            std::lock_guard<std::mutex> lk(mu);
            sconn.reset();
        }
        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 3: Pure IntrusiveTimingWheel tests.
    //   - noteByte refreshes idle (100 ticks) every tick while assembly (3 ticks) fires at tick 3.
    //   - advance(5) fires a node with 2 ticks remaining.
    //   - 10 nodes in same slot; callback cancels self and another node in same slot ->
    //     uncanceled nodes fire exactly once, ASan clean.
    // -------------------------------------------------------------------------
    {
        IntrusiveTimingWheel wheel(64);
        WheelNode idle_node;
        WheelNode assembly_node;
        int idle_fired = 0;
        int assembly_fired = 0;

        wheel.schedule(&idle_node, 100, [&]() { ++idle_fired; });
        wheel.schedule(&assembly_node, 3, [&]() { ++assembly_fired; });

        for (int t = 1; t <= 3; ++t) {
            wheel.advance(1);
            // Simulate noteByte refreshing idle every tick, never assembly.
            if (t < 3) {
                wheel.schedule(&idle_node, 100, [&]() { ++idle_fired; });
                EXPECT_EQ(assembly_fired, 0);
            }
        }
        EXPECT_EQ(assembly_fired, 1);
        EXPECT_EQ(idle_fired, 0);

        // advance(5) triggers node with 2 ticks remaining.
        WheelNode short_node;
        int short_fired = 0;
        wheel.schedule(&short_node, 2, [&]() { ++short_fired; });
        wheel.advance(5);
        EXPECT_EQ(short_fired, 1);

        // 10 nodes in exact same slot; first firing node cancels itself (already popped) and a peer.
        std::array<WheelNode, 10> nodes;
        std::array<int, 10> fire_counts{};
        std::array<bool, 10> cancelled{};
        bool did_cancel = false;

        for (int i = 0; i < 10; ++i) {
            wheel.schedule(&nodes[static_cast<std::size_t>(i)], 4, [&, i]() {
                fire_counts[static_cast<std::size_t>(i)] += 1;
                wheel.cancel(&nodes[static_cast<std::size_t>(i)]);
                if (!did_cancel) {
                    did_cancel = true;
                    // Cancel another still-armed node in the exact same slot.
                    for (int j = 0; j < 10; ++j) {
                        if (j != i && nodes[static_cast<std::size_t>(j)].isArmed()) {
                            wheel.cancel(&nodes[static_cast<std::size_t>(j)]);
                            cancelled[static_cast<std::size_t>(j)] = true;
                            break;
                        }
                    }
                }
            });
        }
        wheel.advance(4);

        int total_fired = 0;
        int total_cancelled = 0;
        for (int i = 0; i < 10; ++i) {
            if (cancelled[static_cast<std::size_t>(i)]) {
                EXPECT_EQ(fire_counts[static_cast<std::size_t>(i)], 0);
                ++total_cancelled;
            } else {
                EXPECT_EQ(fire_counts[static_cast<std::size_t>(i)], 1);
                ++total_fired;
            }
        }
        EXPECT_EQ(total_cancelled, 1);
        EXPECT_EQ(total_fired, 9);
    }

    // -------------------------------------------------------------------------
    // Subcase 4: timerfd multi-expiration — tick=50ms; functor sleeps 400ms on loop thread;
    // subsequent single timerfd read advances timerTicksApplied by >= 6 (not 1).
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c4-s4");
        EventLoop* loop = loop_thread.startLoop();

        std::atomic<uint64_t> max_single_read_expirations{0};
        loop->runInLoopSync([&]() {
            loop->setOnTimerTickCallback([&](uint64_t exp) {
                uint64_t prev = max_single_read_expirations.load(std::memory_order_relaxed);
                while (exp > prev && !max_single_read_expirations.compare_exchange_weak(prev, exp)) {
                }
            });
        });

        const uint64_t before = loop->timerTicksApplied();
        loop->runInLoopSync([]() { ::usleep(400 * 1000); });

        ASSERT_TRUE(waitUntil(
            [&]() { return loop->timerTicksApplied() >= before + 6; },
            std::chrono::milliseconds(500)));
        EXPECT_GE(max_single_read_expirations.load(std::memory_order_acquire), 6U);

        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 5: Slowloris integration — assembly=300ms (6 ticks), idle=2s (40 ticks).
    // Conn A sends 1 byte every 80ms (never finishes HTTP headers) -> kicked within 1s.
    // Conn B completes GET /healthz and stays idle -> still alive at 1s.
    // -------------------------------------------------------------------------
    {
        ControlPlaneConfig cfg;
        cfg.server.io_threads = 0;
        cfg.main_timer_tick_ms = 50;
        cfg.server.sub_loop_options.timer_tick_ms = 50;
        cfg.server.timeouts.idle_ticks = 40;     // 2000ms
        cfg.server.timeouts.assembly_ticks = 6;  // 300ms
        cfg.logger.mode = LogMode::kOff;

        ControlPlaneServer server(cfg);
        server.start();

        int conn_a = connectBlocking(server.boundPort());
        int conn_b = connectBlocking(server.boundPort());
        ASSERT_GE(conn_a, 0);
        ASSERT_GE(conn_b, 0);

        // Conn B completes a valid GET /healthz.
        ASSERT_TRUE(sendAll(conn_b, "GET /healthz HTTP/1.1\r\nHost: b\r\n\r\n"));
        std::string resp_b;
        ASSERT_TRUE(waitUntil([&]() {
            char tmp[256];
            ssize_t n = ::recv(conn_b, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n > 0) {
                resp_b.append(tmp, static_cast<std::size_t>(n));
            }
            return resp_b.find("ok\n") != std::string::npos;
        }, std::chrono::milliseconds(500)));

        // Conn A trickles 1 byte every 80ms; must be kicked by assembly deadline (< 1s).
        const char* partial = "GET /healthz HTTP/1.1\r\nHost: slowloris\r\n";
        const auto t0 = std::chrono::steady_clock::now();
        bool a_kicked = false;
        for (int i = 0; i < 12; ++i) {
            ssize_t s = ::send(conn_a, partial + i, 1, MSG_NOSIGNAL);
            if (s <= 0) {
                a_kicked = true;
                break;
            }
            // Check if server closed conn_a.
            char probe = 0;
            ssize_t r = ::recv(conn_a, &probe, 1, MSG_DONTWAIT);
            if (r == 0 || (r < 0 && errno == ECONNRESET)) {
                a_kicked = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
        }
        if (!a_kicked) {
            a_kicked = waitForEof(conn_a, 300);
        }
        const auto kick_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        EXPECT_TRUE(a_kicked);
        EXPECT_LT(kick_ms, 1000);

        // Wait until ~1000ms mark and verify Conn B is STILL alive!
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 std::chrono::steady_clock::now() - t0)
                                 .count();
        if (elapsed < 1000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1000 - elapsed));
        }
        EXPECT_EQ(server.connectionCount(), 1U);
        // Send another GET on Conn B to prove it is genuinely open & responsive.
        ASSERT_TRUE(sendAll(conn_b, "GET /healthz HTTP/1.1\r\nHost: b\r\n\r\n"));
        std::string resp_b2;
        ASSERT_TRUE(waitUntil([&]() {
            char tmp[256];
            ssize_t n = ::recv(conn_b, tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n > 0) {
                resp_b2.append(tmp, static_cast<std::size_t>(n));
            }
            return resp_b2.find("ok\n") != std::string::npos;
        }, std::chrono::milliseconds(500)));

        ::close(conn_a);
        ::close(conn_b);
        server.stop();
    }
}

// Muse B5 C02 & C03: Large write EAGAIN + high water mark + hard cap kick.
TEST(ReactorEdgeTest, LargeWriteTriggersEagainAndHighWaterMark) {
    EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c02");
    EventLoop* loop = loop_thread.startLoop();

    TcpServerConfig cfg;
    cfg.io_threads = 0;
    cfg.watermarks = {16 * 1024, 64 * 1024, 2 * 1024 * 1024};
    TcpServer server(loop, cfg);

    std::mutex mu;
    TcpConnectionPtr sconn;
    std::atomic<int> hw_count{0};
    std::atomic<std::size_t> hw_peak{0};
    std::atomic<int> write_complete{0};

    server.setConnectionCallback([&](TcpConnectionPtr conn) {
        if (conn->isConnected()) {
            int sbuf = 64 * 1024;
            ::setsockopt(conn->fd(), SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
            std::lock_guard<std::mutex> lk(mu);
            sconn = conn;
        }
    });
    server.setHighWaterCallback([&](TcpConnectionPtr, std::size_t pending) {
        hw_count.fetch_add(1, std::memory_order_release);
        hw_peak.store(pending, std::memory_order_release);
    });
    server.setWriteCompleteCallback([&](TcpConnectionPtr) {
        write_complete.fetch_add(1, std::memory_order_release);
    });
    server.start();

    // Use SO_RCVBUF=128KiB (>= 2x loopback MSS) set before connect() to avoid Linux SWS 200ms
    // zero-window persist stalls while still overflowing the kernel buffer on a 1MiB write.
    int cfd = connectBlocking(server.boundPort(), "127.0.0.1", 0, 128 * 1024);
    ASSERT_GE(cfd, 0);

    ASSERT_TRUE(waitUntil([&]() {
        std::lock_guard<std::mutex> lk(mu);
        return sconn != nullptr;
    }));
    TcpConnectionPtr conn;
    {
        std::lock_guard<std::mutex> lk(mu);
        conn = sconn;
    }

    const std::string payload(1024 * 1024, 'M');
    conn->send(payload);
    ASSERT_TRUE(waitUntil([&]() { return hw_count.load(std::memory_order_acquire) == 1; }));
    EXPECT_GE(hw_peak.load(std::memory_order_acquire), 64U * 1024U);

    std::string received;
    ASSERT_TRUE(recvExact(cfd, &received, payload.size(), 3000));
    EXPECT_EQ(received, payload);
    ASSERT_TRUE(waitUntil([&]() { return write_complete.load(std::memory_order_acquire) >= 1; }));
    EXPECT_EQ(conn->outputPendingBytes(), 0U);
    bool writing_after = true;
    loop->runInLoopSync([&]() { writing_after = conn->isChannelWriting(); });
    EXPECT_FALSE(writing_after);
    EXPECT_EQ(hw_count.load(std::memory_order_acquire), 1);

    conn.reset();
    {
        std::lock_guard<std::mutex> lk(mu);
        sconn.reset();
    }
    ::close(cfd);
    server.stop();
    loop_thread.stopAndJoin();
}

// Muse B5 C07 & C08 & C12: Fake-clock exact timing wheel kick, active connection renewal,
// and incomplete HTTP header timeout earlier than idle timeout.
TEST(ReactorEdgeTest, FakeClock_IdleAndActiveAndIncompleteHeader) {
    // Use tick_ms = 0 (pure fake clock driven deterministically via advanceWheelTicks).
    EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c07-c08-c12");
    EventLoop* loop = loop_thread.startLoop();

    TcpServerConfig cfg;
    cfg.io_threads = 0;
    cfg.timeouts.idle_ticks = 10;     // 10 fake ticks
    cfg.timeouts.assembly_ticks = 5;  // 5 fake ticks
    TcpServer server(loop, cfg);

    std::atomic<int> closed_count{0};
    server.setConnectionCallback([&](TcpConnectionPtr conn) {
        if (!conn->isConnected()) {
            closed_count.fetch_add(1, std::memory_order_release);
        }
    });
    server.setMessageCallback([&](TcpConnectionPtr conn, Buffer* buf) {
        std::string_view sv = buf->readableView();
        if (sv == "PING") {
            buf->retrieveAll();
            conn->disarmAssemblyDeadline();
            conn->send("PONG");
        } else {
            // Incomplete header / request
            conn->armAssemblyDeadline();
        }
    });
    server.start();

    int c_idle = connectBlocking(server.boundPort());
    int c_active = connectBlocking(server.boundPort());
    int c_incomplete = connectBlocking(server.boundPort());
    ASSERT_GE(c_idle, 0);
    ASSERT_GE(c_active, 0);
    ASSERT_GE(c_incomplete, 0);

    ASSERT_TRUE(waitUntil([&]() { return server.connectionCount() == 3U; }));

    // c_incomplete sends half header (arms 5-tick assembly deadline).
    ASSERT_TRUE(sendAll(c_incomplete, "GET /healthz HTTP/1.1\r\nHost:"));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));

    // Advance 4 ticks: ALL 3 still alive!
    loop->runInLoopSync([&]() { loop->advanceWheelTicks(4); });
    EXPECT_EQ(server.connectionCount(), 3U);

    // c_active sends PING at tick 4 (refreshes its idle deadline to tick 4+10 = 14).
    ASSERT_TRUE(sendAll(c_active, "PING"));
    std::string pong;
    ASSERT_TRUE(recvExact(c_active, &pong, 4, 1000));
    EXPECT_EQ(pong, "PONG");

    // Advance 1 tick (total 5): c_incomplete MUST be kicked (C12); c_idle and c_active remain!
    loop->runInLoopSync([&]() { loop->advanceWheelTicks(1); });
    EXPECT_EQ(server.connectionCount(), 2U);
    EXPECT_TRUE(waitForEof(c_incomplete, 1000));

    // Advance 4 more ticks (total 9): c_idle still alive!
    loop->runInLoopSync([&]() { loop->advanceWheelTicks(4); });
    EXPECT_EQ(server.connectionCount(), 2U);

    // Advance 1 more tick (total 10): c_idle kicked (C07); c_active still alive (C08)!
    loop->runInLoopSync([&]() { loop->advanceWheelTicks(1); });
    EXPECT_EQ(server.connectionCount(), 1U);
    EXPECT_TRUE(waitForEof(c_idle, 1000));

    // Advance 4 more ticks (total 14): c_active finally kicked after going silent for 10 ticks!
    loop->runInLoopSync([&]() { loop->advanceWheelTicks(4); });
    EXPECT_EQ(server.connectionCount(), 0U);
    EXPECT_TRUE(waitForEof(c_active, 1000));

    ::close(c_idle);
    ::close(c_active);
    ::close(c_incomplete);
    server.stop();
    loop_thread.stopAndJoin();
}
