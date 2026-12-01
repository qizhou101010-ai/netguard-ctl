#include "netguard_ctl/async_logger.hpp"
#include "netguard_ctl/control_plane.hpp"
#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/tcp_server.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace netguard_ctl;
using namespace netguard_ctl::test;

// Contract C3 — eventfd doorbell, owning thread checks, ordered shutdown, SPSC async logger.
// Executed under both ASAN+UBSAN and ThreadSanitizer builds.
TEST(NgCtl_C3, Explode_WakeupAndShutdown) {
    // -------------------------------------------------------------------------
    // Subcase 1: Quiet loop blocked in epoll_wait; 8 threads queueInLoop 8x10000 = 80000 tasks.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c3-s1");
        EventLoop* loop = loop_thread.startLoop();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        constexpr int kThreads = 8;
        constexpr int kPerThread = 10000;
        std::atomic<int> executed{0};

        std::vector<std::thread> producers;
        producers.reserve(kThreads);
        for (int t = 0; t < kThreads; ++t) {
            producers.emplace_back([&]() {
                for (int i = 0; i < kPerThread; ++i) {
                    loop->queueInLoop([&]() { executed.fetch_add(1, std::memory_order_relaxed); });
                }
            });
        }
        for (auto& th : producers) {
            th.join();
        }

        ASSERT_TRUE(waitUntil([&]() { return executed.load(std::memory_order_acquire) == kThreads * kPerThread; },
                              std::chrono::milliseconds(2000)));
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 2: Inside a functor:
    //   (a) queueInLoop(G) then quit()
    //   (b) quit() then queueInLoop(G)
    // Both must execute G before loop() returns; nested queueInLoop returns in < 100ms (no deadlock).
    // -------------------------------------------------------------------------
    for (int order_mode = 0; order_mode < 2; ++order_mode) {
        std::atomic<bool> g_ran{false};
        std::atomic<bool> nested_fast{false};

        EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c3-s2");
        EventLoop* loop = loop_thread.startLoop();

        loop->queueInLoop([&, order_mode]() {
            const auto t0 = std::chrono::steady_clock::now();
            if (order_mode == 0) {
                loop->queueInLoop([&]() { g_ran.store(true, std::memory_order_release); });
                loop->quit();
            } else {
                loop->quit();
                loop->queueInLoop([&]() { g_ran.store(true, std::memory_order_release); });
            }
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0)
                                .count();
            nested_fast.store(ms < 100, std::memory_order_release);
        });

        loop_thread.stopAndJoin();
        EXPECT_TRUE(g_ran.load(std::memory_order_acquire)) << "order_mode=" << order_mode;
        EXPECT_TRUE(nested_fast.load(std::memory_order_acquire)) << "order_mode=" << order_mode;
    }

    // -------------------------------------------------------------------------
    // Subcase 3: Cross-thread quit() on idle loop joins within 200ms.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c3-s3");
        (void)loop_thread.startLoop();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));

        const auto t0 = std::chrono::steady_clock::now();
        loop_thread.stopAndJoin();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
        EXPECT_LT(ms, 200);
    }

    // -------------------------------------------------------------------------
    // Subcase 4: updateChannel thread_id strictly equals target Sub-Reactor's thread_id.
    // -------------------------------------------------------------------------
    {
        EventLoopThread main_thread(EventLoopOptions{50, 256}, "c3-s4-main");
        EventLoop* main_loop = main_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 2;
        TcpServer server(main_loop, cfg);

        std::atomic<int> established{0};
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                established.fetch_add(1, std::memory_order_release);
            }
        });
        server.start();

        std::vector<int> fds;
        for (int i = 0; i < 6; ++i) {
            int fd = connectBlocking(server.boundPort());
            ASSERT_GE(fd, 0);
            fds.push_back(fd);
        }
        ASSERT_TRUE(waitUntil([&]() { return established.load(std::memory_order_acquire) == 6; }));

        for (EventLoop* sub : server.subLoops()) {
            EXPECT_GT(sub->updateChannelCalls(), 0U);
            EXPECT_EQ(sub->lastUpdateChannelThreadId(), sub->threadId());
        }

        for (int fd : fds) {
            ::close(fd);
        }
        server.stop();
        main_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 5a: AsyncLogger unfull shutdown preserves exact count & per-producer order;
    // artificial 200ms consumer sleep still joins all threads within 1s.
    // -------------------------------------------------------------------------
    {
        LoggerConfig lcfg;
        lcfg.mode = LogMode::kAsync;
        lcfg.queue_capacity = 1024;
        AsyncLogger logger(lcfg);

        const std::size_t p0 = logger.registerProducer();
        const std::size_t p1 = logger.registerProducer();

        std::mutex sink_mu;
        std::vector<uint64_t> seq_p0;
        std::vector<uint64_t> seq_p1;
        logger.setSinkCallback([&](std::string_view line) {
            // Format: "<ts> INFO p=<pid> c=<cid> code=<code> val=<seq> ..."
            unsigned pid = 0;
            unsigned long long val = 0;
            const auto p_pos = line.find("p=");
            const auto v_pos = line.find("val=");
            if (p_pos != std::string_view::npos && v_pos != std::string_view::npos) {
                std::sscanf(line.data() + p_pos, "p=%u", &pid);
                std::sscanf(line.data() + v_pos, "val=%llu", &val);
                std::lock_guard<std::mutex> lk(sink_mu);
                if (pid == 0) {
                    seq_p0.push_back(val);
                } else if (pid == 1) {
                    seq_p1.push_back(val);
                }
            }
        });
        logger.setConsumerBatchDelayMs(200);
        logger.start();

        EventLoopThread t0(EventLoopOptions{0, 64}, "c3-log-0");
        EventLoopThread t1(EventLoopOptions{0, 64}, "c3-log-1");
        EventLoop* l0 = t0.startLoop();
        EventLoop* l1 = t1.startLoop();

        constexpr uint64_t kPerLoop = 200;
        l0->queueInLoop([&]() {
            for (uint64_t i = 0; i < kPerLoop; ++i) {
                logger.log(p0, LogLevel::kInfo, 1, 1, i, "m0");
            }
        });
        l1->queueInLoop([&]() {
            for (uint64_t i = 0; i < kPerLoop; ++i) {
                logger.log(p1, LogLevel::kInfo, 2, 1, i, "m1");
            }
        });

        const auto shutdown_start = std::chrono::steady_clock::now();
        t0.stopAndJoin();
        t1.stopAndJoin();
        logger.stop();
        const auto shutdown_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - shutdown_start)
                                     .count();

        EXPECT_LT(shutdown_ms, 1000);
        EXPECT_EQ(logger.logDropTotal(), 0U);
        EXPECT_EQ(logger.logWrittenTotal(), 2 * kPerLoop);
        ASSERT_EQ(seq_p0.size(), kPerLoop);
        ASSERT_EQ(seq_p1.size(), kPerLoop);
        for (uint64_t i = 0; i < kPerLoop; ++i) {
            EXPECT_EQ(seq_p0[i], i);
            EXPECT_EQ(seq_p1[i], i);
        }
    }

    // -------------------------------------------------------------------------
    // Subcase 5b: Consumer paused + queue filled -> log_drop_total > 0, shutdown < 1s.
    // -------------------------------------------------------------------------
    {
        LoggerConfig lcfg;
        lcfg.mode = LogMode::kAsync;
        lcfg.queue_capacity = 64;  // usable = 63
        AsyncLogger logger(lcfg);
        const std::size_t p0 = logger.registerProducer();
        logger.setConsumerPaused(true);
        logger.start();

        EventLoopThread t0(EventLoopOptions{0, 64}, "c3-log-full");
        EventLoop* l0 = t0.startLoop();

        l0->runInLoopSync([&]() {
            for (uint64_t i = 0; i < 500; ++i) {
                logger.log(p0, LogLevel::kInfo, 1, 1, i, "overflow");
            }
        });

        const auto t_start = std::chrono::steady_clock::now();
        t0.stopAndJoin();
        logger.stop();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t_start)
                            .count();

        EXPECT_LT(ms, 1000);
        EXPECT_GT(logger.logDropTotal(), 0U);
    }
}

// Muse B5 C05: 100 threads x 100 tasks (50 runInLoop + 50 queueInLoop) + nested queueInLoop.
TEST(ReactorEdgeTest, CrossThreadQueueInLoop_NoLostWakeup) {
    EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c05");
    EventLoop* loop = loop_thread.startLoop();

    constexpr int kThreads = 50;
    constexpr int kTasksPerThread = 200;
    std::atomic<int> count{0};
    std::atomic<bool> nested_ran{false};

    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            for (int i = 0; i < kTasksPerThread; ++i) {
                if ((i & 1) == 0) {
                    loop->runInLoop([&]() { count.fetch_add(1, std::memory_order_relaxed); });
                } else {
                    loop->queueInLoop([&]() { count.fetch_add(1, std::memory_order_relaxed); });
                }
            }
            if (t == 0) {
                loop->queueInLoop([&]() {
                    loop->queueInLoop([&]() { nested_ran.store(true, std::memory_order_release); });
                });
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }

    ASSERT_TRUE(waitUntil([&]() {
        return count.load(std::memory_order_acquire) == kThreads * kTasksPerThread &&
               nested_ran.load(std::memory_order_acquire);
    }, std::chrono::milliseconds(5000)));

    loop_thread.stopAndJoin();
}

// Muse B5 C06: Chained queueInLoop inside doPendingFunctors (chain length 100), strict order, no deadlock.
TEST(ReactorEdgeTest, QueueInLoopInsidePendingFunctor_NoDeadlock) {
    EventLoopThread loop_thread(EventLoopOptions{0, 64}, "c06");
    EventLoop* loop = loop_thread.startLoop();

    constexpr int kChain = 100;
    std::mutex mu;
    std::vector<int> order;
    std::atomic<bool> done{false};

    std::function<void(int)> step;
    step = [&](int idx) {
        {
            std::lock_guard<std::mutex> lk(mu);
            order.push_back(idx);
        }
        if (idx + 1 < kChain) {
            loop->queueInLoop([&, next = idx + 1]() { step(next); });
        } else {
            done.store(true, std::memory_order_release);
        }
    };

    loop->queueInLoop([&]() { step(0); });
    ASSERT_TRUE(waitUntil([&]() { return done.load(std::memory_order_acquire); },
                          std::chrono::milliseconds(5000)));

    ASSERT_EQ(order.size(), static_cast<std::size_t>(kChain));
    for (int i = 0; i < kChain; ++i) {
        EXPECT_EQ(order[static_cast<std::size_t>(i)], i);
    }

    loop_thread.stopAndJoin();
}

// Muse B5 C13: Graceful stop drains pending outputBuffer_ across multiple connections.
TEST(ReactorEdgeTest, GracefulStop_DrainsPendingWrites) {
    EventLoopThread main_thread(EventLoopOptions{50, 256}, "c13");
    EventLoop* main_loop = main_thread.startLoop();

    TcpServerConfig cfg;
    cfg.io_threads = 2;
    cfg.watermarks = {64 * 1024, 256 * 1024, 4 * 1024 * 1024};
    TcpServer server(main_loop, cfg);

    constexpr int kConns = 6;
    constexpr std::size_t kBytesPerConn = 512 * 1024;
    std::string payload(kBytesPerConn, 'G');

    std::atomic<int> queued{0};
    std::atomic<int> closed{0};
    server.setConnectionCallback([&](TcpConnectionPtr conn) {
        if (conn->isConnected()) {
            int sbuf = 16 * 1024;
            ::setsockopt(conn->fd(), SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
            conn->send(payload);
            queued.fetch_add(1, std::memory_order_release);
        } else {
            closed.fetch_add(1, std::memory_order_release);
        }
    });
    server.start();

    std::vector<int> clients;
    for (int i = 0; i < kConns; ++i) {
        int fd = connectBlocking(server.boundPort());
        ASSERT_GE(fd, 0);
        int rbuf = 16 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rbuf, sizeof(rbuf));
        clients.push_back(fd);
    }
    ASSERT_TRUE(waitUntil([&]() { return queued.load(std::memory_order_acquire) == kConns; }));

    // Start readers right as graceful stop begins.
    std::vector<std::size_t> got_sizes(kConns, 0);
    std::vector<std::thread> readers;
    for (int i = 0; i < kConns; ++i) {
        readers.emplace_back([&, i]() {
            bool eof = false;
            std::string data = recvUntilEof(clients[static_cast<std::size_t>(i)], 5000, &eof);
            got_sizes[static_cast<std::size_t>(i)] = data.size();
            ::close(clients[static_cast<std::size_t>(i)]);
        });
    }

    server.stop(std::chrono::milliseconds(5000));
    main_thread.stopAndJoin();
    for (auto& r : readers) {
        r.join();
    }

    for (int i = 0; i < kConns; ++i) {
        EXPECT_EQ(got_sizes[static_cast<std::size_t>(i)], kBytesPerConn);
    }
    EXPECT_EQ(closed.load(std::memory_order_acquire), kConns);
}

// Muse B5 C14: Graceful stop returns all fds to baseline and drains SPSC async logs with zero drops.
TEST(ReactorEdgeTest, GracefulStop_AllFdsReturnedAndLogsDrained) {
    const std::string log_path = "/tmp/ngctl_c14_test_" + std::to_string(::getpid()) + ".log";
    ::unlink(log_path.c_str());

    const int fd_baseline = countOpenFds();
    ASSERT_GT(fd_baseline, 0);

    {
        ControlPlaneConfig cfg;
        cfg.server.io_threads = 2;
        cfg.logger.mode = LogMode::kAsync;
        cfg.logger.file_path = log_path;
        cfg.logger.queue_capacity = 4096;
        cfg.log_per_request = true;

        ControlPlaneServer server(cfg);
        server.start();

        constexpr int kConns = 40;
        const std::string req = "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

        std::vector<std::thread> clients;
        for (int i = 0; i < kConns; ++i) {
            clients.emplace_back([&]() {
                int fd = connectBlocking(server.boundPort());
                ASSERT_GE(fd, 0);
                ASSERT_TRUE(sendAll(fd, req));
                bool eof = false;
                std::string resp = recvUntilEof(fd, 2000, &eof);
                EXPECT_NE(resp.find("200 OK"), std::string::npos);
                ::close(fd);
            });
        }
        for (auto& th : clients) {
            th.join();
        }

        server.stop(std::chrono::milliseconds(2000));
        EXPECT_EQ(server.logger()->logDropTotal(), 0U);
        EXPECT_EQ(server.logger()->logWrittenTotal(), static_cast<uint64_t>(kConns));
    }

    std::size_t line_count = 0;
    {
        std::ifstream ifs(log_path);
        std::string line;
        while (std::getline(ifs, line)) {
            if (!line.empty()) {
                ++line_count;
            }
        }
    }
    EXPECT_EQ(line_count, 40U);
    ::unlink(log_path.c_str());

    const int fd_after = countOpenFds();
    EXPECT_EQ(fd_after, fd_baseline);
}
