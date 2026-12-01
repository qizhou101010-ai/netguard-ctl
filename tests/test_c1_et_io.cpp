#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/tcp_server.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

using namespace netguard_ctl;
using namespace netguard_ctl::test;

// Contract C1 — Single-thread ET: accept4 drain, quantum read/write, fairness yield,
// half-close drain, write quantum re-enqueue, EMFILE backoff, and RST handling.
TEST(NgCtl_C1, Explode_EtAcceptReadWrite) {
    // -------------------------------------------------------------------------
    // Subcase 1: Old data without new edge (256KiB written, no close).
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s1");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::atomic<std::size_t> recv_bytes{0};
        std::atomic<bool> closed{false};
        server.setMessageCallback([&](TcpConnectionPtr, Buffer* buf) {
            recv_bytes.fetch_add(buf->readableBytes(), std::memory_order_release);
            buf->retrieveAll();
        });
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (!conn->isConnected()) {
                closed.store(true, std::memory_order_release);
            }
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);

        constexpr std::size_t kPayload = 256 * 1024;
        std::string payload(kPayload, 'A');
        ASSERT_TRUE(sendAll(cfd, payload));

        ASSERT_TRUE(waitUntil([&]() { return recv_bytes.load(std::memory_order_acquire) == kPayload; },
                              std::chrono::milliseconds(2000)));
        EXPECT_FALSE(closed.load(std::memory_order_acquire));
        EXPECT_EQ(server.connectionCount(), 1U);

        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 2: Fairness yield — A preloads 4MiB; A's first onMessage sends 1B
    // to B's peer; when A first reaches 1MiB, B must already have received its 1B.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s2");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::atomic<uint64_t> conn_a_id{0};
        std::atomic<uint64_t> conn_b_id{0};
        std::atomic<std::size_t> a_bytes{0};
        std::atomic<std::size_t> b_bytes{0};
        std::atomic<bool> b_delivered_at_1m{false};
        std::atomic<bool> checked_at_1m{false};
        std::atomic<bool> triggered_b{false};
        std::atomic<int> client_b_fd{-1};

        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                if (conn_a_id.load(std::memory_order_acquire) == 0) {
                    conn_a_id.store(conn->id(), std::memory_order_release);
                } else if (conn_b_id.load(std::memory_order_acquire) == 0) {
                    conn_b_id.store(conn->id(), std::memory_order_release);
                }
            }
        });

        server.setMessageCallback([&](TcpConnectionPtr conn, Buffer* buf) {
            const std::size_t n = buf->readableBytes();
            buf->retrieveAll();
            if (conn->id() == conn_a_id.load(std::memory_order_acquire)) {
                if (!triggered_b.exchange(true, std::memory_order_acq_rel)) {
                    const char one = 'Z';
                    ASSERT_EQ(::send(client_b_fd.load(std::memory_order_acquire), &one, 1, MSG_NOSIGNAL), 1);
                }
                const std::size_t total = a_bytes.fetch_add(n, std::memory_order_acq_rel) + n;
                if (total >= 1024 * 1024 && !checked_at_1m.exchange(true, std::memory_order_acq_rel)) {
                    b_delivered_at_1m.store(
                        b_bytes.load(std::memory_order_acquire) >= 1,
                        std::memory_order_release);
                }
            } else if (conn->id() == conn_b_id.load(std::memory_order_acquire)) {
                b_bytes.fetch_add(n, std::memory_order_release);
            }
        });

        server.start();

        int client_a_fd = connectBlocking(server.boundPort());
        ASSERT_GE(client_a_fd, 0);
        ASSERT_TRUE(waitUntil([&]() { return conn_a_id.load(std::memory_order_acquire) != 0; }));

        const int bfd = connectBlocking(server.boundPort());
        ASSERT_GE(bfd, 0);
        client_b_fd.store(bfd, std::memory_order_release);
        ASSERT_TRUE(waitUntil([&]() { return conn_b_id.load(std::memory_order_acquire) != 0; }));

        // Enlarge buffers and preload 4MiB into A from a helper writer thread (so A doesn't block).
        int buf_sz = 8 * 1024 * 1024;
        ::setsockopt(client_a_fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
        constexpr std::size_t kTotalA = 4 * 1024 * 1024;
        std::thread writer([&]() {
            std::string chunk(256 * 1024, 'X');
            for (std::size_t sent = 0; sent < kTotalA; sent += chunk.size()) {
                sendAll(client_a_fd, chunk, 5000);
            }
        });

        ASSERT_TRUE(waitUntil([&]() { return a_bytes.load(std::memory_order_acquire) == kTotalA; },
                              std::chrono::milliseconds(5000)));
        writer.join();

        EXPECT_TRUE(checked_at_1m.load(std::memory_order_acquire));
        EXPECT_TRUE(b_delivered_at_1m.load(std::memory_order_acquire))
            << "B's 1 byte was starved past A reaching 1MiB";
        EXPECT_EQ(b_bytes.load(std::memory_order_acquire), 1U);

        ::close(client_a_fd);
        ::close(bfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 3: Half-close — peer sends 100B then shutdown(SHUT_WR).
    // App sees 100B first, then read half-close within 500ms (idle timeout=30s),
    // writes PONG, peer reads PONG then 0.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s3");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        cfg.timeouts.idle_ticks = 600;  // 30s at 50ms tick
        TcpServer server(loop, cfg);

        std::mutex ev_mu;
        std::vector<std::string> events;
        std::string got_payload;
        std::atomic<bool> saw_half_close{false};

        server.setMessageCallback([&](TcpConnectionPtr, Buffer* buf) {
            std::lock_guard<std::mutex> lk(ev_mu);
            got_payload.append(buf->retrieveAllAsString());
            events.push_back("msg");
        });
        server.setHalfCloseCallback([&](TcpConnectionPtr conn) {
            {
                std::lock_guard<std::mutex> lk(ev_mu);
                events.push_back("half_close");
            }
            saw_half_close.store(true, std::memory_order_release);
            conn->send("PONG");
            conn->shutdown();
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);

        const std::string req(100, 'H');
        const auto t0 = std::chrono::steady_clock::now();
        ASSERT_TRUE(sendAll(cfd, req));
        ASSERT_EQ(::shutdown(cfd, SHUT_WR), 0);

        ASSERT_TRUE(waitUntil([&]() { return saw_half_close.load(std::memory_order_acquire); },
                              std::chrono::milliseconds(500)));
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::steady_clock::now() - t0)
                                    .count();
        EXPECT_LT(elapsed_ms, 500);

        bool saw_eof = false;
        std::string reply = recvUntilEof(cfd, 2000, &saw_eof);
        EXPECT_TRUE(saw_eof);
        EXPECT_EQ(reply, "PONG");

        {
            std::lock_guard<std::mutex> lk(ev_mu);
            EXPECT_EQ(got_payload, req);
            ASSERT_GE(events.size(), 2U);
            EXPECT_EQ(events.front(), "msg");
            EXPECT_EQ(events.back(), "half_close");
        }

        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 4: Write quantum re-enqueue — SO_SNDBUF/SO_RCVBUF = 8MiB,
    // functor sends 256KiB -> sendmsgCalls() <= 2 at functor return,
    // peer receives full 256KiB within 1s, total sendmsgCalls() >= 4.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s4");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::mutex conn_mu;
        TcpConnectionPtr server_conn;
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                int buf_sz = 8 * 1024 * 1024;
                ::setsockopt(conn->fd(), SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
                std::lock_guard<std::mutex> lk(conn_mu);
                server_conn = conn;
            }
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);
        int buf_sz = 8 * 1024 * 1024;
        ::setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

        ASSERT_TRUE(waitUntil([&]() {
            std::lock_guard<std::mutex> lk(conn_mu);
            return server_conn != nullptr;
        }));

        TcpConnectionPtr conn;
        {
            std::lock_guard<std::mutex> lk(conn_mu);
            conn = server_conn;
        }

        constexpr std::size_t kSendLen = 256 * 1024;
        std::string data(kSendLen, 'W');
        std::atomic<uint64_t> calls_at_functor_return{999};

        loop->runInLoopSync([&]() {
            conn->send(data);
            calls_at_functor_return.store(conn->sendmsgCalls(), std::memory_order_release);
        });

        EXPECT_LE(calls_at_functor_return.load(std::memory_order_acquire), 2U);

        std::string received;
        ASSERT_TRUE(recvExact(cfd, &received, kSendLen, 1000));
        EXPECT_EQ(received, data);
        EXPECT_GE(conn->sendmsgCalls(), 4U);

        conn.reset();
        {
            std::lock_guard<std::mutex> lk(conn_mu);
            server_conn.reset();
        }
        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 5a: Accept drain — 32 non-blocking connects accepted in one batch.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s5a");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::atomic<int> accepted{0};
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                accepted.fetch_add(1, std::memory_order_release);
            }
        });
        server.start();

        std::vector<int> fds;
        fds.reserve(32);
        for (int i = 0; i < 32; ++i) {
            int fd = connectNonBlocking(server.boundPort());
            ASSERT_GE(fd, 0);
            fds.push_back(fd);
        }
        for (int fd : fds) {
            ASSERT_TRUE(waitWritable(fd, 2000));
        }
        ASSERT_TRUE(waitUntil([&]() { return accepted.load(std::memory_order_acquire) == 32; },
                              std::chrono::milliseconds(2000)));

        for (int fd : fds) {
            ::close(fd);
        }
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 5b: EMFILE backoff — lower RLIMIT_NOFILE so accept4 hits EMFILE;
    // 50ms timer still fires within 300ms, accept_emfile_total >= 1; freeing
    // placeholder fds drains backlog within 1s.
    // -------------------------------------------------------------------------
    {
        struct rlimit orig_rl {};
        ASSERT_EQ(::getrlimit(RLIMIT_NOFILE, &orig_rl), 0);
        struct RlimitRestore {
            struct rlimit rl;
            ~RlimitRestore() { ::setrlimit(RLIMIT_NOFILE, &rl); }
        } restore_guard{orig_rl};

        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s5b");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::atomic<int> accepted{0};
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                accepted.fetch_add(1, std::memory_order_release);
            }
        });
        server.start();

        // Create client socket before exhausting fd table.
        int cfd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        ASSERT_GE(cfd, 0);

        const int high_fd = highestOpenFd();
        struct rlimit low_rl = orig_rl;
        low_rl.rlim_cur = static_cast<rlim_t>(high_fd + 16);
        if (low_rl.rlim_cur < orig_rl.rlim_max) {
            ASSERT_EQ(::setrlimit(RLIMIT_NOFILE, &low_rl), 0);

            std::vector<int> placeholders;
            while (true) {
                int p = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
                if (p < 0) {
                    break;
                }
                placeholders.push_back(p);
            }

            // Connect while fd table is completely full -> kernel queues in listen backlog,
            // server accept4 gets EMFILE!
            struct sockaddr_in addr {};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(server.boundPort());
            ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            int rc = ::connect(cfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
            ASSERT_TRUE(rc == 0 || errno == EINPROGRESS);

            const uint64_t ticks_before = loop->timerTicksApplied();
            ASSERT_TRUE(waitUntil([&]() { return server.acceptEmfileTotal() >= 1; },
                                  std::chrono::milliseconds(500)));
            // 50ms timer MUST continue firing within 300ms (proves accept4 does not spin!).
            ASSERT_TRUE(waitUntil(
                [&]() { return loop->timerTicksApplied() >= ticks_before + 2; },
                std::chrono::milliseconds(300)));

            // Release placeholder fds -> ET backlog must be accepted within 1s without new edge.
            for (int p : placeholders) {
                ::close(p);
            }
            placeholders.clear();

            ASSERT_TRUE(waitUntil([&]() { return accepted.load(std::memory_order_acquire) >= 1; },
                                  std::chrono::milliseconds(1000)));
        }

        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 6: Peer closes with SO_LINGER=0 (RST) while server keeps sending.
    // Process stays alive (SIGPIPE ignored, MSG_NOSIGNAL), connection error-closes.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c1-s6");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::mutex conn_mu;
        TcpConnectionPtr server_conn;
        std::atomic<bool> saw_error{false};
        std::atomic<bool> saw_disconnect{false};

        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                std::lock_guard<std::mutex> lk(conn_mu);
                server_conn = conn;
            } else {
                saw_disconnect.store(true, std::memory_order_release);
            }
        });
        server.setErrorCallback([&](TcpConnectionPtr, int) {
            saw_error.store(true, std::memory_order_release);
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);
        ASSERT_TRUE(waitUntil([&]() {
            std::lock_guard<std::mutex> lk(conn_mu);
            return server_conn != nullptr;
        }));

        struct linger lg {1, 0};
        ASSERT_EQ(::setsockopt(cfd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)), 0);
        ::close(cfd);

        TcpConnectionPtr conn;
        {
            std::lock_guard<std::mutex> lk(conn_mu);
            conn = server_conn;
        }

        // Keep sending on the reset connection; process must survive and close via error path.
        for (int i = 0; i < 5 && !saw_disconnect.load(std::memory_order_acquire); ++i) {
            conn->send(std::string(4096, 'R'));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        ASSERT_TRUE(waitUntil([&]() { return saw_disconnect.load(std::memory_order_acquire); },
                              std::chrono::milliseconds(2000)));
        EXPECT_TRUE(saw_error.load(std::memory_order_acquire));

        conn.reset();
        {
            std::lock_guard<std::mutex> lk(conn_mu);
            server_conn.reset();
        }
        server.stop();
        loop_thread.stopAndJoin();
    }
}

// Muse B5 C04: Peer sends request in two chunks + shutdown(SHUT_WR); server drains full
// response before closing and triggers writeCompleteCallback_ before closeCallback_.
TEST(ReactorEdgeTest, PeerHalfClose_DrainsFullResponse) {
    EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c04");
    EventLoop* loop = loop_thread.startLoop();

    TcpServerConfig cfg;
    cfg.io_threads = 0;
    TcpServer server(loop, cfg);

    std::mutex order_mu;
    std::vector<std::string> order;
    std::string req_accum;
    const std::string expected_resp(128 * 1024, 'D');

    server.setMessageCallback([&](TcpConnectionPtr conn, Buffer* buf) {
        req_accum.append(buf->retrieveAllAsString());
        if (req_accum == "PART1-PART2") {
            conn->send(expected_resp);
        }
    });
    server.setWriteCompleteCallback([&](TcpConnectionPtr) {
        std::lock_guard<std::mutex> lk(order_mu);
        order.push_back("write_complete");
    });
    server.setConnectionCallback([&](TcpConnectionPtr conn) {
        if (!conn->isConnected()) {
            std::lock_guard<std::mutex> lk(order_mu);
            order.push_back("close");
        }
    });
    server.start();

    int cfd = connectBlocking(server.boundPort());
    ASSERT_GE(cfd, 0);

    ASSERT_TRUE(sendAll(cfd, "PART1-"));
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_TRUE(sendAll(cfd, "PART2"));
    ASSERT_EQ(::shutdown(cfd, SHUT_WR), 0);

    bool saw_eof = false;
    std::string got = recvUntilEof(cfd, 2000, &saw_eof);
    EXPECT_TRUE(saw_eof);
    EXPECT_EQ(got.size(), expected_resp.size());
    EXPECT_TRUE(got == expected_resp);

    ASSERT_TRUE(waitUntil([&]() {
        std::lock_guard<std::mutex> lk(order_mu);
        return order.size() >= 2U;
    }));

    {
        std::lock_guard<std::mutex> lk(order_mu);
        EXPECT_EQ(order.front(), "write_complete");
        EXPECT_EQ(order.back(), "close");
    }

    ::close(cfd);
    server.stop();
    loop_thread.stopAndJoin();
}
