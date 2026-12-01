#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/tcp_connection.hpp"
#include "netguard_ctl/tcp_server.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <mutex>
#include <string>
#include <type_traits>
#include <unordered_map>

using namespace netguard_ctl;
using namespace netguard_ctl::test;

// Contract C2 — Closing TcpConnection inside callbacks without UAF (Channel::tie + deferred destroy).
TEST(NgCtl_C2, Explode_CloseInsideCallback) {
    // Subcase 4: Constructor cannot be invoked externally (only TcpConnection::create() ties after shared_ptr).
    static_assert(!std::is_constructible_v<TcpConnection,
                                           EventLoop*,
                                           uint64_t,
                                           std::string,
                                           int,
                                           std::string,
                                           WaterMarkConfig,
                                           ConnectionTimeoutConfig>,
                  "TcpConnection must only be constructed via TcpConnection::create()");

    // -------------------------------------------------------------------------
    // Subcase 1: Erase unique map entry inside onMessage, immediately send + read name();
    // weak_ptr stays alive at callback end, deferred functor observes live magic,
    // and weak_ptr expires once loop returns to waiting (destructor writes 0xDEAD).
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c2-s1");
        EventLoop* loop = loop_thread.startLoop();

        int sv[2] = {-1, -1};
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv), 0);

        std::unordered_map<uint64_t, TcpConnectionPtr> conn_map;
        std::weak_ptr<TcpConnection> weak_conn;
        std::atomic<uint32_t> magic_observer{TcpConnection::kAliveMagic};
        std::atomic<bool> alive_at_cb_end{false};
        std::atomic<uint32_t> magic_in_deferred{0};
        std::atomic<bool> deferred_ran{false};
        std::atomic<bool> name_ok{false};
        std::atomic<uint64_t> iter_when_cb_ran{0};

        loop->runInLoopSync([&]() {
            auto conn = TcpConnection::create(loop, 1, "c2-conn-1", sv[0], "unix:pair");
            conn->setDestroyMagicObserver(&magic_observer);
            weak_conn = conn;
            conn_map.emplace(1, conn);

            conn->setMessageCallback([&](TcpConnectionPtr c, Buffer* buf) {
                buf->retrieveAll();
                // Erase the ONLY external shared_ptr from map right inside onMessage!
                conn_map.erase(1);
                // Continue using c (send small buffer + read name()).
                c->send("still-alive");
                name_ok.store(c->name() == "c2-conn-1", std::memory_order_release);

                // Trigger close (defers connectDestroyed via queueInLoop).
                c->forceClose();

                // Deferred functor queued right alongside destroy observes alive magic.
                TcpConnectionPtr keep = weak_conn.lock();
                if (keep) {
                    loop->queueInLoop([keep, &magic_in_deferred, &deferred_ran]() {
                        magic_in_deferred.store(keep->magic(), std::memory_order_release);
                        deferred_ran.store(true, std::memory_order_release);
                    });
                }

                // At end of callback, weak_ptr MUST still lock!
                alive_at_cb_end.store(!weak_conn.expired(), std::memory_order_release);
                iter_when_cb_ran.store(loop->pollIterations(), std::memory_order_release);
            });

            conn->connectEstablished();
        });

        // Trigger onMessage.
        ASSERT_EQ(::send(sv[1], "ping", 4, MSG_NOSIGNAL), 4);

        ASSERT_TRUE(waitUntil([&]() { return deferred_ran.load(std::memory_order_acquire); },
                              std::chrono::milliseconds(2000)));
        EXPECT_TRUE(name_ok.load(std::memory_order_acquire));
        EXPECT_TRUE(alive_at_cb_end.load(std::memory_order_acquire));
        EXPECT_EQ(magic_in_deferred.load(std::memory_order_acquire), TcpConnection::kAliveMagic);

        // Once loop returns to waiting, weak_ptr MUST expire and destructor MUST write 0xDEAD.
        ASSERT_TRUE(waitUntil([&]() { return weak_conn.expired(); },
                              std::chrono::milliseconds(2000)));
        EXPECT_EQ(magic_observer.load(std::memory_order_acquire), TcpConnection::kDeadMagic);

        ::close(sv[1]);
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 2: Double forceClose() on same connection is idempotent (no double-free).
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c2-s2");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::atomic<int> disconnect_events{0};
        server.setMessageCallback([&](TcpConnectionPtr conn, Buffer* buf) {
            buf->retrieveAll();
            conn->forceClose();
            conn->forceClose();
        });
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (!conn->isConnected()) {
                disconnect_events.fetch_add(1, std::memory_order_release);
            }
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);
        ASSERT_TRUE(sendAll(cfd, "boom"));
        ASSERT_TRUE(waitUntil([&]() { return disconnect_events.load(std::memory_order_acquire) == 1; }));
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        EXPECT_EQ(disconnect_events.load(std::memory_order_acquire), 1);
        EXPECT_EQ(server.connectionCount(), 0U);

        ::close(cfd);
        server.stop();
        loop_thread.stopAndJoin();
    }

    // -------------------------------------------------------------------------
    // Subcase 3: Cross-thread send functor queued before connectDestroyed runs
    // after peer closed -> no EBADF, ASan clean.
    // -------------------------------------------------------------------------
    {
        EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c2-s3");
        EventLoop* loop = loop_thread.startLoop();

        TcpServerConfig cfg;
        cfg.io_threads = 0;
        TcpServer server(loop, cfg);

        std::mutex mu;
        TcpConnectionPtr captured;
        std::atomic<bool> closed{false};
        server.setConnectionCallback([&](TcpConnectionPtr conn) {
            if (conn->isConnected()) {
                std::lock_guard<std::mutex> lk(mu);
                captured = conn;
            } else {
                closed.store(true, std::memory_order_release);
            }
        });
        server.start();

        int cfd = connectBlocking(server.boundPort());
        ASSERT_GE(cfd, 0);
        ASSERT_TRUE(waitUntil([&]() {
            std::lock_guard<std::mutex> lk(mu);
            return captured != nullptr;
        }));

        TcpConnectionPtr conn;
        {
            std::lock_guard<std::mutex> lk(mu);
            conn = captured;
        }

        // Queue a close + cross-thread send from outside loop thread.
        ::close(cfd);
        conn->send("late-cross-thread-payload-1");
        ASSERT_TRUE(waitUntil([&]() { return closed.load(std::memory_order_acquire); }));
        // Wait for connectDestroyed to complete on loop thread.
        loop->runInLoopSync([]() {});
        // Even sending again after connectDestroyed must be a safe no-op (no EBADF).
        conn->send("late-cross-thread-payload-2");
        loop->runInLoopSync([]() {});

        conn.reset();
        {
            std::lock_guard<std::mutex> lk(mu);
            captured.reset();
        }
        server.stop();
        loop_thread.stopAndJoin();
    }
}

// Muse B5 C01: Closing connection via shutdown() and forceClose() inside onMessage
// while continuing to access conn->name(), peerAddress(), and writeComplete without UAF.
TEST(ReactorEdgeTest, CloseConnectionInsideOnMessage_NoUAF) {
    EventLoopThread loop_thread(EventLoopOptions{50, 512}, "c01");
    EventLoop* loop = loop_thread.startLoop();

    TcpServerConfig cfg;
    cfg.io_threads = 0;
    TcpServer server(loop, cfg);

    std::atomic<int> close_count{0};
    std::atomic<int> write_complete_count{0};
    std::atomic<bool> accessed_after_close{false};

    server.setWriteCompleteCallback([&](TcpConnectionPtr conn) {
        if (!conn->name().empty()) {
            write_complete_count.fetch_add(1, std::memory_order_release);
        }
    });
    server.setConnectionCallback([&](TcpConnectionPtr conn) {
        if (!conn->isConnected()) {
            close_count.fetch_add(1, std::memory_order_release);
        }
    });
    server.setMessageCallback([&](TcpConnectionPtr conn, Buffer* buf) {
        std::string msg = buf->retrieveAllAsString();
        if (msg == "SHUT") {
            conn->send("bye");
            conn->shutdown();
            bool ok = !conn->name().empty() && !conn->peerAddress().empty();
            accessed_after_close.store(ok, std::memory_order_release);
        } else {
            conn->forceClose();
            bool ok = !conn->name().empty() && !conn->peerAddress().empty();
            accessed_after_close.store(ok, std::memory_order_release);
        }
    });
    server.start();

    // Case A: shutdown() inside onMessage
    int c1 = connectBlocking(server.boundPort());
    ASSERT_GE(c1, 0);
    ASSERT_TRUE(sendAll(c1, "SHUT"));
    bool eof1 = false;
    std::string r1 = recvUntilEof(c1, 2000, &eof1);
    EXPECT_EQ(r1, "bye");
    EXPECT_TRUE(eof1);
    ::close(c1);
    ASSERT_TRUE(waitUntil([&]() { return close_count.load(std::memory_order_acquire) == 1; }));
    EXPECT_TRUE(accessed_after_close.load(std::memory_order_acquire));
    EXPECT_GE(write_complete_count.load(std::memory_order_acquire), 1);

    // Case B: forceClose() inside onMessage
    accessed_after_close.store(false, std::memory_order_release);
    int c2 = connectBlocking(server.boundPort());
    ASSERT_GE(c2, 0);
    ASSERT_TRUE(sendAll(c2, "KILL"));
    EXPECT_TRUE(waitForEof(c2, 2000));
    ::close(c2);
    ASSERT_TRUE(waitUntil([&]() { return close_count.load(std::memory_order_acquire) == 2; }));
    EXPECT_TRUE(accessed_after_close.load(std::memory_order_acquire));
    EXPECT_EQ(server.connectionCount(), 0U);

    server.stop();
    loop_thread.stopAndJoin();
}
