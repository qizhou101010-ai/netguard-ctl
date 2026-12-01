#include "netguard_ctl/binary_codec.hpp"
#include "netguard_ctl/control_plane.hpp"
#include "netguard_ctl/http_codec.hpp"
#include "test_helpers.hpp"

#include <gtest/gtest.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using namespace netguard_ctl;
using namespace netguard_ctl::test;

namespace {

// Read a single complete NG01 binary frame from blocking socket fd.
bool recvBinaryFrame(int fd, uint16_t* out_type, std::string* out_payload, int timeout_ms = 2000) {
    std::string hdr;
    if (!recvExact(fd, &hdr, 12, timeout_ms)) {
        return false;
    }
    if (std::memcmp(hdr.data(), "NG01", 4) != 0) {
        return false;
    }
    const auto* raw = reinterpret_cast<const uint8_t*>(hdr.data());
    const uint32_t len = static_cast<uint32_t>(raw[4]) |
                         (static_cast<uint32_t>(raw[5]) << 8U) |
                         (static_cast<uint32_t>(raw[6]) << 16U) |
                         (static_cast<uint32_t>(raw[7]) << 24U);
    *out_type = static_cast<uint16_t>(raw[8]) |
                static_cast<uint16_t>(static_cast<uint16_t>(raw[9]) << 8U);
    if (len == 0) {
        out_payload->clear();
        return true;
    }
    return recvExact(fd, out_payload, len, timeout_ms);
}

// Read one complete HTTP/1.x response (headers + Content-Length body) from a buffered reader.
struct SimpleHttpReader {
    int fd{-1};
    std::string buf;

    bool readResponse(int* out_status,
                      std::size_t* out_content_length,
                      std::string* out_body,
                      bool head_request = false,
                      int timeout_ms = 2000) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
        auto fillMore = [&]() -> bool {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) {
                return false;
            }
            int rem = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            struct pollfd pfd {fd, POLLIN, 0};
            if (::poll(&pfd, 1, std::max(1, rem)) <= 0) {
                return false;
            }
            char tmp[8192];
            ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
            if (n <= 0) {
                return false;
            }
            buf.append(tmp, static_cast<std::size_t>(n));
            return true;
        };

        std::size_t hdr_end = std::string::npos;
        while ((hdr_end = buf.find("\r\n\r\n")) == std::string::npos) {
            if (!fillMore()) {
                return false;
            }
        }

        const std::string hdrs = buf.substr(0, hdr_end);
        buf.erase(0, hdr_end + 4);

        // Parse status code from "HTTP/1.1 <code> ..."
        const std::size_t sp1 = hdrs.find(' ');
        if (sp1 == std::string::npos) {
            return false;
        }
        *out_status = std::atoi(hdrs.c_str() + sp1 + 1);

        // Find Content-Length (case-insensitive simple scan).
        std::size_t cl = 0;
        const std::string needle = "Content-Length:";
        const std::size_t pos = hdrs.find(needle);
        if (pos != std::string::npos) {
            cl = static_cast<std::size_t>(std::strtoull(hdrs.c_str() + pos + needle.size(), nullptr, 10));
        }
        if (out_content_length != nullptr) {
            *out_content_length = cl;
        }

        if (head_request) {
            out_body->clear();
            return true;
        }

        while (buf.size() < cl) {
            if (!fillMore()) {
                return false;
            }
        }
        *out_body = buf.substr(0, cl);
        buf.erase(0, cl);
        return true;
    }
};

}  // namespace

// Contract C5 — Dual protocol single port, binary framing boundaries, HTTP/1.1 Keep-Alive,
// pipelining, malformed header/length rejection, protocol locking, and 16/8 pipeline backpressure.
TEST(NgCtl_C5, Explode_CodecBoundaries) {
    ControlPlaneConfig cfg;
    cfg.server.io_threads = 0;
    cfg.logger.mode = LogMode::kOff;
    ControlPlaneServer server(cfg);
    server.start();
    const uint16_t port = server.boundPort();

    // -------------------------------------------------------------------------
    // Subcase 1: Binary framing — sticky 2 frames, 3+9 header & 2-part payload split,
    // payload_len = 0xFFFFFFFF (0 callbacks, close, VmRSS < 8MiB), declared 100B EOF after 10B.
    // -------------------------------------------------------------------------
    {
        // Sticky 2 frames in single write.
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        std::string f1 = encodeBinaryFrame(1, 0, "alpha-frame");
        std::string f2 = encodeBinaryFrame(1, 0, "beta-frame-2");
        ASSERT_TRUE(sendAll(fd, f1 + f2));

        uint16_t t1 = 0, t2 = 0;
        std::string p1, p2;
        ASSERT_TRUE(recvBinaryFrame(fd, &t1, &p1));
        ASSERT_TRUE(recvBinaryFrame(fd, &t2, &p2));
        EXPECT_EQ(t1, 2U);
        EXPECT_EQ(p1, "alpha-frame");
        EXPECT_EQ(t2, 2U);
        EXPECT_EQ(p2, "beta-frame-2");

        // Header split 3+9 bytes, payload split in two pieces.
        std::string f3 = encodeBinaryFrame(1, 0, "split-payload-hello-world");
        ASSERT_TRUE(sendAllBytes(fd, f3.data(), 3));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        ASSERT_TRUE(sendAllBytes(fd, f3.data() + 3, 9));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        const std::size_t half = (f3.size() - 12) / 2;
        ASSERT_TRUE(sendAllBytes(fd, f3.data() + 12, half));
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        ASSERT_TRUE(sendAllBytes(fd, f3.data() + 12 + half, f3.size() - 12 - half));

        uint16_t t3 = 0;
        std::string p3;
        ASSERT_TRUE(recvBinaryFrame(fd, &t3, &p3));
        EXPECT_EQ(t3, 2U);
        EXPECT_EQ(p3, "split-payload-hello-world");
        ::close(fd);
    }

    {
        // payload_len = 0xFFFFFFFF -> 0 callbacks, close, VmRSS delta < 8MiB.
        const uint64_t frames_before = server.binaryFramesTotal();
        const uint64_t rss_before = readVmRssKiB();
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        char bad_hdr[12] = {'N', 'G', '0', '1', '\xFF', '\xFF', '\xFF', '\xFF', 1, 0, 0, 0};
        ASSERT_TRUE(sendAllBytes(fd, bad_hdr, sizeof(bad_hdr)));
        EXPECT_TRUE(waitForEof(fd, 2000));
        ::close(fd);
        EXPECT_EQ(server.binaryFramesTotal(), frames_before);
        const uint64_t rss_after = readVmRssKiB();
        if (rss_after > rss_before) {
            EXPECT_LT(rss_after - rss_before, 8192ULL)
                << "rss_before=" << rss_before << " rss_after=" << rss_after;
        }
    }

    {
        // Declared 100 bytes, send only 10 bytes then FIN -> 0 callbacks, closed.
        const uint64_t frames_before = server.binaryFramesTotal();
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        std::string full = encodeBinaryFrame(1, 0, std::string(100, 'Q'));
        ASSERT_TRUE(sendAllBytes(fd, full.data(), 12 + 10));
        ASSERT_EQ(::shutdown(fd, SHUT_WR), 0);
        EXPECT_TRUE(waitForEof(fd, 2000));
        ::close(fd);
        EXPECT_EQ(server.binaryFramesTotal(), frames_before);
    }

    // -------------------------------------------------------------------------
    // Subcase 2: 3 pipelined GET /healthz in one write + 4th request + split \r\n\r | \n.
    // -------------------------------------------------------------------------
    {
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        const std::string req = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        ASSERT_TRUE(sendAll(fd, req + req + req));

        SimpleHttpReader reader{fd, {}};
        for (int i = 0; i < 3; ++i) {
            int st = 0;
            std::string body;
            ASSERT_TRUE(reader.readResponse(&st, nullptr, &body));
            EXPECT_EQ(st, 200);
            EXPECT_EQ(body, "ok\n");
        }

        // Split between "\r\n\r" and "\n".
        ASSERT_TRUE(sendAll(fd, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r"));
        std::this_thread::sleep_for(std::chrono::milliseconds(15));
        ASSERT_TRUE(sendAll(fd, "\n"));
        int st = 0;
        std::string body;
        ASSERT_TRUE(reader.readResponse(&st, nullptr, &body));
        EXPECT_EQ(st, 200);
        EXPECT_EQ(body, "ok\n");
        ::close(fd);
    }

    // -------------------------------------------------------------------------
    // Subcase 3: POST /api/v1/allowlist (CL: 5, body "hello") pipelined with GET /healthz.
    // -------------------------------------------------------------------------
    {
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        std::string burst =
            "POST /api/v1/allowlist HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello"
            "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        ASSERT_TRUE(sendAll(fd, burst));

        SimpleHttpReader reader{fd, {}};
        int st1 = 0, st2 = 0;
        std::string b1, b2;
        ASSERT_TRUE(reader.readResponse(&st1, nullptr, &b1));
        ASSERT_TRUE(reader.readResponse(&st2, nullptr, &b2));
        EXPECT_EQ(st1, 200);
        EXPECT_EQ(b1, "ok\n");
        EXPECT_EQ(st2, 200);
        EXPECT_EQ(b2, "ok\n");
        ::close(fd);
    }

    // -------------------------------------------------------------------------
    // Subcase 4: HEAD /healthz pipelined with GET /healthz.
    // First response has Content-Length: 3 and ZERO body bytes on the wire before second status line!
    // -------------------------------------------------------------------------
    {
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        std::string burst =
            "HEAD /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
            "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        ASSERT_TRUE(sendAll(fd, burst));

        SimpleHttpReader reader{fd, {}};
        int st1 = 0, st2 = 0;
        std::size_t cl1 = 0;
        std::string b1, b2;
        ASSERT_TRUE(reader.readResponse(&st1, &cl1, &b1, /*head_request=*/true));
        EXPECT_EQ(st1, 200);
        EXPECT_EQ(cl1, 3U);
        // Immediate next bytes in stream must start the second HTTP response (NOT "ok\n").
        ASSERT_TRUE(reader.readResponse(&st2, nullptr, &b2, /*head_request=*/false));
        EXPECT_EQ(st2, 200);
        EXPECT_EQ(b2, "ok\n");
        ::close(fd);
    }

    // -------------------------------------------------------------------------
    // Subcase 5: HTTP/1.0 without keep-alive & HTTP/1.1 with Connection: close ->
    // read full response then EOF 0.
    // -------------------------------------------------------------------------
    {
        int fd1 = connectBlocking(port);
        ASSERT_GE(fd1, 0);
        ASSERT_TRUE(sendAll(fd1, "GET /healthz HTTP/1.0\r\n\r\n"));
        bool eof1 = false;
        std::string r1 = recvUntilEof(fd1, 2000, &eof1);
        EXPECT_TRUE(eof1);
        EXPECT_NE(r1.find("200 OK"), std::string::npos);
        EXPECT_NE(r1.find("\r\n\r\nok\n"), std::string::npos);
        ::close(fd1);

        int fd2 = connectBlocking(port);
        ASSERT_GE(fd2, 0);
        ASSERT_TRUE(sendAll(fd2, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
        bool eof2 = false;
        std::string r2 = recvUntilEof(fd2, 2000, &eof2);
        EXPECT_TRUE(eof2);
        EXPECT_NE(r2.find("200 OK"), std::string::npos);
        EXPECT_NE(r2.find("\r\n\r\nok\n"), std::string::npos);
        ::close(fd2);
    }

    // -------------------------------------------------------------------------
    // Subcase 6: Malformed HTTP requests on fresh connections ->
    // 400 (dup CL), 400 (chunked), 413 (CL: 2147483647, VmRSS < 8MiB),
    // 431 (9KiB header), 400 (missing Host), 400 (header NUL), 400 (obs-fold).
    // -------------------------------------------------------------------------
    {
        struct BadCase {
            std::string raw;
            int expected_status;
            bool check_rss;
        };

        std::string big_hdr = "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Pad: ";
        big_hdr.append(9 * 1024, 'A');
        big_hdr.append("\r\n\r\n");

        std::string nul_hdr = "GET /healthz HTTP/1.1\r\nHost: x\r\nX-Bad: a";
        nul_hdr.push_back('\0');
        nul_hdr.append("b\r\n\r\n");

        std::vector<BadCase> cases = {
            {"GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", 400, false},
            {"POST /api/v1/allowlist HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", 400, false},
            {"POST /api/v1/allowlist HTTP/1.1\r\nHost: x\r\nContent-Length: 2147483647\r\n\r\n", 413, true},
            {big_hdr, 431, false},
            {"GET /healthz HTTP/1.1\r\nUser-Agent: nohost\r\n\r\n", 400, false},
            {nul_hdr, 400, false},
            {"GET /healthz HTTP/1.1\r\nHost: x\r\n obs-fold: bad\r\n\r\n", 400, false},
        };

        for (std::size_t i = 0; i < cases.size(); ++i) {
            const uint64_t rss_before = readVmRssKiB();
            int fd = connectBlocking(port);
            ASSERT_GE(fd, 0);
            ASSERT_TRUE(sendAll(fd, cases[i].raw));
            bool saw_eof = false;
            std::string resp = recvUntilEof(fd, 2000, &saw_eof);
            ::close(fd);

            EXPECT_TRUE(saw_eof) << "case " << i;
            EXPECT_NE(resp.find("HTTP/1.1 " + std::to_string(cases[i].expected_status)),
                      std::string::npos)
                << "case " << i << " got: " << resp;

            if (cases[i].check_rss) {
                const uint64_t rss_after = readVmRssKiB();
                if (rss_after > rss_before) {
                    EXPECT_LT(rss_after - rss_before, 8192ULL);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Subcase 7: Protocol lock — NG01 carrying "GET /healthz", GET carrying "NG01",
    // and unknown prefix "XXXX" closes.
    // -------------------------------------------------------------------------
    {
        // Binary carrying HTTP text.
        int fd1 = connectBlocking(port);
        ASSERT_GE(fd1, 0);
        const std::string http_like = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        ASSERT_TRUE(sendAll(fd1, encodeBinaryFrame(1, 0, http_like)));
        uint16_t ty = 0;
        std::string pay;
        ASSERT_TRUE(recvBinaryFrame(fd1, &ty, &pay));
        EXPECT_EQ(ty, 2U);
        EXPECT_EQ(pay, http_like);
        ::close(fd1);

        // HTTP carrying NG01 in body.
        int fd2 = connectBlocking(port);
        ASSERT_GE(fd2, 0);
        std::string req = "GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nNG01";
        ASSERT_TRUE(sendAll(fd2, req));
        SimpleHttpReader reader{fd2, {}};
        int st = 0;
        std::string body;
        ASSERT_TRUE(reader.readResponse(&st, nullptr, &body));
        EXPECT_EQ(st, 200);
        EXPECT_EQ(body, "ok\n");
        ::close(fd2);

        // Unknown 4 bytes "XXXX" -> closed.
        int fd3 = connectBlocking(port);
        ASSERT_GE(fd3, 0);
        ASSERT_TRUE(sendAll(fd3, "XXXX"));
        EXPECT_TRUE(waitForEof(fd3, 2000));
        ::close(fd3);
    }

    // Stub routes check (/api/v1/alerts, /metrics).
    {
        int fd = connectBlocking(port);
        ASSERT_GE(fd, 0);
        ASSERT_TRUE(sendAll(fd,
                            "GET /api/v1/alerts HTTP/1.1\r\nHost: x\r\n\r\n"
                            "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n"));
        SimpleHttpReader reader{fd, {}};
        int st1 = 0, st2 = 0;
        std::string b1, b2;
        ASSERT_TRUE(reader.readResponse(&st1, nullptr, &b1));
        ASSERT_TRUE(reader.readResponse(&st2, nullptr, &b2));
        EXPECT_EQ(st1, 200);
        EXPECT_EQ(b1, "[]\n");
        EXPECT_EQ(st2, 200);
        EXPECT_NE(b2.find("netguard_ctl_up 1\n"), std::string::npos);
        ::close(fd);
    }

    server.stop();

    // -------------------------------------------------------------------------
    // Subcase 8: 1000 pipelined GET /healthz with deferred replies ->
    // in-flight capped <= 16, EPOLLIN stripped; releasing replies one-by-one
    // delivers all 1000 responses in exact order with VmRSS delta < 8MiB.
    // -------------------------------------------------------------------------
    {
        ControlPlaneConfig pcfg;
        pcfg.server.io_threads = 0;
        pcfg.logger.mode = LogMode::kOff;
        pcfg.http_pipeline_high = 16;
        pcfg.http_pipeline_resume = 8;
        ControlPlaneServer pserver(pcfg);

        struct HeldReq {
            uint64_t seq;
            HttpResponder responder;
        };
        std::mutex hold_mu;
        std::deque<HeldReq> held;
        std::atomic<std::size_t> cur_in_flight{0};
        std::atomic<std::size_t> max_in_flight{0};
        std::atomic<uint64_t> next_seq{0};
        std::mutex conn_mu;
        TcpConnectionPtr pipe_conn;

        pserver.setCustomHttpHandler([&](TcpConnectionPtr conn, HttpRequest, HttpResponder resp) {
            {
                std::lock_guard<std::mutex> lk(conn_mu);
                if (!pipe_conn) {
                    pipe_conn = conn;
                }
            }
            const std::size_t cur = cur_in_flight.fetch_add(1, std::memory_order_acq_rel) + 1;
            std::size_t prev_max = max_in_flight.load(std::memory_order_relaxed);
            while (cur > prev_max && !max_in_flight.compare_exchange_weak(prev_max, cur)) {
            }
            const uint64_t seq = next_seq.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(hold_mu);
            held.push_back(HeldReq{seq, std::move(resp)});
        });
        pserver.start();

        // Warm up pserver's fresh EventLoopThread so GCC 13 libasan's one-time per-thread
        // FakeStack ring buffers (1MiB per active size class for an 8MiB default stack) are
        // faulted before taking the VmRSS baseline for the 1000-request pipelined burst.
        {
            constexpr int kWarmReqs = 1000;
            const std::string warm_req = "GET /healthz HTTP/1.1\r\nHost: warm\r\n\r\n";
            std::string warm_burst;
            warm_burst.reserve(warm_req.size() * kWarmReqs);
            for (int i = 0; i < kWarmReqs; ++i) {
                warm_burst.append(warm_req);
            }
            int warm_fd = connectBlocking(pserver.boundPort(), "127.0.0.1", 512 * 1024, 512 * 1024);
            ASSERT_GE(warm_fd, 0);
            ASSERT_TRUE(sendAll(warm_fd, warm_burst, 2000));

            std::string warm_tmp(16384, '\0');
            std::string warm_rx;
            warm_rx.reserve(32 * 1024);
            int warm_released = 0;
            const auto warm_deadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
            while (warm_released < kWarmReqs && std::chrono::steady_clock::now() < warm_deadline) {
                HeldReq warm_item;
                bool got = false;
                {
                    std::lock_guard<std::mutex> lk(hold_mu);
                    if (!held.empty()) {
                        warm_item = std::move(held.front());
                        held.pop_front();
                        got = true;
                    }
                }
                if (got) {
                    HttpResponse wr;
                    wr.status_code = 200;
                    wr.reason = "OK";
                    wr.body = "warm\n";
                    cur_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                    warm_item.responder.reply(std::move(wr));
                    ++warm_released;
                    if ((warm_released & 15) == 0) {
                        while (::recv(warm_fd, warm_tmp.data(), warm_tmp.size(), MSG_DONTWAIT) > 0) {
                        }
                    }
                } else {
                    while (::recv(warm_fd, warm_tmp.data(), warm_tmp.size(), MSG_DONTWAIT) > 0) {
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
            ASSERT_EQ(warm_released, kWarmReqs);
            ::close(warm_fd);
            ASSERT_TRUE(waitUntil([&]() { return pserver.connectionCount() == 0U; },
                                  std::chrono::milliseconds(2000)));
            {
                std::lock_guard<std::mutex> lk(conn_mu);
                pipe_conn.reset();
            }
            cur_in_flight.store(0, std::memory_order_release);
            max_in_flight.store(0, std::memory_order_release);
            next_seq.store(0, std::memory_order_release);
        }

        int fd = connectBlocking(pserver.boundPort());
        ASSERT_GE(fd, 0);
        int big_buf = 512 * 1024;
        ::setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &big_buf, sizeof(big_buf));
        ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &big_buf, sizeof(big_buf));

        constexpr int kTotalReqs = 1000;
        const std::string one_req = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
        std::string all_reqs;
        all_reqs.reserve(one_req.size() * kTotalReqs);
        for (int i = 0; i < kTotalReqs; ++i) {
            all_reqs.append(one_req);
        }

        SimpleHttpReader reader{fd, {}};
        reader.buf.reserve(32 * 1024);
        std::string drain_tmp(16384, '\0');

        const uint64_t rss_before = readVmRssKiB();

        // 33KiB easily fits in socket send buffer in a single burst on this thread
        // (avoids spawning extra ASan test threads whose fake-stacks skew VmRSS).
        ASSERT_TRUE(sendAll(fd, all_reqs, 2000));

        ASSERT_TRUE(waitUntil([&]() { return cur_in_flight.load(std::memory_order_acquire) == 16U; },
                              std::chrono::milliseconds(2000)));
        std::this_thread::sleep_for(std::chrono::milliseconds(40));

        EXPECT_LE(max_in_flight.load(std::memory_order_acquire), 16U);
        TcpConnectionPtr check_conn;
        {
            std::lock_guard<std::mutex> lk(conn_mu);
            check_conn = pipe_conn;
        }
        ASSERT_TRUE(check_conn != nullptr);
        EXPECT_TRUE(check_conn->isReadPaused());
        bool channel_reading = true;
        check_conn->getLoop()->runInLoopSync([&]() { channel_reading = check_conn->isChannelReading(); });
        EXPECT_FALSE(channel_reading);
        check_conn.reset();

        const uint64_t rss_after_16 = readVmRssKiB();
        // Release responders one-by-one while draining responses on this thread in exact FIFO order.
        int released = 0;
        int received_ok = 0;

        auto drainAvailable = [&]() {
            while (true) {
                ssize_t n = ::recv(fd, drain_tmp.data(), drain_tmp.size(), MSG_DONTWAIT);
                if (n > 0) {
                    reader.buf.append(drain_tmp.data(), static_cast<std::size_t>(n));
                    continue;
                }
                break;
            }
            while (received_ok < released) {
                std::size_t hdr_end = reader.buf.find("\r\n\r\n");
                if (hdr_end == std::string::npos) {
                    break;
                }
                std::size_t cl = 0;
                std::size_t pos = reader.buf.find("Content-Length:");
                if (pos != std::string::npos && pos < hdr_end) {
                    cl = static_cast<std::size_t>(
                        std::strtoull(reader.buf.c_str() + pos + 15, nullptr, 10));
                }
                if (reader.buf.size() < hdr_end + 4 + cl) {
                    break;
                }
                EXPECT_EQ(reader.buf.compare(0, 12, "HTTP/1.1 200"), 0);
                std::string body = reader.buf.substr(hdr_end + 4, cl);
                reader.buf.erase(0, hdr_end + 4 + cl);
                EXPECT_EQ(body, "ok-" + std::to_string(received_ok) + "\n");
                ++received_ok;
            }
        };

        const auto release_deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);
        while (released < kTotalReqs && std::chrono::steady_clock::now() < release_deadline) {
            HeldReq item;
            bool got = false;
            {
                std::lock_guard<std::mutex> lk(hold_mu);
                if (!held.empty()) {
                    item = std::move(held.front());
                    held.pop_front();
                    got = true;
                }
            }
            if (got) {
                HttpResponse r;
                r.status_code = 200;
                r.reason = "OK";
                r.body = "ok-" + std::to_string(item.seq) + "\n";
                cur_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                item.responder.reply(std::move(r));
                ++released;
                if ((released & 15) == 0) {
                    drainAvailable();
                }
            } else {
                drainAvailable();
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }

        while (received_ok < kTotalReqs) {
            int st = 0;
            std::string body;
            ASSERT_TRUE(reader.readResponse(&st, nullptr, &body, false, 3000));
            EXPECT_EQ(st, 200);
            EXPECT_EQ(body, "ok-" + std::to_string(received_ok) + "\n");
            ++received_ok;
        }

        EXPECT_EQ(released, kTotalReqs);
        EXPECT_EQ(received_ok, kTotalReqs);
        EXPECT_LE(max_in_flight.load(std::memory_order_acquire), 16U);

        const uint64_t rss_after = readVmRssKiB();
        if (rss_after > rss_before) {
            EXPECT_LT(rss_after - rss_before, 8192ULL)
                << "rss_before=" << rss_before
                << " rss_after_16=" << rss_after_16
                << " rss_after=" << rss_after;
        }

        {
            std::lock_guard<std::mutex> lk(conn_mu);
            pipe_conn.reset();
        }
        ::close(fd);
        pserver.stop();
    }
}

// Muse B5 C09 & C10: Binary 1-byte fragments + 5 sticky frames + oversize & empty reject.
TEST(ReactorEdgeTest, BinaryFrame_OneByteFragmentsAndStickyAndOversize) {
    ControlPlaneConfig cfg;
    cfg.server.io_threads = 0;
    cfg.logger.mode = LogMode::kOff;
    cfg.binary.max_payload_len = 64 * 1024;
    cfg.binary.reject_empty_payload = true;
    ControlPlaneServer server(cfg);
    server.start();

    // C09: 1-byte fragments across 3 frames.
    {
        int fd = connectBlocking(server.boundPort());
        ASSERT_GE(fd, 0);
        for (int f = 0; f < 3; ++f) {
            std::string body(100, static_cast<char>('a' + f));
            std::string wire = encodeBinaryFrame(1, 0, body);
            for (char ch : wire) {
                ASSERT_EQ(::send(fd, &ch, 1, MSG_NOSIGNAL), 1);
            }
            uint16_t ty = 0;
            std::string resp;
            ASSERT_TRUE(recvBinaryFrame(fd, &ty, &resp));
            EXPECT_EQ(ty, 2U);
            EXPECT_EQ(resp, body);
        }
        ::close(fd);
    }

    // C10a: 5 sticky frames in single send.
    {
        int fd = connectBlocking(server.boundPort());
        ASSERT_GE(fd, 0);
        std::string sticky;
        for (int i = 0; i < 5; ++i) {
            sticky.append(encodeBinaryFrame(1, 0, "frame-" + std::to_string(i) + "000"));
        }
        ASSERT_TRUE(sendAll(fd, sticky));
        for (int i = 0; i < 5; ++i) {
            uint16_t ty = 0;
            std::string resp;
            ASSERT_TRUE(recvBinaryFrame(fd, &ty, &resp));
            EXPECT_EQ(ty, 2U);
            EXPECT_EQ(resp, "frame-" + std::to_string(i) + "000");
        }
        ::close(fd);
    }

    // C10b: 1GB oversize frame header rejected immediately without allocating 1GB.
    {
        int fd = connectBlocking(server.boundPort());
        ASSERT_GE(fd, 0);
        char bad[22] = {'N', 'G', '0', '1', 0x00, 0x00, 0x00, 0x40, 1, 0, 0, 0};
        ASSERT_TRUE(sendAllBytes(fd, bad, sizeof(bad)));
        EXPECT_TRUE(waitForEof(fd, 2000));
        ::close(fd);
    }

    // C10c: Empty payload frame rejected when reject_empty_payload=true.
    {
        int fd = connectBlocking(server.boundPort());
        ASSERT_GE(fd, 0);
        std::string empty_frame = encodeBinaryFrame(1, 0, "");
        ASSERT_TRUE(sendAll(fd, empty_frame));
        EXPECT_TRUE(waitForEof(fd, 2000));
        ::close(fd);
    }

    server.stop();
}

// Muse B5 C11: HTTP/1.1 Keep-Alive 10 consecutive requests + Connection: close on 10th.
TEST(ReactorEdgeTest, HttpKeepAlive_ConsecutiveRequests) {
    ControlPlaneConfig cfg;
    cfg.server.io_threads = 0;
    cfg.logger.mode = LogMode::kOff;
    ControlPlaneServer server(cfg);
    server.start();

    int fd = connectBlocking(server.boundPort());
    ASSERT_GE(fd, 0);

    const std::vector<std::string> targets = {
        "/healthz", "/api/v1/alerts", "/metrics",
        "/healthz", "/api/v1/alerts", "/metrics",
        "/healthz", "/api/v1/alerts", "/metrics",
        "/healthz",
    };

    SimpleHttpReader reader{fd, {}};
    for (std::size_t i = 0; i < targets.size(); ++i) {
        const bool last = (i + 1 == targets.size());
        std::string req = "GET " + targets[i] + " HTTP/1.1\r\nHost: x\r\nConnection: " +
                          (last ? "close" : "keep-alive") + "\r\n\r\n";
        ASSERT_TRUE(sendAll(fd, req));
        int st = 0;
        std::string body;
        ASSERT_TRUE(reader.readResponse(&st, nullptr, &body));
        EXPECT_EQ(st, 200);
        if (targets[i] == "/healthz") {
            EXPECT_EQ(body, "ok\n");
        } else if (targets[i] == "/api/v1/alerts") {
            EXPECT_EQ(body, "[]\n");
        } else {
            EXPECT_NE(body.find("netguard_ctl_up 1\n"), std::string::npos);
        }
        if (!last) {
            EXPECT_EQ(server.connectionCount(), 1U);
        }
    }

    EXPECT_TRUE(waitForEof(fd, 2000));
    ::close(fd);
    server.stop();
}
