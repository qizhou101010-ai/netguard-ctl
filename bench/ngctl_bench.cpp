#include "netguard_ctl/binary_codec.hpp"
#include "netguard_ctl/event_loop_thread.hpp"
#include "netguard_ctl/hdr_histogram.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

enum class BenchProto { kHttp, kBinary };
enum class BenchMode { kKeepAlive, kShort };

struct BenchConfig {
    std::string host = "127.0.0.1";
    uint16_t port = 8080;
    BenchProto proto = BenchProto::kHttp;
    BenchMode mode = BenchMode::kKeepAlive;
    std::size_t connections = 100;
    std::size_t pipeline = 1;
    std::size_t payload_bytes = 128;
    std::size_t threads = 2;
    std::vector<int> pin_cpus;
    std::vector<std::string> client_ips;
    uint32_t warmup_sec = 10;
    uint32_t measure_sec = 30;
    double target_qps = 0.0;  // 0 = max closed-loop rate; > 0 = paced scheduled timestamps
    uint64_t slo_p99_us = 1000;
    uint64_t slo_p999_us = 5000;
    std::string json_out;
};

struct WorkerStats {
    netguard_ctl::HdrHistogram hist;
    uint64_t completed{0};
    uint64_t errors{0};
    uint64_t eaddrnotavail{0};
    uint64_t emfile{0};
    uint64_t bytes_sent{0};
    uint64_t bytes_recv{0};
};

std::vector<int> parseCpuList(const std::string& spec) {
    std::vector<int> cpus;
    std::stringstream ss(spec);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (tok.empty()) continue;
        auto dash = tok.find('-');
        if (dash == std::string::npos) {
            cpus.push_back(std::stoi(tok));
        } else {
            int lo = std::stoi(tok.substr(0, dash));
            int hi = std::stoi(tok.substr(dash + 1));
            for (int c = lo; c <= hi; ++c) cpus.push_back(c);
        }
    }
    return cpus;
}

std::vector<std::string> splitComma(const std::string& spec) {
    std::vector<std::string> out;
    std::stringstream ss(spec);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (!tok.empty()) out.push_back(tok);
    }
    return out;
}

std::string buildRequestWire(const BenchConfig& cfg) {
    if (cfg.proto == BenchProto::kBinary) {
        std::string payload(cfg.payload_bytes, 'B');
        return netguard_ctl::encodeBinaryFrame(1, 0, payload);
    }
    // HTTP/1.1 request: use GET /healthz when payload_bytes <= 128, else POST /api/v1/allowlist
    // so both 128B small-request and 4KiB body series match the M3 specification cleanly.
    // Always keep Connection: keep-alive (even in --mode short) so the client — never the server —
    // sends the first FIN via shutdown(SHUT_WR) after reading the response, keeping TIME_WAIT
    // strictly inside ng_cli while ng_srv stays passive (~0 TIME_WAIT).
    const std::string conn_hdr = "keep-alive";
    if (cfg.payload_bytes <= 128) {
        std::string req = "GET /healthz HTTP/1.1\r\nHost: netguard-ctl\r\nConnection: " +
                          conn_hdr + "\r\n";
        if (req.size() + 2 < cfg.payload_bytes) {
            std::size_t pad = cfg.payload_bytes - req.size() - 2;
            if (pad > 10) {
                req.append("X-Pad: ");
                req.append(pad - 9, 'p');
                req.append("\r\n");
            }
        }
        req.append("\r\n");
        return req;
    }
    std::string body(cfg.payload_bytes, 'P');
    std::ostringstream oss;
    oss << "POST /api/v1/allowlist HTTP/1.1\r\n"
        << "Host: netguard-ctl\r\n"
        << "Connection: " << conn_hdr << "\r\n"
        << "Content-Length: " << body.size() << "\r\n\r\n"
        << body;
    return oss.str();
}

struct ClientConn {
    int fd{-1};
    bool connecting{false};
    bool connected{false};
    bool closing{false};
    std::string write_buf;
    std::size_t write_off{0};
    std::string read_buf;
    std::deque<Clock::time_point> inflight_ts;
    Clock::time_point next_sched_ts{};
    Clock::time_point close_start_ts{};
    std::size_t ip_idx{0};
};

// Parse one response from read_buf. Returns: 1 = complete, 0 = incomplete, -1 = error.
int consumeOneResponse(BenchProto proto, std::string& rbuf) {
    if (proto == BenchProto::kBinary) {
        if (rbuf.size() < 12) return 0;
        if (std::memcmp(rbuf.data(), "NG01", 4) != 0) return -1;
        const auto* raw = reinterpret_cast<const uint8_t*>(rbuf.data());
        const uint32_t len = static_cast<uint32_t>(raw[4]) |
                             (static_cast<uint32_t>(raw[5]) << 8U) |
                             (static_cast<uint32_t>(raw[6]) << 16U) |
                             (static_cast<uint32_t>(raw[7]) << 24U);
        const std::size_t total = 12 + static_cast<std::size_t>(len);
        if (rbuf.size() < total) return 0;
        rbuf.erase(0, total);
        return 1;
    }

    const std::size_t hdr_end = rbuf.find("\r\n\r\n");
    if (hdr_end == std::string::npos) return 0;
    if (rbuf.compare(0, 12, "HTTP/1.1 200") != 0) return -1;

    std::size_t cl = 0;
    const std::size_t pos = rbuf.find("Content-Length:");
    if (pos != std::string::npos && pos < hdr_end) {
        cl = static_cast<std::size_t>(std::strtoull(rbuf.c_str() + pos + 15, nullptr, 10));
    }
    const std::size_t total = hdr_end + 4 + cl;
    if (rbuf.size() < total) return 0;
    rbuf.erase(0, total);
    return 1;
}

void runWorker(std::size_t worker_idx,
               const BenchConfig& cfg,
               const std::string& wire_req,
               std::size_t num_conns,
               std::atomic<std::size_t>* ready_conns,
               std::atomic<bool>* start_measure_gate,
               Clock::time_point* shared_warmup_end,
               Clock::time_point* shared_measure_end,
               WorkerStats* stats) {
    if (worker_idx < cfg.pin_cpus.size() && cfg.pin_cpus[worker_idx] >= 0) {
        netguard_ctl::EventLoopThread::pinCurrentThreadToCpu(cfg.pin_cpus[worker_idx]);
    }

    int epfd = ::epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        stats->errors += 1;
        return;
    }

    struct sockaddr_in srv_addr {};
    srv_addr.sin_family = AF_INET;
    srv_addr.sin_port = htons(cfg.port);
    ::inet_pton(AF_INET, cfg.host.c_str(), &srv_addr.sin_addr);

    std::vector<ClientConn> conns(num_conns);

    auto openConn = [&](ClientConn& c) -> bool {
        if (c.fd >= 0) {
            ::epoll_ctl(epfd, EPOLL_CTL_DEL, c.fd, nullptr);
            ::close(c.fd);
            c.fd = -1;
        }
        c.write_buf.clear();
        c.write_off = 0;
        c.read_buf.clear();
        c.inflight_ts.clear();
        c.connecting = false;
        c.connected = false;
        c.closing = false;

        int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
        if (fd < 0) {
            if (errno == EMFILE || errno == ENFILE) stats->emfile += 1;
            else stats->errors += 1;
            return false;
        }
        int nodelay = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

        if (!cfg.client_ips.empty()) {
            struct sockaddr_in local {};
            local.sin_family = AF_INET;
            local.sin_port = 0;
            const std::string& ip = cfg.client_ips[c.ip_idx % cfg.client_ips.size()];
            c.ip_idx += 1;
            ::inet_pton(AF_INET, ip.c_str(), &local.sin_addr);
            if (::bind(fd, reinterpret_cast<struct sockaddr*>(&local), sizeof(local)) < 0) {
                if (errno == EADDRNOTAVAIL) stats->eaddrnotavail += 1;
                else stats->errors += 1;
                ::close(fd);
                return false;
            }
        }

        int rc = ::connect(fd, reinterpret_cast<struct sockaddr*>(&srv_addr), sizeof(srv_addr));
        if (rc == 0) {
            c.fd = fd;
            c.connected = true;
        } else if (errno == EINPROGRESS) {
            c.fd = fd;
            c.connecting = true;
        } else {
            if (errno == EADDRNOTAVAIL) stats->eaddrnotavail += 1;
            else if (errno == EMFILE || errno == ENFILE) stats->emfile += 1;
            else stats->errors += 1;
            ::close(fd);
            return false;
        }

        struct epoll_event ev {};
        ev.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
        ev.data.ptr = &c;
        if (::epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            ::close(fd);
            c.fd = -1;
            stats->errors += 1;
            return false;
        }
        return true;
    };

    const double per_conn_interval_ns =
        (cfg.target_qps > 0.0 && cfg.connections > 0)
            ? (1e9 * static_cast<double>(cfg.connections) / cfg.target_qps)
            : 0.0;
    const auto interval_dur = std::chrono::nanoseconds(static_cast<int64_t>(per_conn_interval_ns));

    auto flushWrite = [&](ClientConn& c) -> bool {
        while (c.write_off < c.write_buf.size()) {
            ssize_t n = ::send(c.fd,
                               c.write_buf.data() + c.write_off,
                               c.write_buf.size() - c.write_off,
                               MSG_NOSIGNAL);
            if (n > 0) {
                c.write_off += static_cast<std::size_t>(n);
                stats->bytes_sent += static_cast<uint64_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            return false;
        }
        if (c.write_off == c.write_buf.size()) {
            c.write_buf.clear();
            c.write_off = 0;
        }
        return true;
    };

    auto pumpRequests = [&](ClientConn& c, Clock::time_point now) -> bool {
        const std::size_t max_in_flight = (cfg.mode == BenchMode::kShort) ? 1 : cfg.pipeline;
        while (c.inflight_ts.size() < max_in_flight) {
            Clock::time_point sched_ts = now;
            if (per_conn_interval_ns > 0.0) {
                if (now < c.next_sched_ts) {
                    break;
                }
                sched_ts = c.next_sched_ts;
                c.next_sched_ts += interval_dur;
                if (now - c.next_sched_ts > std::chrono::seconds(2)) {
                    c.next_sched_ts = now;
                }
            }
            c.inflight_ts.push_back(sched_ts);
            c.write_buf.append(wire_req);
        }
        return flushWrite(c);
    };

    // Phase 0: Pre-establish all connections for keep-alive BEFORE measurement/warmup starts.
    if (cfg.mode == BenchMode::kKeepAlive) {
        for (std::size_t i = 0; i < num_conns; ++i) {
            conns[i].ip_idx = worker_idx * num_conns + i;
            openConn(conns[i]);
        }
        std::size_t connected_cnt = 0;
        for (auto& c : conns) {
            if (c.connected) ++connected_cnt;
        }
        std::vector<struct epoll_event> evs(std::max<std::size_t>(64, num_conns));
        const auto conn_deadline = Clock::now() + std::chrono::seconds(15);
        while (connected_cnt < num_conns && Clock::now() < conn_deadline) {
            int n = ::epoll_wait(epfd, evs.data(), static_cast<int>(evs.size()), 50);
            for (int i = 0; i < n; ++i) {
                auto* c = static_cast<ClientConn*>(evs[static_cast<std::size_t>(i)].data.ptr);
                if (c->connecting) {
                    int err = 0;
                    socklen_t len = sizeof(err);
                    if (::getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
                        c->connecting = false;
                        c->connected = true;
                        ++connected_cnt;
                    } else {
                        stats->errors += 1;
                        openConn(*c);
                    }
                }
            }
        }
        ready_conns->fetch_add(connected_cnt, std::memory_order_release);
    } else {
        ready_conns->fetch_add(num_conns, std::memory_order_release);
    }

    // Wait for main thread to set synchronized warmup/measure timestamps across all workers.
    while (!start_measure_gate->load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    const Clock::time_point warmup_end = *shared_warmup_end;
    const Clock::time_point measure_end = *shared_measure_end;

    const auto start_now = Clock::now();
    for (std::size_t i = 0; i < num_conns; ++i) {
        auto& c = conns[i];
        c.ip_idx = worker_idx * num_conns + i;
        if (per_conn_interval_ns > 0.0) {
            // Stagger scheduled start times across connections for smooth paced arrival.
            const auto stagger = std::chrono::nanoseconds(
                static_cast<int64_t>((per_conn_interval_ns * static_cast<double>(i)) /
                                     static_cast<double>(std::max<std::size_t>(1, num_conns))));
            c.next_sched_ts = start_now + stagger;
        }
        if (cfg.mode == BenchMode::kShort) {
            openConn(c);
            if (c.connected) {
                pumpRequests(c, start_now);
            }
        } else if (c.connected) {
            pumpRequests(c, start_now);
        }
    }

    std::vector<struct epoll_event> evs(std::max<std::size_t>(128, num_conns));
    char tmp[32768];

    while (true) {
        const auto now = Clock::now();
        if (now >= measure_end) {
            break;
        }

        // Check closing timeouts (short-mode passive FIN wait) and pump paced requests.
        const std::size_t max_in_flight = (cfg.mode == BenchMode::kShort) ? 1 : cfg.pipeline;
        for (auto& c : conns) {
            if (c.closing && (now - c.close_start_ts > std::chrono::seconds(2))) {
                if (now >= warmup_end) stats->errors += 1;
                openConn(c);
                continue;
            }
            if (per_conn_interval_ns > 0.0 && c.connected && !c.closing &&
                c.inflight_ts.size() < max_in_flight && now >= c.next_sched_ts) {
                if (!pumpRequests(c, now)) {
                    if (now >= warmup_end) stats->errors += 1;
                    openConn(c);
                }
            }
        }

        const int poll_ms = (per_conn_interval_ns > 0.0) ? 1 : 5;
        const int n = ::epoll_wait(epfd, evs.data(), static_cast<int>(evs.size()), poll_ms);
        const auto event_now = Clock::now();

        for (int i = 0; i < n; ++i) {
            auto* c = static_cast<ClientConn*>(evs[static_cast<std::size_t>(i)].data.ptr);
            const uint32_t rev = evs[static_cast<std::size_t>(i)].events;

            if (c->fd < 0) continue;

            if (c->connecting) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (::getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) {
                    c->connecting = false;
                    c->connected = true;
                    if (!pumpRequests(*c, event_now)) {
                        stats->errors += 1;
                        openConn(*c);
                    }
                } else {
                    if (err == EADDRNOTAVAIL) stats->eaddrnotavail += 1;
                    else stats->errors += 1;
                    openConn(*c);
                }
                continue;
            }

            if (c->closing) {
                if (rev & (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) {
                    bool peer_closed = false;
                    while (true) {
                        ssize_t r = ::recv(c->fd, tmp, sizeof(tmp), 0);
                        if (r > 0) continue;
                        if (r == 0) {
                            peer_closed = true;
                            break;
                        }
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        peer_closed = true;
                        break;
                    }
                    if (peer_closed || (rev & (EPOLLERR | EPOLLHUP))) {
                        openConn(*c);
                        if (c->connected) {
                            pumpRequests(*c, event_now);
                        }
                    }
                }
                continue;
            }

            if (rev & EPOLLOUT) {
                if (!flushWrite(*c)) {
                    stats->errors += 1;
                    openConn(*c);
                    continue;
                }
            }

            if (rev & (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) {
                bool conn_failed = false;
                bool peer_eof = false;
                while (true) {
                    ssize_t r = ::recv(c->fd, tmp, sizeof(tmp), 0);
                    if (r > 0) {
                        c->read_buf.append(tmp, static_cast<std::size_t>(r));
                        stats->bytes_recv += static_cast<uint64_t>(r);
                        continue;
                    }
                    if (r == 0) {
                        peer_eof = true;
                        break;
                    }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    conn_failed = true;
                    break;
                }

                bool completed_short = false;
                while (!conn_failed) {
                    int pr = consumeOneResponse(cfg.proto, c->read_buf);
                    if (pr == 0) break;
                    if (pr < 0) {
                        conn_failed = true;
                        break;
                    }
                    if (!c->inflight_ts.empty()) {
                        const auto sent_ts = c->inflight_ts.front();
                        c->inflight_ts.pop_front();
                        if (event_now >= warmup_end && event_now < measure_end) {
                            const auto lat_us = static_cast<uint64_t>(
                                std::max<int64_t>(
                                    1,
                                    std::chrono::duration_cast<std::chrono::microseconds>(
                                        event_now - sent_ts)
                                        .count()));
                            stats->hist.record(lat_us);
                            stats->completed += 1;
                        }
                    }
                    if (cfg.mode == BenchMode::kShort) {
                        completed_short = true;
                        break;
                    }
                }

                if (conn_failed) {
                    if (event_now >= warmup_end) stats->errors += 1;
                    openConn(*c);
                    continue;
                }

                if (completed_short) {
                    // Client is ALWAYS active closer in short-connection mode (no SO_LINGER=0 RST).
                    // Request used HTTP/1.1 keep-alive so the server stays passive until our FIN;
                    // wait for server's passive FIN (EOF) before closing & opening the next socket.
                    if (peer_eof) {
                        if (event_now >= warmup_end) stats->errors += 1;
                        openConn(*c);
                        if (c->connected) {
                            pumpRequests(*c, event_now);
                        }
                    } else {
                        ::shutdown(c->fd, SHUT_WR);
                        c->closing = true;
                        c->close_start_ts = event_now;
                    }
                    continue;
                }

                if (peer_eof && cfg.mode == BenchMode::kKeepAlive) {
                    if (event_now >= warmup_end) stats->errors += 1;
                    openConn(*c);
                    continue;
                }

                if (!pumpRequests(*c, event_now)) {
                    if (event_now >= warmup_end) stats->errors += 1;
                    openConn(*c);
                }
            }
        }
    }

    for (auto& c : conns) {
        if (c.fd >= 0) {
            if (!c.closing) {
                ::shutdown(c.fd, SHUT_WR);
            }
            ::close(c.fd);
            c.fd = -1;
        }
    }
    ::close(epfd);
}

void printUsage(const char* prog) {
    std::cerr << "Usage: " << prog << " [options]\n"
              << "  --host <ip>            Target host (default 127.0.0.1)\n"
              << "  --port <port>          Target port (default 8080)\n"
              << "  --proto <http|binary>  Protocol (default http)\n"
              << "  --mode <keepalive|short> Connection mode (default keepalive)\n"
              << "  --connections <N>      Concurrent connections (default 100)\n"
              << "  --pipeline <D>         Pipeline depth (default 1)\n"
              << "  --payload-bytes <B>    Request payload size (default 128)\n"
              << "  --threads <T>          Client Reactor threads (default 2)\n"
              << "  --pin-cpus <list>      CPU list for client threads (disjoint from server)\n"
              << "  --client-ips <list>    Comma-separated source IPs for short-conn port expansion\n"
              << "  --warmup-sec <S>       Warmup seconds discarded (default 10)\n"
              << "  --measure-sec <S>      Measurement seconds (default 30)\n"
              << "  --target-qps <Q>       Target paced QPS (0 = max closed-loop)\n"
              << "  --slo-p99-us <us>      Lab SLO P99 threshold in us (default 1000)\n"
              << "  --slo-p999-us <us>     Lab SLO P999 threshold in us (default 5000)\n"
              << "  --json-out <path>      Optional JSON output path\n";
}

}  // namespace

int main(int argc, char** argv) {
    ::signal(SIGPIPE, SIG_IGN);
    BenchConfig cfg;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto need = [&](const char* k) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << k << "\n";
                std::exit(2);
            }
            return argv[++i];
        };
        if (arg == "--host") cfg.host = need("--host");
        else if (arg == "--port") cfg.port = static_cast<uint16_t>(std::stoul(need("--port")));
        else if (arg == "--proto") {
            auto p = need("--proto");
            cfg.proto = (p == "binary") ? BenchProto::kBinary : BenchProto::kHttp;
        } else if (arg == "--mode") {
            auto m = need("--mode");
            cfg.mode = (m == "short") ? BenchMode::kShort : BenchMode::kKeepAlive;
        } else if (arg == "--connections") cfg.connections = std::stoull(need("--connections"));
        else if (arg == "--pipeline") cfg.pipeline = std::stoull(need("--pipeline"));
        else if (arg == "--payload-bytes") cfg.payload_bytes = std::stoull(need("--payload-bytes"));
        else if (arg == "--threads") cfg.threads = std::stoull(need("--threads"));
        else if (arg == "--pin-cpus") cfg.pin_cpus = parseCpuList(need("--pin-cpus"));
        else if (arg == "--client-ips") cfg.client_ips = splitComma(need("--client-ips"));
        else if (arg == "--warmup-sec") cfg.warmup_sec = static_cast<uint32_t>(std::stoul(need("--warmup-sec")));
        else if (arg == "--measure-sec") cfg.measure_sec = static_cast<uint32_t>(std::stoul(need("--measure-sec")));
        else if (arg == "--target-qps") cfg.target_qps = std::stod(need("--target-qps"));
        else if (arg == "--slo-p99-us") cfg.slo_p99_us = std::stoull(need("--slo-p99-us"));
        else if (arg == "--slo-p999-us") cfg.slo_p999_us = std::stoull(need("--slo-p999-us"));
        else if (arg == "--json-out") cfg.json_out = need("--json-out");
        else if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown arg: " << arg << "\n";
            printUsage(argv[0]);
            return 2;
        }
    }

    if (cfg.threads == 0) cfg.threads = 1;
    if (cfg.connections < cfg.threads) cfg.threads = std::max<std::size_t>(1, cfg.connections);
    if (cfg.measure_sec == 0) cfg.measure_sec = 1;

    const std::string wire_req = buildRequestWire(cfg);
    std::vector<WorkerStats> stats(cfg.threads);
    std::vector<std::thread> workers;
    workers.reserve(cfg.threads);

    std::atomic<std::size_t> ready_conns{0};
    std::atomic<bool> start_gate{false};
    Clock::time_point warmup_end{};
    Clock::time_point measure_end{};

    for (std::size_t t = 0; t < cfg.threads; ++t) {
        const std::size_t base = cfg.connections / cfg.threads;
        const std::size_t extra = (t < (cfg.connections % cfg.threads)) ? 1 : 0;
        workers.emplace_back(runWorker,
                             t,
                             std::cref(cfg),
                             std::cref(wire_req),
                             base + extra,
                             &ready_conns,
                             &start_gate,
                             &warmup_end,
                             &measure_end,
                             &stats[t]);
    }

    // Wait for all connections to establish before starting warmup/measurement window.
    const auto prep_deadline = Clock::now() + std::chrono::seconds(16);
    while (ready_conns.load(std::memory_order_acquire) < cfg.connections &&
           Clock::now() < prep_deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    const auto now = Clock::now();
    warmup_end = now + std::chrono::seconds(cfg.warmup_sec);
    measure_end = warmup_end + std::chrono::seconds(cfg.measure_sec);
    start_gate.store(true, std::memory_order_release);

    for (auto& w : workers) {
        w.join();
    }

    netguard_ctl::HdrHistogram total_hist;
    uint64_t completed = 0;
    uint64_t errors = 0;
    uint64_t eaddrnotavail = 0;
    uint64_t emfile = 0;
    for (const auto& s : stats) {
        total_hist.merge(s.hist);
        completed += s.completed;
        errors += s.errors;
        eaddrnotavail += s.eaddrnotavail;
        emfile += s.emfile;
    }

    const double qps = static_cast<double>(completed) / static_cast<double>(cfg.measure_sec);
    const uint64_t p50 = total_hist.percentile(50.0);
    const uint64_t p95 = total_hist.percentile(95.0);
    const uint64_t p99 = total_hist.percentile(99.0);
    const uint64_t p999 = total_hist.percentile(99.9);
    const uint64_t max_us = total_hist.maxValue();
    const bool slo_pass = (p99 <= cfg.slo_p99_us) && (p999 <= cfg.slo_p999_us) && (errors == 0);

    std::ostringstream js;
    js << "{"
       << "\"proto\":\"" << (cfg.proto == BenchProto::kBinary ? "binary" : "http") << "\","
       << "\"mode\":\"" << (cfg.mode == BenchMode::kShort ? "short" : "keepalive") << "\","
       << "\"connections\":" << cfg.connections << ","
       << "\"pipeline\":" << cfg.pipeline << ","
       << "\"payload_bytes\":" << cfg.payload_bytes << ","
       << "\"warmup_sec\":" << cfg.warmup_sec << ","
       << "\"measure_sec\":" << cfg.measure_sec << ","
       << "\"target_qps\":" << cfg.target_qps << ","
       << "\"completed\":" << completed << ","
       << "\"qps\":" << qps << ","
       << "\"errors\":" << errors << ","
       << "\"eaddrnotavail\":" << eaddrnotavail << ","
       << "\"emfile\":" << emfile << ","
       << "\"p50_us\":" << p50 << ","
       << "\"p95_us\":" << p95 << ","
       << "\"p99_us\":" << p99 << ","
       << "\"p999_us\":" << p999 << ","
       << "\"max_us\":" << max_us << ","
       << "\"slo_pass\":" << (slo_pass ? "true" : "false")
       << "}";

    std::cout << js.str() << std::endl;
    if (!cfg.json_out.empty()) {
        std::ofstream ofs(cfg.json_out);
        ofs << js.str() << "\n";
    }
    return errors == 0 ? 0 : 1;
}
