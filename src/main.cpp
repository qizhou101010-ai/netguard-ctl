#include "netguard_ctl/control_plane.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

std::atomic<bool> g_stop_requested{false};

void signalHandler(int) {
    g_stop_requested.store(true, std::memory_order_release);
}

std::vector<int> parseCpuList(const std::string& spec) {
    std::vector<int> cpus;
    if (spec.empty()) {
        return cpus;
    }
    std::stringstream ss(spec);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        if (tok.empty()) {
            continue;
        }
        const auto dash = tok.find('-');
        if (dash == std::string::npos) {
            cpus.push_back(std::stoi(tok));
        } else {
            const int lo = std::stoi(tok.substr(0, dash));
            const int hi = std::stoi(tok.substr(dash + 1));
            for (int c = lo; c <= hi; ++c) {
                cpus.push_back(c);
            }
        }
    }
    return cpus;
}

void printUsage(const char* prog) {
    std::cerr
        << "Usage: " << prog << " [options]\n"
        << "  --listen <ip>              Bind IP (default 127.0.0.1)\n"
        << "  --port <port>              Bind port (default 8080)\n"
        << "  --io-threads <N>           0=R1 single-reactor, N>0=RN multi-reactor (default 4)\n"
        << "  --reuse-port               Enable SO_REUSEPORT per-thread acceptors\n"
        << "  --backlog <N>              listen() backlog (default 4096)\n"
        << "  --accept-cpu <cpu>         Pin accept/main Reactor thread to CPU\n"
        << "  --io-cpus <list>           Comma/range CPU list for I/O threads (e.g. 2,3,4,5)\n"
        << "  --log-mode <off|sync|async> Logging mode L0/Lsync/Lasync (default off)\n"
        << "  --log-file <path>          Log output file path\n"
        << "  --log-cpu <cpu>            Pin async logger thread to CPU\n"
        << "  --log-fsync                Enable fsync on every write\n"
        << "  --log-queue <pow2>         Per-Reactor SPSC queue capacity (default 16384)\n"
        << "  --log-per-request          Emit one fixed-size log record per request (M3)\n"
        << "  --low-water <bytes>        Low watermark L (default 65536)\n"
        << "  --high-water <bytes>       High watermark H (default 262144)\n"
        << "  --hard-cap <bytes>         Output hard cap C (default 4194304)\n"
        << "  --tick-ms <ms>             Timing wheel tick in ms (default 50)\n"
        << "  --idle-ms <ms>             Idle connection timeout in ms (default 30000, 0=off)\n"
        << "  --assembly-ms <ms>         Request/frame assembly deadline in ms (default 5000, 0=off)\n"
        << "  --stats-json <path>        Print/write final stats JSON on exit\n";
}

}  // namespace

int main(int argc, char** argv) {
    netguard_ctl::ControlPlaneConfig cfg;
    cfg.server.listen_ip = "127.0.0.1";
    cfg.server.port = 8080;
    cfg.server.io_threads = 4;
    cfg.server.backlog = 4096;
    cfg.logger.mode = netguard_ctl::LogMode::kOff;
    cfg.logger.queue_capacity = 16384;

    uint32_t tick_ms = 50;
    uint32_t idle_ms = 30000;
    uint32_t assembly_ms = 5000;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto needVal = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << name << "\n";
                std::exit(2);
            }
            return argv[++i];
        };

        if (arg == "--listen") {
            cfg.server.listen_ip = needVal("--listen");
        } else if (arg == "--port") {
            cfg.server.port = static_cast<uint16_t>(std::stoul(needVal("--port")));
        } else if (arg == "--io-threads") {
            cfg.server.io_threads = std::stoull(needVal("--io-threads"));
        } else if (arg == "--reuse-port") {
            cfg.server.reuse_port = true;
        } else if (arg == "--backlog") {
            cfg.server.backlog = std::stoi(needVal("--backlog"));
        } else if (arg == "--accept-cpu") {
            cfg.accept_cpu_pin = std::stoi(needVal("--accept-cpu"));
        } else if (arg == "--io-cpus") {
            cfg.server.io_cpu_pins = parseCpuList(needVal("--io-cpus"));
        } else if (arg == "--log-mode") {
            const std::string m = needVal("--log-mode");
            if (m == "off" || m == "L0") {
                cfg.logger.mode = netguard_ctl::LogMode::kOff;
            } else if (m == "sync" || m == "Lsync") {
                cfg.logger.mode = netguard_ctl::LogMode::kSync;
            } else if (m == "async" || m == "Lasync") {
                cfg.logger.mode = netguard_ctl::LogMode::kAsync;
            } else {
                std::cerr << "Unknown --log-mode: " << m << "\n";
                return 2;
            }
        } else if (arg == "--log-file") {
            cfg.logger.file_path = needVal("--log-file");
        } else if (arg == "--log-cpu") {
            cfg.logger.pin_cpu = std::stoi(needVal("--log-cpu"));
        } else if (arg == "--log-fsync") {
            cfg.logger.fsync_each_write = true;
        } else if (arg == "--log-queue") {
            cfg.logger.queue_capacity = std::stoull(needVal("--log-queue"));
        } else if (arg == "--log-per-request") {
            cfg.log_per_request = true;
        } else if (arg == "--low-water") {
            cfg.server.watermarks.low_water_mark = std::stoull(needVal("--low-water"));
        } else if (arg == "--high-water") {
            cfg.server.watermarks.high_water_mark = std::stoull(needVal("--high-water"));
        } else if (arg == "--hard-cap") {
            cfg.server.watermarks.hard_cap = std::stoull(needVal("--hard-cap"));
        } else if (arg == "--tick-ms") {
            tick_ms = static_cast<uint32_t>(std::stoul(needVal("--tick-ms")));
        } else if (arg == "--idle-ms") {
            idle_ms = static_cast<uint32_t>(std::stoul(needVal("--idle-ms")));
        } else if (arg == "--assembly-ms") {
            assembly_ms = static_cast<uint32_t>(std::stoul(needVal("--assembly-ms")));
        } else if (arg == "--help" || arg == "-h") {
            printUsage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            printUsage(argv[0]);
            return 2;
        }
    }

    cfg.main_timer_tick_ms = tick_ms;
    cfg.server.sub_loop_options.timer_tick_ms = tick_ms;
    if (tick_ms > 0) {
        cfg.server.timeouts.idle_ticks = (idle_ms > 0) ? std::max<uint64_t>(1, idle_ms / tick_ms) : 0;
        cfg.server.timeouts.assembly_ticks =
            (assembly_ms > 0) ? std::max<uint64_t>(1, assembly_ms / tick_ms) : 0;
    }

    ::signal(SIGINT, signalHandler);
    ::signal(SIGTERM, signalHandler);
    netguard_ctl::EventLoop::ignoreSigPipeOnce();

    netguard_ctl::ControlPlaneServer server(cfg);
    server.start();

    std::cout << "netguard-ctl listening on " << cfg.server.listen_ip << ":"
              << server.boundPort() << " io_threads=" << cfg.server.io_threads
              << " reuse_port=" << (cfg.server.reuse_port ? 1 : 0) << std::endl;

    while (!g_stop_requested.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }

    server.stop(std::chrono::milliseconds(2000));

    std::cout << "{\"http_requests_total\":" << server.httpRequestsTotal()
              << ",\"binary_frames_total\":" << server.binaryFramesTotal()
              << ",\"high_water_total\":" << server.highWaterTotal()
              << ",\"accept_emfile_total\":" << server.acceptEmfileTotal()
              << ",\"log_drop_total\":"
              << (server.logger() ? server.logger()->logDropTotal() : 0ULL)
              << ",\"log_written_total\":"
              << (server.logger() ? server.logger()->logWrittenTotal() : 0ULL)
              << "}" << std::endl;
    return 0;
}
