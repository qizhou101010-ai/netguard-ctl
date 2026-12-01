# netguard-ctl

[![CI (ASAN+UBSAN / TSan / Release Smoke & ARM64 QEMU)](https://github.com/qizhou101010-ai/netguard-ctl/actions/workflows/ci.yml/badge.svg)](https://github.com/qizhou101010-ai/netguard-ctl/actions/workflows/ci.yml)

**Pure Linux C++17 One-Loop-Per-Thread Multi-Reactor Network Framework & Security Control-Plane Gateway** — zero third-party networking libraries, zero hardware board dependencies, paired as the control-plane companion to [`netguard-dpi`](https://github.com/qizhou101010-ai/netguard-dpi) (data-plane DPI engine).

---

## Architecture

```
                         ┌───────────────────────────────────────────┐
   TCP :port (single)    │         Main Reactor (Accept Loop)        │
 ───────────────────────►│  accept4(NONBLOCK|CLOEXEC) + ET + EMFILE  │
                         │  round-robin dispatch via queueInLoop()   │
                         └─────────────────────┬─────────────────────┘
                                               │ eventfd doorbell (LT)
                  ┌────────────────────────────┼────────────────────────────┐
                  ▼                            ▼                            ▼
    ┌──────────────────────────┐ ┌──────────────────────────┐ ┌──────────────────────────┐
    │     Sub-Reactor #0       │ │     Sub-Reactor #1       │ │     Sub-Reactor #(N-1)   │
    │  epoll (ET) + quantum    │ │  epoll (ET) + quantum    │ │  epoll (ET) + quantum    │
    │  pending_ready_ fairness │ │  pending_ready_ fairness │ │  pending_ready_ fairness │
    │  timerfd (LT) + O(1)     │ │  timerfd (LT) + O(1)     │ │  timerfd (LT) + O(1)     │
    │  IntrusiveTimingWheel    │ │  IntrusiveTimingWheel    │ │  IntrusiveTimingWheel    │
    │  4B Lock: NG01 | HTTP/1.1│ │  4B Lock: NG01 | HTTP/1.1│ │  4B Lock: NG01 | HTTP/1.1│
    │  WaterMark [L,H] + Cap C │ │  WaterMark [L,H] + Cap C │ │  WaterMark [L,H] + Cap C │
    └─────────────┬────────────┘ └─────────────┬────────────┘ └─────────────┬────────────┘
                  │ SpscQueue<LogRecord>       │ SpscQueue<LogRecord>       │ SpscQueue<LogRecord>
                  │ (64B align, acq/rel)       │ (64B align, acq/rel)       │ (64B align, acq/rel)
                  └────────────────────────────┼────────────────────────────┘
                                               ▼
                         ┌───────────────────────────────────────────┐
                         │      Dedicated Background Log Thread      │
                         │  eventfd wakeup + batched O_APPEND write  │
                         └───────────────────────────────────────────┘
```

### Core Engineering Guarantees (C1–C5 Contract)

1. **Strict Edge-Triggered I/O + Quantum Fairness (`C1`)**:
   - Sockets use `EPOLLIN | EPOLLRDHUP | EPOLLET`; `EPOLLOUT` is armed **only** when output bytes remain after `sendmsg(..., MSG_NOSIGNAL)` returns `EAGAIN`, and stripped immediately on drain.
   - `eventfd` and `timerfd` use level-triggered epoll.
   - Single `readv` (with 64 KiB stack spill `extraBuf`) and single `sendmsg` submit at most `64 KiB`. Each activation grants one 64 KiB read quantum and one 64 KiB write quantum; non-`EAGAIN` remainders re-enter `pending_ready_` so a 4 MiB stream never starves other connections or timers.
   - Read half-close (`EPOLLRDHUP` / EOF) drains all kernel-buffered bytes first, invokes `onHalfClose`, and keeps the write half open until local `shutdown(SHUT_WR)`.
   - `accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)` loops until `EAGAIN`; on `EMFILE`/`ENFILE`, increments `accept_emfile_total`, stops spinning, and re-enqueues the listen channel with backoff so backlogged peers are accepted automatically once fds free up.

2. **UAF-Free Callback Destruction (`C2`)**:
   - `TcpConnection` constructor is private; `TcpConnection::create()` ties `Channel::tie(weak_ptr)` strictly after `std::shared_ptr` ownership exists.
   - `Channel::handleEvent()` and `handlePendingReady()` lock `tie_` across the entire callback invocation; `forceClose()` is idempotent, disables/removes the channel before `closeCallback`, and defers `connectDestroyed()` via `queueInLoop` capturing `shared_ptr` by value.
   - Cross-thread `send()` / `shutdown()` / `forceClose()` capture `shared_from_this()` by value (never raw `this`).

3. **Zero-Lost-Wakeup Cross-Thread Queue & Non-Blocking SPSC Logging (`C3`)**:
   - Cross-thread `queueInLoop()` unlocks the functor mutex before unconditionally writing `eventfd` (never eliding the doorbell when the queue is non-empty); `loop()` exits only when `quit_` is set **and** the pending functor queue is empty.
   - Reuses [`netguard-dpi`](https://github.com/qizhou101010-ai/netguard-dpi)'s `SpscQueue<T>` (64B cache-line separated `head_`/`tail_`, explicit `acquire`/`release`) for one dedicated lock-free queue per Reactor thread. I/O threads never block on logging (`log_drop_total++` on full); formatting runs exclusively on the consumer thread.
   - Ordered 6-step shutdown: stop Acceptor → close connections (with optional graceful write drain) → quit Sub-Reactors → join all I/O + main Reactor threads → release-store `producers_done_` + ring logger `eventfd` → drain all SPSC queues & join logger thread.

4. **Slow-Client Memory Bounds & Intrusive Timing Wheel (`C4`)**:
   - Hysteretic output watermarks (`0 < L < H < C`, injectable): crossing `>= H` strips `EPOLLIN` once (`onHighWater`); draining `<= L` restores `EPOLLIN | EPOLLRDHUP | EPOLLET` **and** enqueues `pending_ready_` (`onLowWater`). Exceeding hard cap `C` triggers `forceClose()` **before** any buffer reserve/allocation.
   - Single-threaded O(1) `IntrusiveTimingWheel` with embedded `WheelNode`s for idle timeout and request/frame assembly deadline. `timerfd` reads multi-expiration `uint64_t` counts and advances all missed ticks at once. `noteByte()` refreshes only idle timeout, never extending assembly deadline (blocks Slowloris).

5. **Single-Port Dual Protocol: `NG01` Binary RPC + HTTP/1.1 Keep-Alive (`C5`)**:
   - Locks protocol strictly after first 4 bytes (`NG01` → Binary; `GET ` / `POST` / `HEAD` / `PUT ` / `DELE` / `PATC` / `OPTI` → HTTP; otherwise close) and never re-detects inside payloads/bodies.
   - **Binary (`NG01`)**: 12-byte little-endian header (`NG01` + `u32le len` + `u16le type` + `u16le flags`); rejects `len > 256 KiB` or `flags != 0` before any allocation; incomplete frame at EOF closes without delivering a half frame; `type=1` echoes `type=2`, `type=3` ingests `netguard-dpi` alerts.
   - **HTTP/1.1**: Incremental state machine enforcing request line `<= 1 KiB`, header block `<= 8 KiB` (`431`), `Content-Length <= 1 MiB` (`413`, zero reserve), rejecting duplicate `Content-Length`, `Transfer-Encoding: chunked`, missing `Host`, embedded `NUL`, and obs-fold (`400`); supports `Keep-Alive`, `Connection: close`, `HTTP/1.0`, `HEAD`, pipelined FIFO responses with in-flight backpressure (pause `EPOLLIN` at 16, resume + `pending_ready_` at `<= 8`).
   - Control-plane routes: `GET /healthz`, `GET /api/v1/alerts`, `GET /metrics`, `POST /api/v1/allowlist`.

---

## Build & Verification

### 1. ASAN + UBSAN (Default Test Build)

```bash
cmake -S . -B build-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNETGUARD_CTL_ENABLE_ASAN=ON
cmake --build build-asan --parallel
./build-asan/netguard_ctl_tests
```

### 2. ThreadSanitizer (Zero Data Races)

```bash
cmake -S . -B build-tsan -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DNETGUARD_CTL_ENABLE_TSAN=ON \
  -DNETGUARD_CTL_BUILD_BENCH=OFF
cmake --build build-tsan --parallel
./build-tsan/netguard_ctl_tests
```

### 3. Release Build & M3 Fair Benchmark (Linux Dual `netns` + `veth`)

```bash
cmake -S . -B build-release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DNETGUARD_CTL_BUILD_TESTS=OFF \
  -DNETGUARD_CTL_BUILD_BENCH=ON
cmake --build build-release --parallel

# Run full M3 matrix (R1 vs RN + N-1 core sanity check, L0 vs Lsync vs Lasync, long vs short)
sudo ./scripts/run_m3_bench_matrix.sh build-release

# Optional CPU FlameGraph under load
sudo ./scripts/profile_perf.sh <netguard-ctl_pid> 20
```

### 4. ARM64 Cross-Compile & QEMU Weak-Memory Check

```bash
cmake -S . -B build-arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchain-aarch64-linux-gnu.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DNETGUARD_CTL_BUILD_TESTS=OFF \
  -DNETGUARD_CTL_BUILD_BENCH=ON
cmake --build build-arm64 --parallel
qemu-aarch64 -L /usr/aarch64-linux-gnu ./build-arm64/spsc_arm64_stress
```

---

## M3 Benchmark Results (Dual `netns` + `veth`, Release `-O2 -DNDEBUG`, Commit `ff68c3c`)

### Test Environment (Frozen Session Header — [env_header.txt](docs/bench/env_header.txt))
- **Host / Guest**: `Ubuntu 22.04.5 LTS`, Linux `5.15.0-194-generic x86_64` (VMware Workstation 17 VT-x with virtual PMU `vpmc.enable=TRUE` on 13th Gen Intel Core i7-13650HX, 10 vCPU / 7.8 GiB RAM)
- **Compiler & Binary**: `g++ 11.4.0`, `-DCMAKE_BUILD_TYPE=Release` (`-O2 -DNDEBUG`, verified 0 ASan/TSan symbols)
- **Topology & Isolation**: Dual network namespaces (`ng_srv` `10.200.1.1` ↔ `ng_cli` `10.200.1.2..5`) over `veth` pair (`path=lo` strictly excluded); `ulimit -n 65536`, `somaxconn=4096`, `tcp_tw_reuse=0` on both namespaces, `ip_local_port_range=32768 60999` (4-IP short-conn ceiling `1882.1/s`, paced at `1317/s = 70.0% < 80%`)
- **Disjoint CPU Pinning**: `accept=0`, `io=1,2,3,4` (`io_minus1=1,2,3`), `log=5`, `client=6,7,8,9`; **10s warmup + 30s measurement** per cell. Raw CSV: [m3_matrix.csv](docs/bench/m3_matrix.csv).

### 1. Official 11-Row Dual-`netns` `veth` Matrix (11/11 `VALID`, Zero Errors)

> Closed-loop saturation runs (`target_qps=0`, 1000 keep-alive connections) measure maximum sustained server throughput; by Little's Law (`1000 / 788k ≈ 1.27ms`), saturation P99 reflects full-load queueing latency rather than light-load SLO. All 11 rows passed every automated validity gate (`high_water=0`, `log_drop=0`, `srv_tw_after=0`, `errors=0`, `ListenOverflows=0`, `RN-1` core-removal drop verified for both 128B and 4KiB).

| Config | Path | Proto | Mode | Conns | Payload | Pipeline | Sustained QPS (30s) | P50 (µs) | P99 (µs) | P999 (µs) | `log_drop` | `high_water` | `srv_tw` / `cli_tw` | Validity |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :--- |
| `R1` (1 loop) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **137,238** | 7,131 | 10,975 | 15,175 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (4 I/O) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **788,304** | 1,168 | 2,727 | 3,499 | 0 | 0 | `0 / 0` | `VALID` |
| `RN-1` (3 I/O sanity) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **352,472** (-55.3%) | 2,603 | 6,403 | 19,391 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (`SO_REUSEPORT`) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **613,041** | 1,475 | 3,819 | 7,391 | 0 | 0 | `0 / 3` | `VALID` |
| `RN` (4 I/O, `ShardedFixedRing`) | `veth` | HTTP | Keep-Alive | 1000 | 4KiB | 1 | **352,007** | 2,551 | 6,403 | 28,703 | 0 | 0 | `0 / 0` | `VALID` |
| `RN-1` (3 I/O sanity, 4KiB) | `veth` | HTTP | Keep-Alive | 1000 | 4KiB | 1 | **244,550** (-30.5%) | 3,837 | 9,807 | 27,663 | 0 | 0 | `0 / -3` | `VALID` |
| `RN` (`Binary NG01`) | `veth` | Binary | Keep-Alive | 1000 | 128B | 1 | **726,969** | 1,270 | 2,941 | 4,511 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (`L0` tmpfs, log off) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **661,996** | 1,348 | 3,517 | 7,879 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (`Lsync` tmpfs) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **477,019** | 1,851 | 5,075 | 23,119 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (`Lasync` tmpfs, SPSC) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | **599,817** (+25.7% vs `Lsync`) | 1,492 | 3,783 | 23,135 | 0 | 0 | `0 / 0` | `VALID` |
| `RN` (`short/noreuse`, 4 IP) | `veth` | HTTP | Short | 64 | 128B | 1 | **1,317.1** (paced 70%) | 838 | 10,975 | 31,327 | 0 | 0 | **`0 / 32,768`** | `VALID` |

### 2. Real ext4 Disk Logging Comparison (`Lsync` vs `Lasync`, 5s warmup + 10s measure, `veth`)

| Config | Backend | Sustained QPS | P50 (µs) | P99 (µs) | Total Logs Written (15s) | `log_drop` | `high_water` |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `RN` (`Lsync`) | ext4 disk | 408,494 | 2,169 | 6,083 | 5,765,511 | 0 | 0 |
| `RN` (`Lasync`, SPSC) | ext4 disk | **504,844** (**+23.6%**) | **1,722** | **4,839** | **7,612,017** | **0** | **0** |

### 3. Key Quantitative Takeaways & `perf` FlameGraph Proof
- **Multi-Reactor Scaling & Server-Side Bottleneck Proof**: Scaling from 1 loop (`R1`, `137.2k QPS`) to 4 dedicated Sub-Reactor I/O loops (`RN`, `788.3k QPS`) yields a **5.74×** speedup (`31.94M` HTTP requests in 40s with 0 errors). `mpstat` confirms **Server I/O cores `1–4` ran at `99.8%` busy** while **Client cores `6–9` stayed at `72.8%–76.6%` (`< 80%`)** on 128B and **`37.9%–47.9%`** on 4KiB; removing 1 I/O core (`RN → RN-1`) deterministically drops QPS by **-55.3%** (128B) and **-30.5%** (4KiB).
- **Zero-Lock Sharded 4KiB POST Ingestion**: `POST /api/v1/allowlist` sustained **352,007 QPS** (~**1.44 GB/s** payload ingress, `14.01M` writes in 40s) directly into per-I/O-thread cache-line-aligned `ShardedFixedRing`s with zero cross-core lock contention.
- **Lock-Free SPSC Async Logging**: On `tmpfs` (30s), `Lasync` outperformed `Lsync` by **+25.7%** (`599.8k` vs `477.0k QPS`, retaining **90.6%** of `L0`), writing **23,183,833** exact log records with **`log_drop_total = 0`**; on real ext4 disk, `Lasync` outperformed `Lsync` by **+23.6%** (`504.8k` vs `408.5k QPS`, `7.61M` logs, `0` drops).
- **Zero Server-Side `TIME_WAIT` Under Short Connections**: With `tcp_tw_reuse=0`, 4 client IPs, and client-initiated active close (`shutdown(SHUT_WR)` → server `onHalfClose` passive FIN), kernel `ss` verified **`ng_srv TIME_WAIT = 0`** vs **`ng_cli TIME_WAIT = 32,768`** (`0` `EADDRNOTAVAIL`, `0` `EMFILE`, `0` `ListenOverflows`).
- **On-CPU Hardware PMU FlameGraph**: Captured under active dual-`netns` `veth` load (`4,565` samples, `0` lost samples, [`docs/bench/ngctl_perf.svg`](docs/bench/ngctl_perf.svg)): `EventLoop::loop` → `Channel::handleEvent` (`73.85%`) → `TcpConnection::handleRead` (`71.95%`) → `ControlPlaneServer::processHttp` (`65.74%`) → `finishHttpReply` (`52.24%`) → `TcpConnection::sendInLoop` (`49.01%`), confirming zero user-space mutex bottlenecks.
