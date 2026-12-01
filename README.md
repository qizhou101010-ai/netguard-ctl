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

## M3 Benchmark Results (Dual `netns` + `veth`, `-O2 -DNDEBUG`)

> All numbers below must be populated from real Linux x86_64 runs of `./scripts/run_m3_bench_matrix.sh` under identical sysctl, CPU pinning, SLO (`128B P99 <= 1ms / P999 <= 5ms`, `4KiB P99 <= 2ms`), `high_water_total == 0`, `log_drop_total == 0`, and client CPU `< 80%`. Loopback (`path=lo`) runs are strictly for CI debug smoke and excluded from ranking tables.

| Config | Path | Proto | Mode | Conns | Payload | Pipeline | Knee QPS | P50 (µs) | P99 (µs) | P999 (µs) | `log_drop` | `high_water` | Validity |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `R1` (1 loop) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD (local Linux run)* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (4 I/O) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN-1` (3 I/O sanity) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (`L0` tmpfs) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (`Lsync` tmpfs) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (`Lasync` tmpfs) | `veth` | HTTP | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (`Binary NG01`) | `veth` | Binary | Keep-Alive | 1000 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
| `RN` (`short/noreuse`, 4 IP) | `veth` | HTTP | Short | 64 | 128B | 1 | *TBD* | *TBD* | *TBD* | *TBD* | 0 | 0 | Pending |
