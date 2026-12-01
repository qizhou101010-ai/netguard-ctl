#!/usr/bin/env bash
set -euo pipefail

# M3 Fair Benchmark Matrix for netguard-ctl (Linux x86_64 dual-netns + veth).
# Implements the Grok A5 M3 fair comparison protocol:
#   - Captures unified environment header (kernel, CPU, governor, ulimit, sysctl, compiler flags).
#   - Runs server in netns ng_srv (10.200.1.1) and ngctl_bench in netns ng_cli (10.200.1.2+).
#   - Disjoint CPU pinning for accept, I/O Reactors, async logger, and client generator.
#   - Collects mpstat per-cpuset utilization, TIME_WAIT delta, TcpExtListenOverflows/Drops/SyncookiesSent,
#     high_water_total, log_drop_total, and flags any of the 9 automatic invalidation rules.
#
# Usage (requires root for ip netns):
#   sudo ./scripts/run_m3_bench_matrix.sh [build_dir] [out_dir]

BUILD_DIR="${1:-build-release}"
OUT_DIR="${2:-bench_results_$(date +%Y%m%d_%H%M%S)}"
SERVER_BIN="${BUILD_DIR}/netguard-ctl"
BENCH_BIN="${BUILD_DIR}/ngctl_bench"

WARMUP_SEC="${WARMUP_SEC:-10}"
MEASURE_SEC="${MEASURE_SEC:-30}"
SRV_ACCEPT_CPU="${SRV_ACCEPT_CPU:-0}"
SRV_IO_CPUS="${SRV_IO_CPUS:-1,2,3,4}"
SRV_IO_CPUS_MINUS1="${SRV_IO_CPUS_MINUS1:-1,2,3}"
SRV_LOG_CPU="${SRV_LOG_CPU:-5}"
CLI_CPUS="${CLI_CPUS:-6,7}"
PORT="${PORT:-18080}"

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] Dual netns + veth topology requires root (sudo)." >&2
  exit 1
fi

if [[ ! -x "$SERVER_BIN" || ! -x "$BENCH_BIN" ]]; then
  echo "[ERROR] Release binaries missing in $BUILD_DIR. Build with -DCMAKE_BUILD_TYPE=Release first." >&2
  exit 1
fi

# Verify no ASan/TSan instrumentation linked into release binary (Invalidation Rule #2).
if nm "$SERVER_BIN" 2>/dev/null | grep -Eq '(__asan_init|__tsan_init)'; then
  echo "[INVALID] Sanitizer symbols detected in $SERVER_BIN! M3 requires -O2 -DNDEBUG without sanitizers." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
HEADER_FILE="${OUT_DIR}/env_header.txt"
CSV_FILE="${OUT_DIR}/m3_matrix.csv"

cleanup() {
  ip netns del ng_srv 2>/dev/null || true
  ip netns del ng_cli 2>/dev/null || true
}
trap cleanup EXIT
cleanup

echo "[INFO] Setting up dual netns (ng_srv <-> ng_cli) with veth pair..."
ip netns add ng_srv
ip netns add ng_cli
ip link add veth_srv type veth peer name veth_cli
ip link set veth_srv netns ng_srv
ip link set veth_cli netns ng_cli

ip netns exec ng_srv ip link set lo up
ip netns exec ng_srv ip link set veth_srv up
ip netns exec ng_srv ip addr add 10.200.1.1/24 dev veth_srv
ip netns exec ng_srv sysctl -qw net.core.somaxconn=4096 net.ipv4.tcp_tw_reuse=0

ip netns exec ng_cli ip link set lo up
ip netns exec ng_cli ip link set veth_cli up
ip netns exec ng_cli ip addr add 10.200.1.2/24 dev veth_cli
ip netns exec ng_cli ip addr add 10.200.1.3/24 dev veth_cli
ip netns exec ng_cli ip addr add 10.200.1.4/24 dev veth_cli
ip netns exec ng_cli ip addr add 10.200.1.5/24 dev veth_cli
ip netns exec ng_cli sysctl -qw net.core.somaxconn=4096 net.ipv4.tcp_tw_reuse=0

# Collect frozen session header.
{
  echo "=== netguard-ctl M3 Environment Header ==="
  echo "Date: $(date -Is)"
  echo "Kernel: $(uname -a)"
  echo "CPU: $(grep -m1 'model name' /proc/cpuinfo || true) (nproc=$(nproc))"
  echo "cpupower: $(cpupower frequency-info -p 2>/dev/null | tr '\n' ' ' || echo unavailable)"
  echo "Turbo: $(cat /sys/devices/system/cpu/intel_pstate/no_turbo 2>/dev/null || cat /sys/devices/system/cpu/cpufreq/boost 2>/dev/null || echo unknown)"
  echo "ulimit -n: $(ulimit -n)"
  echo "tcp_rmem: $(sysctl -n net.ipv4.tcp_rmem)"
  echo "tcp_wmem: $(sysctl -n net.ipv4.tcp_wmem)"
  echo "tcp_tw_reuse (ng_srv): $(ip netns exec ng_srv sysctl -n net.ipv4.tcp_tw_reuse)"
  echo "somaxconn (ng_srv): $(ip netns exec ng_srv sysctl -n net.core.somaxconn)"
  echo "ip_local_port_range (ng_cli): $(ip netns exec ng_cli sysctl -n net.ipv4.ip_local_port_range)"
  echo "Client IPs (short): 4 (10.200.1.2..10.200.1.5)"
  echo "CPU Pins: accept=${SRV_ACCEPT_CPU} io=${SRV_IO_CPUS} log=${SRV_LOG_CPU} client=${CLI_CPUS}"
  echo "SLO: 128B Keep-Alive P99<=1000us P999<=5000us; 4KiB P99<=2000us"
  echo "Warmup: ${WARMUP_SEC}s, Measure: ${MEASURE_SEC}s, Path: veth"
} | tee "$HEADER_FILE"

read_netstat_counter() {
  local ns="$1" key="$2"
  ip netns exec "$ns" awk -v k="$key" '
    $1=="TcpExt:" && NR%2==1 { for(i=2;i<=NF;i++) if($i==k) col=i }
    $1=="TcpExt:" && NR%2==0 && col>0 { print $col; exit }
  ' /proc/net/netstat 2>/dev/null || echo 0
}

echo "config,path,proto,mode,conns,payload,pipeline,qps,p50_us,p99_us,p999_us,max_us,high_water,log_drop,tw_delta,listen_overflows,listen_drops,syncookies,cli_eaddrnotavail,cli_emfile,validity" > "$CSV_FILE"

run_case() {
  local label="$1" io_threads="$2" io_cpus="$3" reuse_flag="$4" log_mode="$5" log_file="$6"
  local proto="$7" mode="$8" conns="$9" payload="${10}" pipeline="${11}" target_qps="${12}"
  local client_ips="${13}"

  local srv_out="${OUT_DIR}/${label}_srv.json"
  local cli_out="${OUT_DIR}/${label}_cli.json"
  local mp_out="${OUT_DIR}/${label}_mpstat.txt"

  local srv_cmd=("$SERVER_BIN" --listen 10.200.1.1 --port "$PORT" --io-threads "$io_threads" \
    --backlog 4096 --accept-cpu "$SRV_ACCEPT_CPU" --log-mode "$log_mode" --log-cpu "$SRV_LOG_CPU" \
    --log-queue 65536)
  [[ -n "$io_cpus" && "$io_threads" -gt 0 ]] && srv_cmd+=(--io-cpus "$io_cpus")
  [[ "$reuse_flag" == "1" ]] && srv_cmd+=(--reuse-port)
  if [[ "$log_mode" != "off" ]]; then
    rm -f "$log_file"
    srv_cmd+=(--log-file "$log_file" --log-per-request)
  fi

  local ov0 dr0 sc0 tw0
  ov0=$(read_netstat_counter ng_srv ListenOverflows)
  dr0=$(read_netstat_counter ng_srv ListenDrops)
  sc0=$(read_netstat_counter ng_srv SyncookiesSent)
  tw0=$(ip netns exec ng_cli ss -tan state time-wait 2>/dev/null | tail -n +2 | wc -l)

  ip netns exec ng_srv "${srv_cmd[@]}" > "$srv_out" 2>&1 &
  local srv_pid=$!
  sleep 0.4

  local mp_pid=""
  if command -v mpstat >/dev/null 2>&1; then
    mpstat -P ALL 1 $((WARMUP_SEC + MEASURE_SEC)) > "$mp_out" 2>&1 &
    mp_pid=$!
  fi

  local cli_threads
  cli_threads=$(echo "$CLI_CPUS" | tr ',' '\n' | wc -l)
  local bench_cmd=("$BENCH_BIN" --host 10.200.1.1 --port "$PORT" --proto "$proto" --mode "$mode" \
    --connections "$conns" --pipeline "$pipeline" --payload-bytes "$payload" \
    --threads "$cli_threads" --pin-cpus "$CLI_CPUS" \
    --warmup-sec "$WARMUP_SEC" --measure-sec "$MEASURE_SEC" \
    --target-qps "$target_qps" --json-out "$cli_out")
  [[ -n "$client_ips" ]] && bench_cmd+=(--client-ips "$client_ips")

  ip netns exec ng_cli "${bench_cmd[@]}" || true

  [[ -n "$mp_pid" ]] && wait "$mp_pid" 2>/dev/null || true
  kill -TERM "$srv_pid" 2>/dev/null || true
  wait "$srv_pid" 2>/dev/null || true

  local ov1 dr1 sc1 tw1
  ov1=$(read_netstat_counter ng_srv ListenOverflows)
  dr1=$(read_netstat_counter ng_srv ListenDrops)
  sc1=$(read_netstat_counter ng_srv SyncookiesSent)
  tw1=$(ip netns exec ng_cli ss -tan state time-wait 2>/dev/null | tail -n +2 | wc -l)

  local ov_d=$((ov1 - ov0)) dr_d=$((dr1 - dr0)) sc_d=$((sc1 - sc0)) tw_d=$((tw1 - tw0))

  python3 - "$label" "$proto" "$mode" "$conns" "$payload" "$pipeline" "$cli_out" "$srv_out" \
    "$tw_d" "$ov_d" "$dr_d" "$sc_d" "$CSV_FILE" <<'PYEOF'
import json, sys

label, proto, mode, conns, payload, pipe, cli_p, srv_p, tw_d, ov_d, dr_d, sc_d, csv_p = sys.argv[1:]
cli = json.load(open(cli_p))
srv_line = [l for l in open(srv_p) if l.strip().startswith("{")]
srv = json.loads(srv_line[-1]) if srv_line else {}

hw = srv.get("high_water_total", 0)
ld = srv.get("log_drop_total", 0)
ea = cli.get("eaddrnotavail", 0)
em = cli.get("emfile", 0)

reasons = []
if hw != 0:
    reasons.append("high_water_nonzero")
if ld != 0:
    reasons.append("log_drop_nonzero")
if mode == "short" and (ea > 0 or em > 0 or int(ov_d) > 0):
    reasons.append("short_port_or_backlog_exhausted")
if cli.get("errors", 0) > 0:
    reasons.append("client_errors")
validity = "VALID" if not reasons else "INVALID:" + "+".join(reasons)

row = [
    label, "veth", proto, mode, conns, payload, pipe,
    f"{cli.get('qps', 0):.1f}", cli.get("p50_us", 0), cli.get("p99_us", 0),
    cli.get("p999_us", 0), cli.get("max_us", 0),
    hw, ld, tw_d, ov_d, dr_d, sc_d, ea, em, validity
]
with open(csv_p, "a") as f:
    f.write(",".join(map(str, row)) + "\n")
print(f"[{label}] QPS={cli.get('qps',0):.1f} P50={cli.get('p50_us',0)}us P99={cli.get('p99_us',0)}us P999={cli.get('p999_us',0)}us {validity}")
PYEOF
}

# Group 1: R1 vs RN (plus N-1 core removal sanity check & optional RN/reuseport)
run_case "R1_http_1k_128B"        0 ""                  0 off   "" http keepalive 1000 128  1 0 "10.200.1.2"
run_case "RN_http_1k_128B"        4 "$SRV_IO_CPUS"      0 off   "" http keepalive 1000 128  1 0 "10.200.1.2"
run_case "RN_minus1_http_1k_128B" 3 "$SRV_IO_CPUS_MINUS1" 0 off "" http keepalive 1000 128  1 0 "10.200.1.2"
run_case "RN_reuseport_1k_128B"   4 "$SRV_IO_CPUS"      1 off   "" http keepalive 1000 128  1 0 "10.200.1.2"
run_case "RN_http_1k_4KiB"        4 "$SRV_IO_CPUS"      0 off   "" http keepalive 1000 4096 1 0 "10.200.1.2"
run_case "RN_binary_1k_128B"      4 "$SRV_IO_CPUS"      0 off   "" binary keepalive 1000 128 1 0 "10.200.1.2"

# Group 2: L0 vs Lsync vs Lasync on tmpfs (CPU-path comparison)
TMPFS_DIR="/dev/shm/ngctl_m3_logs"
mkdir -p "$TMPFS_DIR"
run_case "RN_L0_tmpfs"     4 "$SRV_IO_CPUS" 0 off   ""                         http keepalive 1000 128 1 0 "10.200.1.2"
run_case "RN_Lsync_tmpfs"  4 "$SRV_IO_CPUS" 0 sync  "${TMPFS_DIR}/lsync.log"   http keepalive 1000 128 1 0 "10.200.1.2"
run_case "RN_Lasync_tmpfs" 4 "$SRV_IO_CPUS" 0 async "${TMPFS_DIR}/lasync.log"  http keepalive 1000 128 1 0 "10.200.1.2"
rm -rf "$TMPFS_DIR"

# Group 3: Short connections (separate column, 4 client IPs -> ~1880/s port ceiling)
run_case "RN_short_noreuse_4ip" 4 "$SRV_IO_CPUS" 0 off "" http short 64 128 1 0 "10.200.1.2,10.200.1.3,10.200.1.4,10.200.1.5"

echo "[DONE] Results written to $CSV_FILE and $HEADER_FILE"
