#!/usr/bin/env bash
set -euo pipefail

# Capture CPU flamegraph of netguard-ctl under load using Linux perf + FlameGraph.
# Usage:
#   sudo ./scripts/profile_perf.sh <server_pid> [duration_sec] [out_prefix]

PID="${1:-}"
DURATION="${2:-20}"
OUT_PREFIX="${3:-ngctl_perf}"
FLAMEGRAPH_DIR="${FLAMEGRAPH_DIR:-$HOME/FlameGraph}"

if [[ -z "$PID" ]]; then
  echo "Usage: sudo $0 <netguard-ctl_pid> [duration_sec] [out_prefix]" >&2
  exit 1
fi

echo "[INFO] Recording perf profile for PID=$PID (${DURATION}s)..."
perf record -F 99 -g --call-graph dwarf -p "$PID" -o "${OUT_PREFIX}.data" -- sleep "$DURATION"
perf script -i "${OUT_PREFIX}.data" > "${OUT_PREFIX}.script"

if [[ -x "${FLAMEGRAPH_DIR}/stackcollapse-perf.pl" && -x "${FLAMEGRAPH_DIR}/flamegraph.pl" ]]; then
  "${FLAMEGRAPH_DIR}/stackcollapse-perf.pl" "${OUT_PREFIX}.script" > "${OUT_PREFIX}.folded"
  "${FLAMEGRAPH_DIR}/flamegraph.pl" "${OUT_PREFIX}.folded" > "${OUT_PREFIX}.svg"
  echo "[DONE] FlameGraph generated: ${OUT_PREFIX}.svg"
else
  echo "[INFO] Raw perf script saved to ${OUT_PREFIX}.script."
  echo "       Clone https://github.com/brendangregg/FlameGraph to generate ${OUT_PREFIX}.svg."
fi
