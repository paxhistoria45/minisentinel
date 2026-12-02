#!/usr/bin/env bash
# Benchmark Baseline vs MiniSentinel vs auditctl using hyperfine + stress-ng.

set -euo pipefail

BIN="${1:-./build/minisentinel}"
BENCH_ROOT="/tmp/minisentinel_test/bench"
READY_FILE="${BENCH_ROOT}/ms.ready"
MS_STDERR="${BENCH_ROOT}/ms.stderr"
AUDIT_KEY="ms_cp6_bench"
MS_PID=""
AUDIT_ADDED=0

cleanup() {
    local rc=$?
    if [[ -n "${MS_PID}" ]] && kill -0 "${MS_PID}" 2>/dev/null; then
        kill -TERM "${MS_PID}" 2>/dev/null || true
        wait "${MS_PID}" 2>/dev/null || true
    fi
    if [[ "${AUDIT_ADDED}" -eq 1 ]]; then
        auditctl -d always,exit -F arch=b64 -S execve -k "${AUDIT_KEY}" 2>/dev/null || true
        auditctl -d always,exit -F arch=b64 -S openat,openat2 -k "${AUDIT_KEY}" 2>/dev/null || true
    fi
    rm -rf "${BENCH_ROOT}"
    rmdir /tmp/minisentinel_test 2>/dev/null || true
    exit "${rc}"
}
trap cleanup EXIT

[[ $EUID -eq 0 ]] || { echo "[ERROR] Run with sudo: sudo bash $0 $BIN" >&2; exit 1; }
[[ -x "${BIN}" ]] || { echo "[ERROR] Binary not found: ${BIN}" >&2; exit 1; }

rm -rf "${BENCH_ROOT}"
mkdir -p "${BENCH_ROOT}"

WORKLOAD="stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000 --temp-path ${BENCH_ROOT} --quiet"

echo "=== [1/3] Baseline (no monitor) ==="
hyperfine --warmup 1 --runs 5 --export-json "${BENCH_ROOT}/baseline.json" "${WORKLOAD}"

echo "=== [2/3] MiniSentinel attached (--quiet, full R1-R4 evaluation) ==="
"${BIN}" --quiet --ready-file "${READY_FILE}" 2> "${MS_STDERR}" &
MS_PID=$!
for _ in $(seq 1 50); do [[ -f "${READY_FILE}" ]] && break; sleep 0.1; done
[[ -f "${READY_FILE}" ]] || { cat "${MS_STDERR}" >&2; exit 1; }

RSS_PRE=$(awk '/^VmRSS:/ {print $2, $3}' "/proc/${MS_PID}/status")
bpftool map show | grep -A 3 -E "name events|name drop_cnt|name cfg_map|name path_scratch" || true

hyperfine --warmup 1 --runs 5 --export-json "${BENCH_ROOT}/minisentinel.json" "${WORKLOAD}"

RSS_POST=$(awk '/^VmRSS:/ {print $2, $3}' "/proc/${MS_PID}/status")
kill -TERM "${MS_PID}"
wait "${MS_PID}" || true
MS_PID=""
cat "${MS_STDERR}"
echo "MiniSentinel VmRSS: before=${RSS_PRE}, peak/post=${RSS_POST}"

echo "=== [3/3] auditctl equivalent rules (execve + openat/openat2) ==="
auditctl -a always,exit -F arch=b64 -S execve -k "${AUDIT_KEY}"
auditctl -a always,exit -F arch=b64 -S openat,openat2 -k "${AUDIT_KEY}"
AUDIT_ADDED=1
hyperfine --warmup 1 --runs 5 --export-json "${BENCH_ROOT}/auditctl.json" "${WORKLOAD}"
auditctl -d always,exit -F arch=b64 -S execve -k "${AUDIT_KEY}" 2>/dev/null || true
auditctl -d always,exit -F arch=b64 -S openat,openat2 -k "${AUDIT_KEY}" 2>/dev/null || true
AUDIT_ADDED=0

echo "=== CP6 Summary Comparison ==="
python3 - "${BENCH_ROOT}/baseline.json" "${BENCH_ROOT}/minisentinel.json" "${BENCH_ROOT}/auditctl.json" "${RSS_POST}" <<'PYEOF'
import json, sys

def stats(p):
    r = json.load(open(p))["results"][0]
    return r["mean"], r["stddev"]

bm, bs = stats(sys.argv[1])
mm, ms = stats(sys.argv[2])
am, as_ = stats(sys.argv[3])
print(f"{'Configuration':<16} {'Mean (s)':>10} {'StdDev (s)':>12} {'Overhead':>14}")
print("-" * 56)
print(f"{'Baseline':<16} {bm:>10.4f} {bs:>12.4f} {'0.00%':>14}")
print(f"{'MiniSentinel':<16} {mm:>10.4f} {ms:>12.4f} {((mm - bm) / bm) * 100:>+13.2f}%")
print(f"{'auditctl':<16} {am:>10.4f} {as_:>12.4f} {((am - bm) / bm) * 100:>+13.2f}%")
print(f"MiniSentinel VmRSS: {sys.argv[4]}")
PYEOF
