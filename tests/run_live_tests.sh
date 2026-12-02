#!/usr/bin/env bash
# Non-destructive live end-to-end test confined to /tmp/minisentinel_test/.

set -euo pipefail

BIN="${1:-./build/minisentinel-asan}"
TEST_ROOT="/tmp/minisentinel_test"
SECRET_DIR="${TEST_ROOT}/secret"
ALERT_LOG="${TEST_ROOT}/alerts.jsonl"
STDERR_LOG="${TEST_ROOT}/daemon.stderr"
READY_FILE="${TEST_ROOT}/daemon.ready"
DAEMON_PID=""

cleanup() {
    local rc=$?
    if [[ -n "${DAEMON_PID}" ]] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
        kill -TERM "${DAEMON_PID}" 2>/dev/null || true
        wait "${DAEMON_PID}" 2>/dev/null || true
    fi
    rm -rf "${TEST_ROOT}"
    exit "${rc}"
}
trap cleanup EXIT

[[ $EUID -eq 0 ]] || { echo "[ERROR] Run with sudo: sudo bash $0 $BIN" >&2; exit 1; }
[[ -x "${BIN}" ]] || { echo "[ERROR] Binary not executable: ${BIN}" >&2; exit 1; }

rm -rf "${TEST_ROOT}"
mkdir -p "${SECRET_DIR}"

echo "=== [1/6] Building isolated helper binaries inside ${TEST_ROOT} ==="
cat > "${TEST_ROOT}/spawn_sh.c" <<'EOF'
#include <sys/wait.h>
#include <unistd.h>
int main(void) {
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = { "/bin/sh", "-c", "true", NULL };
        execv("/bin/sh", argv);
        _exit(127);
    }
    if (pid > 0) waitpid(pid, NULL, 0);
    return 0;
}
EOF

cat > "${TEST_ROOT}/ms_test_svc.c" <<'EOF'
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 2) return 1;
    pid_t pid = fork();
    if (pid == 0) {
        char *child_argv[] = { argv[1], NULL };
        execv(argv[1], child_argv);
        _exit(127);
    }
    if (pid > 0) waitpid(pid, NULL, 0);
    return 0;
}
EOF

cat > "${TEST_ROOT}/ms_open_probe.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>
int main(void) {
    char p1[128], p2[128];
    snprintf(p1, sizeof(p1), "/tmp/minisentinel_test/secret/nonexistent_cred");
    snprintf(p2, sizeof(p2), "/tmp/minisentinel_test/secret/dummy_cred");
    int fd1 = (int)syscall(SYS_openat, AT_FDCWD, p1, O_RDONLY, 0600);
    if (fd1 >= 0) close(fd1);
    struct open_how how = { .flags = O_RDONLY };
    int fd2 = (int)syscall(SYS_openat2, AT_FDCWD, p2, &how, sizeof(how));
    if (fd2 >= 0) close(fd2);
    return 0;
}
EOF

gcc -O2 "${TEST_ROOT}/spawn_sh.c"      -o "${TEST_ROOT}/ms_mid_worker"
cp      "${TEST_ROOT}/ms_mid_worker"      "${TEST_ROOT}/ms_untrusted"
gcc -O2 "${TEST_ROOT}/ms_test_svc.c"   -o "${TEST_ROOT}/ms_test_svc"
gcc -O2 "${TEST_ROOT}/ms_open_probe.c" -o "${TEST_ROOT}/ms_open_probe"
touch "${SECRET_DIR}/dummy_cred"
chmod 000 "${SECRET_DIR}/dummy_cred"

echo "=== [2/6] Starting MiniSentinel (${BIN}) ==="
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
"${BIN}" --json --output "${ALERT_LOG}" --ready-file "${READY_FILE}" \
         --service ms_test_svc --rate-limit 8 --window-sec 5 2> "${STDERR_LOG}" &
DAEMON_PID=$!

for _ in $(seq 1 50); do
    [[ -f "${READY_FILE}" ]] && break
    kill -0 "${DAEMON_PID}" 2>/dev/null || { cat "${STDERR_LOG}" >&2; exit 1; }
    sleep 0.1
done
[[ -f "${READY_FILE}" ]] || { echo "[FAIL] Daemon not ready" >&2; cat "${STDERR_LOG}" >&2; exit 1; }

echo "=== [3/6] Verifying live BPF programs & maps via bpftool ==="
bpftool prog list | grep -E "handle_sched_pr|handle_sys_ente"
bpftool map show  | grep -E "name events|name drop_cnt|name cfg_map"

echo "=== [4/6] Triggering safe R1-R4 test scenarios inside ${TEST_ROOT} ==="
"${TEST_ROOT}/ms_test_svc" "${TEST_ROOT}/ms_mid_worker"
"${TEST_ROOT}/ms_untrusted"
for _ in $(seq 1 14); do /bin/true; done
"${TEST_ROOT}/ms_open_probe"
sleep 0.5

echo "=== [5/6] Stopping MiniSentinel cleanly via SIGTERM ==="
kill -TERM "${DAEMON_PID}"
wait "${DAEMON_PID}"
DAEMON_PID=""
cat "${STDERR_LOG}"

if grep -E "ERROR: AddressSanitizer|ERROR: LeakSanitizer|runtime error:" "${STDERR_LOG}"; then
    echo "[FAIL] Sanitizer error detected" >&2
    exit 1
fi
if bpftool prog list | grep -E "handle_sched_pr|handle_sys_ente|handle_file_ope"; then
    echo "[FAIL] Lingering BPF program after shutdown" >&2
    exit 1
fi

echo "=== [6/6] Asserting R1-R4 structured JSON alerts ==="
python3 - "${ALERT_LOG}" <<'PYEOF'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    alerts = [json.loads(line) for line in f if line.strip()]

r1 = [a for a in alerts if a["rule"] == "R1_SERVICE_TO_SHELL" and "ms_test_svc" in a["detail"]]
r2 = [a for a in alerts if a["rule"] == "R2_UNALLOWED_SHELL_CREATOR" and a["parent_comm"] == "ms_untrusted"]
r3 = [a for a in alerts if a["rule"] == "R3_SPAWN_RATE_EXCEEDED"]
r4_1 = [a for a in alerts if a["rule"] == "R4_SENSITIVE_OPENAT"
        and a["path"].endswith("nonexistent_cred") and "syscall=openat " in a["detail"] and "arg4=384" in a["detail"]]
r4_2 = [a for a in alerts if a["rule"] == "R4_SENSITIVE_OPENAT"
        and a["path"].endswith("dummy_cred") and "syscall=openat2 " in a["detail"] and "arg4=24" in a["detail"]]

print(f"Matched alerts: R1={len(r1)} R2={len(r2)} R3={len(r3)} R4(openat)={len(r4_1)} R4(openat2)={len(r4_2)}")
assert r1 and r2 and r3 and r4_1 and r4_2, "Missing expected R1-R4 alerts"
print("=== ALL LIVE E2E TESTS (R1-R4 + ASAN/UBSAN + CLEAN TEARDOWN) PASSED ===")
PYEOF
