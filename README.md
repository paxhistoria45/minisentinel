# MiniSentinel — CO-RE eBPF Host Security Monitor & Optional LSM Enforcer

MiniSentinel is a C + libbpf + CO-RE eBPF host intrusion monitor designed for Linux 6.8 (`x86_64`, Ubuntu 24.04 LTS), implementing deterministic ABI hygiene, `uthash`-backed process lineage tracking, baseline detection rules **R1–R4**, and kernel-6.8-safe fail-open BPF LSM canary enforcement.

## Directory Layout

- `include/common.h` — Shared ABI (`struct ms_event`, `struct ms_config`, `struct ms_proc_key`) with explicit padding and compile-time `_Static_assert` checks.
- `bpf/minisentinel.bpf.c` — CO-RE eBPF programs (`tp_btf/sched_process_exec`, `tp_btf/sched_process_exit`, `tp_btf/sys_enter` with `PT_REGS_PARM*_CORE_SYSCALL`, and kernel-6.8-safe `lsm/file_open` using `bpf_d_path()` + per-CPU scratch map).
- `src/proc_tree.h`, `src/proc_tree.c` — `uthash` process tree keyed on zeroed `(tgid, start_tick)` composite keys with `/proc` pre-seeding and leak-free cleanup.
- `src/rules.h`, `src/rules.c` — R1–R4 detection engine, sliding-window spawn limiter, allowlist, and JSON/text alerting.
- `src/main.c` — `libbpf` skeleton loader, runtime capability & `/sys/kernel/security/lsm` inspection, zero-copy ring buffer consumer, and signal-safe shutdown.
- `tests/test_replay.c` — Pure-userspace offline ABI & event replay harness for Valgrind (`0 errors, 0 leaks, 0 unclosed FDs`).
- `tests/run_live_tests.sh` — Non-destructive live end-to-end test suite confined to `/tmp/minisentinel_test/`.
- `bench/run_cp6_bench.sh` — CP6 benchmark comparing Baseline vs MiniSentinel vs `auditctl` (`hyperfine` + `stress-ng` + `VmRSS` + `bpftool map show`).
- `bench/cp6_lsm_enable_vm.md` — Isolated, opt-in guide for enabling `lsm=...,bpf` on a disposable VM.

## Least-Privilege Capability Separation

| Mode | Required Capabilities | Notes |
|---|---|---|
| Offline unit/replay tests (`make test-unit`, `make test-valgrind`) | **None** (unprivileged user) | Pure userspace, zero `bpf()` syscalls |
| Live observability mode (R1–R4 default) | `CAP_BPF` + `CAP_PERFMON` | Uses `tp_btf/*` (works cleanly under `kernel.perf_event_paranoid = 4`, unlike legacy `tp/*` which routes through `perf_event_open()`) |
| Optional canary LSM enforcement (`--enforce`) | `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_ADMIN` | Requires `bpf` in `/sys/kernel/security/lsm`; gracefully skipped if absent |

Grant least-privilege observability capabilities without running as full root:
```bash
sudo setcap cap_bpf,cap_perfmon=ep ./build/minisentinel
./build/minisentinel --json
```

## Build, Test & Benchmark

```bash
# Build all targets (daemon, ASan/UBSan daemon, Valgrind replay harness) with -Wall -Wextra -Werror
make all

# Run offline unit tests (unprivileged)
make test-unit

# Run Valgrind memory & FD audit (unprivileged)
make test-valgrind

# Run live ASan/UBSan end-to-end R1-R4 tests (safe, confined to /tmp/minisentinel_test/)
make test-live

# Run CP6 benchmark vs auditctl
make bench
```
