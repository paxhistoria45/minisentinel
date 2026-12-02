# MiniSentinel Deep-Dive — Chapter 08: Benchmark Suite & Opt-In LSM Guide (`bench/run_cp6_bench.sh` & `bench/cp6_lsm_enable_vm.md`)

This chapter audits every file in `bench/` (`bench/run_cp6_bench.sh` and `bench/cp6_lsm_enable_vm.md`) using the focused 6-part evaluation template, mapping the repository's actual benchmark script against the locked experimental protocol (`E1`–`E6`) and statistical rigor criteria (`S1`–`S6`).

---

## File 1: `bench/run_cp6_bench.sh` (85 Lines, 3,344 Bytes)

### 1. Purpose & Roadmap Criterion Mapping

`bench/run_cp6_bench.sh` executes a three-way wall-clock overhead comparison across **Baseline** (no monitor), **MiniSentinel** (`./build/minisentinel --quiet`), and **`auditctl`** (kernel audit rules on `execve` + `openat,openat2`), driving a combined `stress-ng` workload under `hyperfine`, capturing userspace `VmRSS` from `/proc/<pid>/status` and kernel map memory from `bpftool map show`, and computing relative mean overhead in Python.

| Roadmap ID | Required Experiment / Statistical Control | Actual Coverage in `bench/run_cp6_bench.sh` | Status |
|---|---|---|---|
| `E1` | Isolated per-program kernel BPF execution cost (`kernel.bpf_stats_enabled=1`, `bpftool prog show` `run_time_ns / run_cnt`) | Not present (never toggles or reads `bpf_stats_enabled` or `run_time_ns`) | **Missing** |
| `E2` | Microbenchmark syscall overhead (`execve`, `openat`, plus non-monitored syscall baseline such as `getpid`/`read` to expose global `tp_btf/sys_enter` tax) | Combined `stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000` only; zero non-monitored syscall test | **Partial / Confounded** |
| `E3` | Macrobenchmark application workload (e.g., kernel/C compile or HTTP load) | Not present | **Missing** |
| `E4` | Open-loop fixed-rate burst saturation & ring-buffer queueing curve (drop onset $\lambda^*$, burst capacity $N_B$, knee time $t^*$) | Closed-loop `stress-ng` only; zero open-loop scheduler | **Missing** |
| `E5` | Logging & I/O overhead matrix (`--quiet` vs. JSONL on `tmpfs` vs. JSONL on ext4 disk) | Runs MiniSentinel strictly with `--quiet` (zero alert/event I/O) | **Missing** |
| `E6` | Competitive baseline comparison (`auditctl` / `auditd`) & memory footprint (`VmRSS`, `VmHWM`, kernel `memlock`) | Compares against `auditctl -a always,exit -F arch=b64 -S execve` + `openat,openat2`; reads `VmRSS` and `bpftool map show` | **Partial / Apples-to-Oranges** |
| `S1`–`S2` | Environment hygiene: `kernel.bpf_stats_enabled == 0` guard, CPU governor check, `taskset` core pinning separating workload vs. consumer | Zero `bpf_stats_enabled` check, zero CPU governor check, zero `taskset` pinning | **Missing** |
| `S3`–`S4` | Interleaved/randomized block ordering (`A-B-C` permutations) to defeat thermal/turbo/cache drift (Mytkowicz et al.) & `n >= 20–30` trials | Sequential non-interleaved blocks (`5` Baseline -> `5` MiniSentinel -> `5` `auditctl`), `warmup 1`, `runs 5` | **Missing** |
| `S5`–`S6` | Nonparametric quantiles (median, p95/p99), 95% bootstrap confidence intervals, & hard `ringbuf_drops == 0` validity gate | Reports arithmetic `mean` & `stddev` point estimates only; never asserts `ringbuf_drops == 0` | **Missing** |

### 2. Line-by-Line Mechanics & Subtle Pitfalls

- **Lines 1–34 (Setup, Constants & `trap cleanup EXIT`):** Enables `set -euo pipefail`. Defines `BIN` (default `./build/minisentinel`, production `-O2` build without ASan), `BENCH_ROOT="/tmp/minisentinel_test/bench"`, `AUDIT_KEY="ms_cp6_bench"`, and state flags `MS_PID` and `AUDIT_ADDED`. `cleanup()` kills `MS_PID` if live, deletes both `auditctl` rules only if `AUDIT_ADDED == 1`, deletes `BENCH_ROOT`, and attempts `rmdir /tmp/minisentinel_test`. Lines 30–34 enforce root (`EUID == 0`), executable `BIN`, and clean directory creation.
- **Line 36 (Workload Specification):**
  `WORKLOAD="stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000 --temp-path ${BENCH_ROOT} --quiet"`
  Spawns 2 `exec` stressors performing `300` total exec ops and 2 `open` stressors performing `2,000` total open ops simultaneously inside `/tmp/minisentinel_test/bench` (whose backing filesystem—`tmpfs` vs. ext4 root—is never checked or printed). Because `stress-ng` starts each next op only after the previous op completes, this is a **closed-loop** workload subject to coordinated omission.
- **Lines 38–39 (Stage 1 — Baseline):** Runs `hyperfine --warmup 1 --runs 5 --export-json baseline.json "${WORKLOAD}"`.
- **Lines 41–57 (Stage 2 — MiniSentinel):**
  - L42–45: Launches `${BIN} --quiet --ready-file "${READY_FILE}" 2> "${MS_STDERR}" &` and polls for `READY_FILE` up to `5 s` (`50 * 0.1 s`, without checking `kill -0 "${MS_PID}"` inside the loop!).
  - L47–48: Captures `VmRSS` before benchmarking (`RSS_PRE`) and dumps kernel `bpftool map show` (`events`, `drop_cnt`, `cfg_map`, `path_scratch`).
  - L50: Runs `hyperfine --warmup 1 --runs 5 --export-json minisentinel.json "${WORKLOAD}"` (6 total executions including warmup while MiniSentinel remains continuously attached across all 6 runs).
  - L52–57: Reads instantaneous `VmRSS` *after* the workload finishes (`RSS_POST`), sends `SIGTERM`, waits, prints `MS_STDERR` (showing `[SUMMARY]` and `ringbuf_drops`), and prints `before=${RSS_PRE}, peak/post=${RSS_POST}`.
- **Lines 59–66 (Stage 3 — `auditctl`):** Installs two kernel audit rules (`execve` and `openat,openat2`, `arch=b64`, tagged `ms_cp6_bench`), sets `AUDIT_ADDED=1` *only after* both commands succeed (L62), runs `hyperfine --warmup 1 --runs 5 --export-json auditctl.json "${WORKLOAD}"`, and deletes both rules.
- **Lines 68–85 (Python Summary Table):** Reads `results[0]["mean"]` and `results[0]["stddev"]` from the three `hyperfine` JSON files and prints arithmetic mean overhead `((mm - bm) / bm) * 100` and `((am - bm) / bm) * 100` plus `RSS_POST`.

### 3. Adversarial Audit (`[BUG FOUND]`)

- **`[BUG FOUND at bench/run_cp6_bench.sh:36, 39, 50, 63]` (Closed-Loop Unpinned Workload, Sequential Non-Interleaved Blocks, `n = 5` Normal-Assumption Stats — Severe Measurement Bias):**
  1. **Closed-loop coordination:** `stress-ng` back-pressures itself as syscall latency rises, making it impossible to sweep open-loop arrival rates $\lambda$ or measure ring-buffer queueing saturation ($N_B$, $t^*$).
  2. **No `taskset` CPU pinning:** Running `stress-ng` workers and `minisentinel` unpinned mixes scheduler migration jitter and consumer/producer core contention into the wall-clock total.
  3. **Sequential block bias (`Baseline` -> `MiniSentinel` -> `auditctl`):** Non-interleaved blocks confound CPU frequency scaling, thermal throttling, dentry/inode cache warming, and host VM noisy-neighbor drift with the monitored systems.
  4. **Statistical invalidity (`runs = 5`, mean ± stddev):** Five runs cannot establish statistically significant overhead under right-skewed syscall latency; percentile/BCa bootstrap 95% confidence intervals over `>= 20` interleaved runs are required.
- **`[BUG FOUND at bench/run_cp6_bench.sh:42, 59–66]` (Apples-to-Oranges Comparison: MiniSentinel `--quiet` Zero-I/O vs. `auditctl` Full Audit Stream & Unchecked `auditd` / Disk-vs-tmpfs Bias):**
  Line 42 runs MiniSentinel with `--quiet` (suppressing all JSON serialization and disk writes), whereas `auditctl` (L60–61) emits full kernel audit records (`SYSCALL`/`EXECVE`/`CWD`/`PATH`) to `auditd` (writing synchronously/buffered to disk `/var/log/audit/audit.log`—or flooding kernel `printk`/`dmesg` if `auditd` is stopped!). Neither `auditd` daemon status (`auditctl -s`) nor backing filesystem type (`df -T "${BENCH_ROOT}"`, ext4 disk vs. `tmpfs`) is checked or matched across treatments. Furthermore, MiniSentinel's `tp_btf/sys_enter` hooks *every* syscall on the host, a hidden tax that an `exec`+`open`-only workload obscures.
- **`[BUG FOUND at bench/run_cp6_bench.sh:36–67]` (Missing `kernel.bpf_stats_enabled == 0` Guard — Silent Wall-Clock Contamination):**
  The script never inspects `/proc/sys/kernel/bpf_stats_enabled`. If `bpf_stats_enabled` is `1` from an earlier `E1` profiling run, Linux `6.8` wraps every eBPF program execution (including every syscall hitting `tp_btf/sys_enter`) in start/end `sched_clock()` instrumentation and per-CPU counter updates, systematically inflating MiniSentinel's measured wall-clock overhead in `E2`–`E6`.
- **`[BUG FOUND at bench/run_cp6_bench.sh:47, 52, 57, 84]` (Mislabels Post-Run `VmRSS` as Peak Memory Instead of `VmHWM` & Never Asserts `ringbuf_drops == 0`):**
  Line 52 reads `VmRSS:` (resident memory *after* `stress-ng` processes have exited and been deleted from `proc_tree`) yet line 57 prints `peak/post=${RSS_POST}` instead of reading true peak RSS (`VmHWM:`) from `/proc/${MS_PID}/status`. In addition, the script prints `${MS_STDERR}` on L56 without asserting `ringbuf_drops=0`; if MiniSentinel drops events under load, dropped work makes its wall-clock overhead look artificially lower!
- **`[BUG FOUND at bench/run_cp6_bench.sh:20–23, 44, 60–66]` (Partial `auditctl` Cleanup Leak on Error & Slow Crash-Poll Loop):**
  Line 62 sets `AUDIT_ADDED=1` *after* both `auditctl -a` commands. If L60 (`execve` rule) succeeds and L61 (`openat,openat2` rule) fails under `set -e`, `cleanup()` sees `AUDIT_ADDED == 0` and leaves the `execve` audit rule permanently active on the VM! Separately, L44 polls `READY_FILE` without checking `kill -0 "${MS_PID}"`, stalling 5 full seconds if `minisentinel` exits immediately on startup failure.

### 4. Expected VM Output & Pass/Fail Criteria

#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
=== [1/3] Baseline (no monitor) ===
Benchmark 1: stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000 --temp-path /tmp/minisentinel_test/bench --quiet
  Time (mean ± σ):     142.3 ms ±   6.1 ms    [User: 48.2 ms, System: 175.4 ms]
  Range (min … max):   135.8 ms … 151.9 ms    5 runs

=== [2/3] MiniSentinel attached (--quiet, full R1-R4 evaluation) ===
17: ringbuf  name events  flags 0x0
	key 0B  value 0B  max_entries 1048576  memlock 1065368B
18: percpu_array  name drop_cnt  flags 0x0
	key 4B  value 8B  max_entries 1  memlock 408B
19: array  name cfg_map  flags 0x0
	key 4B  value 8B  max_entries 1  memlock 392B
20: percpu_array  name path_scratch  flags 0x0
	key 4B  value 256B  max_entries 1  memlock 904B
Benchmark 1: stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000 --temp-path /tmp/minisentinel_test/bench --quiet
  Time (mean ± σ):     148.1 ms ±   7.4 ms    [User: 51.0 ms, System: 184.2 ms]
  Range (min … max):   140.2 ms … 158.9 ms    5 runs
[SUMMARY] events=... (exec=... exit=... openat=... lsm_deny=0) alerts=(...) ringbuf_drops=0 tracked_procs=...
MiniSentinel VmRSS: before=3456 kB, peak/post=3712 kB

=== [3/3] auditctl equivalent rules (execve + openat/openat2) ===
Benchmark 1: stress-ng --exec 2 --exec-ops 300 --open 2 --open-ops 2000 --temp-path /tmp/minisentinel_test/bench --quiet
  Time (mean ± σ):     176.9 ms ±  11.2 ms    [User: 50.1 ms, System: 218.5 ms]
  Range (min … max):   164.4 ms … 192.0 ms    5 runs

=== CP6 Summary Comparison ===
Configuration      Mean (s)   StdDev (s)       Overhead
--------------------------------------------------------
Baseline             0.1423       0.0061          0.00%
MiniSentinel         0.1481       0.0074         +4.08%
auditctl             0.1769       0.0112        +24.31%
MiniSentinel VmRSS: 3712 kB
```
**Pass Criteria:** Script exits `0`; `ringbuf_drops=0` in `[SUMMARY]`; `auditctl -l` shows zero residual `ms_cp6_bench` rules after exit; `bpftool prog list` shows zero lingering MiniSentinel programs; `sysctl -n kernel.bpf_stats_enabled` is verified `0` beforehand.

### 5. Safe VM Run Commands

```bash
# Verify bpf_stats_enabled is 0 before wall-clock benchmarking
sysctl -n kernel.bpf_stats_enabled
make all
sudo bash bench/run_cp6_bench.sh ./build/minisentinel
# Confirm zero residual audit rules
sudo auditctl -l | grep ms_cp6_bench || echo "Clean"
```

### 6. 2 Hard Veteran Questions (NO Answers, NO Hints)

1. **[Measurement Bias — Mytkowicz et al. & Kernel Instrumentation]:** Explain how environment-size / ASLR / page-coloring / non-interleaved block drift (Mytkowicz et al., *Producing Wrong Data Without Doing Anything Obviously Wrong!*) and an inadvertently enabled `sysctl kernel.bpf_stats_enabled=1` separately bias the `Baseline` vs. `MiniSentinel` percentage reported by `bench/run_cp6_bench.sh:82`, and derive why `tp_btf/sys_enter` incurs a non-zero tax even on syscalls (`read`, `getpid`, `clock_gettime`) that `auditctl -S execve` and `-S openat,openat2` skip inside `kernel/auditsc.c` via `TIF_SYSCALL_AUDIT` / bitmask filtering.
2. **[Ring-Buffer Queueing Math (`N_B`, `t*`)]:** Model `events` (`MS_RINGBUF_SIZE = 1,048,576` B, record slot = `368` B including the 8-byte `bpf_ringbuf_hdr`) as a finite-buffer queue fed by an open-loop burst of rate $\lambda$ events/s and drained by `main.c`'s consumer at maximum sustainable service rate $\mu$ events/s (with $\lambda > \mu$). Derive the exact burst capacity $N_B$ (maximum consecutive 360-byte records fitting in the 1 MiB ring before `bpf_ringbuf_reserve()` returns `NULL`), the exact drop-onset time $t^*$ as a function of $(N_B, \lambda, \mu)$, and the steady-state drop fraction $D / S$ for $t \gg t^*$, and explain why a closed-loop `stress-ng` benchmark cannot empirically identify $\lambda^*$ or $t^*$.

---

## File 2: `bench/cp6_lsm_enable_vm.md` (24 Lines, 1,116 Bytes)

### 1. Purpose & Roadmap Criterion Mapping

`bench/cp6_lsm_enable_vm.md` is the opt-in operator runbook for enabling the Linux `bpf` Security Module (`lsm=...,bpf`) on a disposable Ubuntu 24.04 VM and manually validating `SEC("lsm/file_open")` fail-open canary enforcement on `/tmp/minisentinel_test/lsm_blocked_file`. It maps to `SPEC.md §1.3` (isolated opt-in CP6 instructions so stock automated tests never touch GRUB or lock out SSH); as noted in Chapters 03 and 05, `lsm/file_open` itself is an optional enforcement extension outside the 4 locked observability hooks (`fork`/`exec`/`exit`/`openat`).

### 2. Line-by-Line Mechanics & Subtle Pitfalls

- **Lines 1–4 (Stock Ubuntu 24.04 Context):** States that stock `/sys/kernel/security/lsm` is `lockdown,capability,landlock,yama,apparmor`, causing MiniSentinel to disable `handle_file_open` autoload and run R1–R4 observability mode.
- **Lines 5–10 (GRUB Modification Procedure):** Backs up `/etc/default/grub` to `/etc/default/grub.bak`, instructs appending `lsm=lockdown,capability,landlock,yama,apparmor,bpf` to `GRUB_CMDLINE_LINUX_DEFAULT`, and runs `sudo update-grub && sudo reboot`.
  - **Ubuntu cloud-image pitfall:** Ubuntu 24.04 cloud/VM images frequently drop override snippets in `/etc/default/grub.d/50-cloudimg-settings.cfg` that replace `GRUB_CMDLINE_LINUX_DEFAULT` after `/etc/default/grub` is sourced, silently ignoring edits made only to `/etc/default/grub`!
- **Lines 12–24 (Manual Fail-Open Canary Test):** Creates `/tmp/minisentinel_test/lsm_blocked_file` and `/tmp/minisentinel_test/normal_file` *before* launching `sudo ./build/minisentinel --json --enforce` (critical because writing `lsm_blocked_file` *after* `--enforce` starts would itself be denied with `-EACCES`!), then reads both files from a second shell (`normal_file` succeeds; `lsm_blocked_file` fails with `-EACCES` and emits `LSM_CANARY_DENIED`).

### 3. Adversarial Audit (`[BUG FOUND]`)

- **`[BUG FOUND at bench/cp6_lsm_enable_vm.md:5–10]` (Missing Post-Reboot `/sys/kernel/security/lsm` Verification, `/etc/default/grub.d/` Override Warning, & GRUB Rollback Steps):**
  The guide omits verifying `cat /sys/kernel/security/lsm` contains `,bpf` after reboot, fails to warn that `/etc/default/grub.d/*.cfg` overrides `/etc/default/grub` on Ubuntu cloud VMs (and that omitting existing LSMs like `capability` or `apparmor` from `lsm=` breaks AppArmor confinement!), and provides no explicit rollback command (`sudo cp /etc/default/grub.bak /etc/default/grub && sudo update-grub && sudo reboot`).
- **`[BUG FOUND at bench/cp6_lsm_enable_vm.md:14–24]` (No Scripted Verification of `-EACCES` Return Code, Missing Teardown/Cleanup, & Undocumented Hardlink/Bind-Mount Bypass of `bpf_d_path()`):**
  The verification commands are manual, omit checking `cat`'s non-zero exit code and JSON alert payload, leave `/tmp/minisentinel_test/lsm_blocked_file` on disk after testing, and omit documenting that exact pathname matching via `bpf_d_path()` can be bypassed by opening a hardlink to the same inode (`ln /tmp/minisentinel_test/lsm_blocked_file /tmp/minisentinel_test/alias`) or via a private mount namespace / bind mount.

### 4. Expected VM Output & Pass/Fail Criteria

#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
# After reboot on disposable VM with lsm=...,bpf enabled:
$ cat /sys/kernel/security/lsm
lockdown,capability,landlock,yama,apparmor,bpf

# Shell 1:
$ sudo ./build/minisentinel --json --enforce
[INFO] MiniSentinel starting (pid=..., CapEff=0x000001ffffffffff [CAP_BPF=1 CAP_PERFMON=1 CAP_SYS_ADMIN=1], perf_event_paranoid=4)
[INFO] Enabling fail-open lsm/file_open canary enforcement: /tmp/minisentinel_test/lsm_blocked_file
[INFO] MiniSentinel active (probes: tp_btf/sched_process_exec, tp_btf/sched_process_exit, tp_btf/sys_enter, lsm/file_open)
{"rule":"LSM_CANARY_DENIED","ts_ns":...,"pid":...,"ppid":...,"uid":1000,"comm":"cat","parent_comm":"bash","path":"/tmp/minisentinel_test/lsm_blocked_file","detail":"lsm/file_open denied sentinel canary path=/tmp/minisentinel_test/lsm_blocked_file (-EACCES)"}

# Shell 2:
$ cat /tmp/minisentinel_test/normal_file
normal
$ cat /tmp/minisentinel_test/lsm_blocked_file
cat: /tmp/minisentinel_test/lsm_blocked_file: Permission denied
```
**Pass Criteria:** `/sys/kernel/security/lsm` lists `bpf`; `normal_file` prints `normal` (exit `0`); `lsm_blocked_file` fails with `Permission denied` (`-EACCES`, exit `1`); Shell 1 emits a valid `LSM_CANARY_DENIED` JSONL alert; SSH and system binaries remain completely unaffected.

### 5. Safe VM Run Commands

```bash
# Read-only pre-check (safe on any VM — makes zero GRUB changes)
cat /sys/kernel/security/lsm
grep -Hn "GRUB_CMDLINE_LINUX" /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null || true
```

### 6. 2 Hard Veteran Questions (NO Answers, NO Hints)

1. **[Kernel LSM Stacking & `bpf_d_path()` Namespace Limit]:** In Linux `v6.8` `security/security.c:security_file_open()` and `fs/d_path.c:d_path()`, trace what `bpf_d_path(&file->f_path, scratch->buf, 256)` writes into `scratch->buf` when a process inside an unprivileged user+mount namespace (`unshare -Ur -m`) bind-mounts `/tmp/minisentinel_test` onto `/mnt/x` and opens `/mnt/x/lsm_blocked_file`, or creates a hardlink `/tmp/minisentinel_test/alias` pointing to the same inode as `/tmp/minisentinel_test/lsm_blocked_file`—and explain why inode-based LSM enforcement (`struct bpf_inode_storage`) is architecturally required to prevent path-aliasing bypasses.
2. **[LSM Fail-Open vs. Fail-Closed Under Resource Exhaustion]:** Examine `bpf/minisentinel.bpf.c:162–196` together with `bench/cp6_lsm_enable_vm.md`. Under what exact kernel/runtime conditions (including `bpf_d_path()` returning `-ENAMETOOLONG` on a path `>= 256` bytes, `path_scratch` per-CPU preemption under `CONFIG_PREEMPT_DYNAMIC`, or ring-buffer saturation causing `reserve_event()` to return `NULL` at line 191) does `handle_file_open` fail open versus fail closed—and specifically, if the ring buffer is full (`reserve_event() == NULL`), does `handle_file_open` still return `-MS_EACCES` without emitting an `LSM_CANARY_DENIED` audit alert?
