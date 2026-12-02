[MINISENTINEL — FULL-PROJECT BUILD, SAFETY AUDIT, TEST SUITE & VERIFICATION PROMPT (CP0–CP6)]

You are a Principal Linux Systems & eBPF Security Engineer. Your task is to design, implement, harden, test, and verify the complete **MiniSentinel** project (C + libbpf + CO-RE eBPF host security monitor and optional LSM enforcer) covering all milestones from CP0 through CP6, with zero stubs, zero TODO placeholders, and full proof of execution.

=====================================================================
1. TARGET ENVIRONMENT & LOCKED ARCHITECTURAL INVARIANTS
=====================================================================
- OS / Arch / Kernel: Ubuntu 24.04 LTS (`x86_64`), Linux `6.8.0-149-generic`
- Toolchain: `clang 18.1.3`, `gcc`, `bpftool v7.4.0`, `libbpf 1.4`, `pkgconf`, `uthash` (`/usr/include/uthash.h`), `valgrind`, `python3 3.12`, `hyperfine`, `stress-ng`, `auditctl`
- BTF: `/sys/kernel/btf/vmlinux` available (CO-RE enabled; generate `bpf/vmlinux.h` via `bpftool btf dump`)
- BPF Build Target: `-target bpf -O2 -g -D__TARGET_ARCH_x86`
- Kernel Security State:
  - `/sys/kernel/security/lsm` = `lockdown,capability,landlock,yama,apparmor` (`bpf` LSM is absent by default).
  - `kernel.perf_event_paranoid` = `4`.
- Project Root: `~/minisentinel/` with clean layout:
  `include/`, `bpf/`, `src/`, `tests/`, `bench/`, `Makefile`, `README.md`

Non-Negotiable Technical Invariants (Must Be Enforced in Code):
1. ABI Determinism & Padding Hygiene:
   - Order fields in shared `include/common.h` (`struct event`) from largest alignment to smallest, add explicit `_pad` fields, and enforce `_Static_assert(sizeof(struct event) == EXPECTED, ...)` and `_Static_assert(offsetof(...) == ..., ...)`.
   - Zero all composite `uthash` lookup keys (`(tgid, start_tick)`) with `memset(&key, 0, sizeof(key))` before populating fields so hidden padding bytes never corrupt hashes or equality checks.
2. x86_64 Syscall ABI Correctness:
   - Extract syscall arguments strictly via `PT_REGS_PARM*_CORE_SYSCALL` (never raw `PT_REGS_PARM4`, avoiding the x86_64 `r10` vs `rcx` arg-4 register bug).
3. Hook Ordering & Kernel 6.8 Compatibility:
   - Use tracepoint `sys_enter` hooks for pre-DAC reconnaissance telemetry (such as R4 `openat` sensitive-prefix observation) and `lsm/file_open` for post-DAC enforcement.
   - Because Linux 6.8 predates Linux 6.10's `bpf_path_d_path()` kfunc, implement LSM path resolution using legacy `bpf_d_path()` with a per-CPU scratch `BPF_MAP_TYPE_PERCPU_ARRAY` buffer (never overflowing the 512-byte BPF stack).
   - Detect at startup whether `bpf` is listed in `/sys/kernel/security/lsm`. If absent, gracefully skip attaching `lsm/*` programs, log a clear notice, and run full observability mode (R1–R4) cleanly without crashing. Provide an isolated, opt-in CP6 script/instructions for enabling `lsm=...,bpf` on a disposable VM.
4. Least-Privilege Capability Separation:
   - Separate observability capabilities (`CAP_BPF` + `CAP_PERFMON`, with explicit handling/documentation for `perf_event_paranoid=4` across `tp` vs `tp_btf`) from enforcement capabilities (`CAP_SYS_ADMIN` required for BPF LSM attachment).
   - Never require running the offline unit/replay tests as root.
5. Memory-Safety Tooling Separation (ASan vs Valgrind):
   - Build a live-daemon debug target with `-fsanitize=address,undefined` (`make test-asan`).
   - Build a separate, non-ASan userspace-only unit & event-replay harness (`make test-valgrind`) executed under `valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1` (avoiding ASan/Valgrind conflict and Valgrind's incompatibility with live `bpf()` syscalls and ring-buffer `mmap`).
6. Zero-Copy Telemetry:
   - Use `BPF_MAP_TYPE_RINGBUF` (1 MiB default) for kernel-to-userspace event delivery, tracking ring-buffer drops cleanly via an atomic per-CPU counter map.

=====================================================================
2. LOCKED DETECTION RULESET (R1–R4)
=====================================================================
Implement all four baseline detection rules in the userspace engine with structured JSON/text alerting and deterministic unit + live tests:
- **R1 (Service-to-Shell Chain):** Detect when a tracked service ancestor (e.g., `nginx`, `sshd`, `cron`, or a configurable test parent service) spawns a shell (`sh`, `bash`, `dash`) directly or across process-tree generations tracked via `(tgid, start_tick)` in `uthash`.
- **R2 (Non-Allowlisted Shell Creator):** Alert when any process outside an explicit allowlist executes a shell binary.
- **R3 (Sliding-Window Spawn Rate):** Alert when a process/UID exceeds N `execve` spawns within a configurable sliding window T seconds (prune expired timestamps cleanly without memory leaks).
- **R4 (`openat` Sensitive-Prefix Observation):** Observe pre-DAC `openat`/`openat2` attempts targeting sensitive prefixes (e.g., `/etc/shadow`, `/etc/sudoers`, `/root/.ssh`, plus a safe test prefix `/tmp/minisentinel_test/secret/` so automated tests never touch real system credentials).

=====================================================================
3. STRICT SAFETY GUARDRAILS (MUST VERIFY BEFORE RUNNING ANYTHING)
=====================================================================
1. **Non-Destructive Testing Only:** All test triggers must operate exclusively inside `/tmp/minisentinel_test/` and never modify `/etc/shadow`, SSH keys, system services, or host firewall/GRUB config automatically.
2. **Fail-Open Enforcement Design:** Any optional BPF LSM enforcement program (`lsm/file_open`) must ONLY block a dedicated sentinel canary path (`/tmp/minisentinel_test/lsm_blocked_file`), never system binaries, `/etc`, or `/home`, so it is impossible to lock out the VM or break SSH.
3. **Clean Teardown:** Handle `SIGINT` and `SIGTERM` cleanly so `libbpf` detaches all BPF links, destroys the ring buffer, frees the entire `uthash` process table, and closes every file descriptor before exit.
4. **Verifier & Resource Safety:** Use bounded loops (`#pragma unroll` or `bpf_loop`), strict bounds checks on all ringbuf/map accesses, zero uninitialized stack variables, and compile with `-Wall -Wextra -Werror`.

=====================================================================
4. DELIVERABLES REQUIRED
=====================================================================
Deliver the following in complete, copy-paste-ready form:

### Part A — Complete Source Code & Build System
Generate every file with full implementation (no placeholders):
1. `Makefile` (targets: `all`, `vmlinux`, `asan`, `valgrind-harness`, `test-unit`, `test-valgrind`, `test-live`, `bench`, `clean`)
2. `include/common.h` (shared event ABI, enums, `_Static_assert` checks)
3. `bpf/minisentinel.bpf.c` (CO-RE eBPF programs: process `exec`/`exit` tracepoints, `openat`/`openat2` `sys_enter` with `PT_REGS_PARM*_CORE_SYSCALL`, ringbuf submission, drop counters, and kernel-6.8-safe `lsm/file_open` using `bpf_d_path()` + per-CPU scratch map)
4. `src/proc_tree.h` & `src/proc_tree.c` (`uthash`-backed process tree keyed on zeroed `(tgid, start_tick)` with leak-free cleanup)
5. `src/rules.h` & `src/rules.c` (R1–R4 rule engine + sliding window + allowlist + structured alert output)
6. `src/main.c` (`libbpf` skeleton loader, capability/LSM runtime check, ringbuf consumer loop, signal handling, clean shutdown)
7. `tests/test_replay.c` (offline userspace unit & synthetic event replay suite covering ABI padding, `uthash` key integrity, R1–R4 true positives and false-positive resistance, and full teardown for Valgrind)
8. `tests/run_live_tests.sh` (safe live end-to-end test runner inside `/tmp/minisentinel_test/` that starts MiniSentinel, triggers R1–R4 safely, verifies expected alerts, checks zero leaked links/FDs, and cleanly stops the daemon)
9. `bench/run_cp6_bench.sh` (CP6 benchmark comparing baseline vs MiniSentinel vs `auditctl` using `hyperfine` + `stress-ng`, capturing `VmRSS` from `/proc/<pid>/status` and kernel map memory from `bpftool map show`)

### Part B — Execution, Safety Verification & Expected Outputs
Provide exact commands to:
1. Build everything cleanly with `-Wall -Wextra -Werror`.
2. Run `make test-valgrind` and confirm **0 errors, 0 leaks, 0 unclosed FDs**.
3. Run `make asan` + `tests/run_live_tests.sh` and confirm **0 ASan/UBSan violations** and **100% pass across R1–R4**.
4. Verify BPF verifier acceptance and active maps/links via `bpftool prog list` and `bpftool map show`.
5. Run `bench/run_cp6_bench.sh` and inspect CPU overhead, `VmRSS`, event drop count, and comparison against `auditctl`.
6. Explain the exact safety checks proving the daemon cannot hang the kernel, leak memory, corrupt the process table, or lock out the VM.

### Part C — Technical Proof: Why Each Operation Succeeded & Project Aim Verification
Finish with a clear, first-principles engineering walkthrough covering:
1. **Why every stage succeeded:**
   - Why the eBPF verifier accepted the bytecode (bounds checks, stack size under 512 B, CO-RE relocations via BTF, kernel 6.8 helper compatibility).
   - Why kernel-to-userspace delivery stayed zero-copy and deterministic (ringbuf double-mapping, `_Static_assert` ABI parity, zeroed `uthash` padding).
   - Why VFS hook ordering (`sys_enter` vs `lsm/file_open`) and capability separation worked cleanly under Ubuntu 24.04's `perf_event_paranoid=4` and stock LSM list.
   - Why ASan/UBSan + Valgrind together closed both memory-corruption and uninitialized-read/leak blind spots.
2. **Checkpoint-by-Checkpoint Aim Verification Matrix (CP0 to CP6):**
   - Map each checkpoint's engineering goal to the exact source file, test command, observed pass criterion, and proof that the overall **MiniSentinel** project aim (a safe, low-overhead, memory-clean, CO-RE eBPF host intrusion monitor and optional LSM enforcer) has been achieved.

=====================================================================
5. OUTPUT PACING RULE (FOR CHAT ENVIRONMENTS)
=====================================================================
If you are running in a standard chat window with output-length limits, do NOT truncate or summarise code. Instead, deliver the project in 3 complete, unbroken batches:
- **Batch 1:** `Makefile`, `include/common.h`, `bpf/minisentinel.bpf.c`
- **Batch 2:** `src/proc_tree.*`, `src/rules.*`, `src/main.c`
- **Batch 3:** `tests/test_replay.c`, `tests/run_live_tests.sh`, `bench/run_cp6_bench.sh`, plus **Part B (Run & Safety Audit)** and **Part C (Why It Succeeded & Project Aim Proof)**.
Pause briefly after each batch and wait for me to say "continue" before outputting the next batch. If you are running as an IDE/CLI agent with direct filesystem access, create all files, run all builds/tests/benchmarks directly on the VM, fix any compiler/verifier issue you encounter, and report the live results with Parts B and C.
