# MiniSentinel Deep-Dive — Chapter 07: Test Suite (`tests/test_replay.c` & `tests/run_live_tests.sh`)

This chapter audits every file in `tests/` (`tests/test_replay.c` and `tests/run_live_tests.sh`) using the focused 6-part verification template, mapping actual repository tests to the locked MiniSentinel roadmap test matrix (`T1.1`–`T7.2`) and explicitly identifying every missing coverage area and test-harness flaw.

---

## File 1: `tests/test_replay.c` (267 Lines, 9,581 Bytes)

### 1. Purpose & Roadmap Criterion Mapping

`tests/test_replay.c` is the standalone, pure-userspace offline unit and synthetic event-replay harness compiled without ASan (`build/test_replay`, linked only against `src/proc_tree.c` and `src/rules.c` with no `libbpf` dependency) so it can execute under `valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1` (`make test-valgrind`) without encountering Valgrind's incompatibility with live `bpf(2)` syscalls or ASan's shadow-memory clash.

| Roadmap Test ID | Required Criterion | Actual Coverage in `tests/test_replay.c` | Status |
|---|---|---|---|
| `T1.1`–`T1.2` | ABI size/offset determinism & zero-padded composite keys | `test_abi_and_padding()` (L95–112) checks `ev._pad` and manual `memset` of `ms_proc_key` | **Partial** (compile-time `_Static_assert` does real work; test never validates `proc_tree`'s internal key construction) |
| `T2.1`–`T2.3` | Process lifecycle (`fork`, `exec`, non-leader `execve`/`old_pid`, last-thread `exit` via `signal->live == 0`) | `test_proc_tree_pid_reuse_and_cleanup()` (L114–135) tests synthetic `(tgid, start_tick)` upsert/find/remove & `/proc` seeding | **Missing** (`MS_EVENT_FORK`, non-leader `execve`, `pthread_exit` leader-before-worker, and `/proc` field 22 + `CLK_TCK` parity absent) |
| `T3.1`–`T3.3` | Orphan/double-fork creator vs. current parent, TTL exit retention, & PID-reuse collision resistance | `test_rule_r1_service_to_shell()` (L153–157) tests synthetic PID reuse after `send_exit` | **Missing** (double-fork reparenting, fast-parent-exit TTL grace window, and seeded tick-0 leak absent) |
| `T4.1` | R1 service-to-shell direct + multi-hop ancestry | `test_rule_r1_service_to_shell()` (L137–161) tests 1-hop (`nginx -> sh`), 3-hop (`sshd -> pyworker -> helper -> bash`), and non-shell negative (`nginx -> cat`) | **Covered** (synthetic only) |
| `T4.2` | R2 non-allowlisted shell creator **excluding R1** | `test_rule_r2_unallowed_shell_creator()` (L163–178) tests allowlisted (`tmux`, `bash`), non-shell (`ls`), and unallowed (`untrusted_app -> dash`) | **Defective** (never asserts R2 is excluded when R1 fires) |
| `T4.3` | R3 sliding-window spawn rate, cooldown, multi-UID isolation, & non-monotonic cross-CPU timestamps | `test_rule_r3_sliding_window()` (L180–210) tests `limit=3, window=2s`, UID isolation (`1000` vs `2000`), cooldown, expiry, & 1,050-event GC loop | **Partial** (strictly monotonic timestamps only; zero out-of-order/non-monotonic tests) |
| `T4.4` | R4 sensitive-prefix `openat`/`openat2` observation & boundary/normalization safety | `test_rule_r4_sensitive_openat()` (L212–228) tests public negative, `/etc/shadow`, `openat2` (`arg4=24`), `/root/.ssh/id_rsa` | **Partial** (no boundary false-positive, truncation, or `-EFAULT` flag tests) |
| `T5.1`–`T5.2` | Stream-order deterministic JSONL replay & arbitrary-byte RFC 8259 JSON escaping | `test_lsm_deny_and_json_output()` (L230–254) writes one alert (`comm="cat\"\\test"`) to `/dev/null` | **Missing** (no file-based JSONL replay determinism check; `/dev/null` discards output without parsing) |
| `T6.1`–`T6.2` | Per-CPU loss accounting (`sum(S_c) == sum(R_c) + sum(D_c)`), interior gaps vs. trailing loss | Not present | **Missing** |
| `T7.1`–`T7.2` | Valgrind zero-leak, zero-uninitialized-read, zero-FD-leak teardown | Exercised when run via `make test-valgrind` across all 7 functions | **Covered** |

### 2. Line-by-Line Mechanics & Subtle Pitfalls

- **Lines 1–28 (`struct test_ctx` & `capture_cb`):** Embeds `tree`, `cfg`, `eng`, a fixed 64-slot alert capture buffer `items[64]`, and `count` inside `struct test_ctx` (`~68 KiB` on the stack of each test function because `64 * 704 = 45,056 B` plus `cfg` `11,336 B` plus `eng` `11,432 B`!). `capture_cb()` stores copies into `items[t->count]` only while `t->count < 64`, while unconditionally incrementing `t->count++`.
- **Lines 30–58 (`test_ctx_init`, `test_ctx_destroy`, `count_rule`):** Zeroes `*t`, initializes `tree` and default `cfg` with `quiet = true`, `out = NULL`, custom `(limit_n, window_sec)`, and `alert_cb = capture_cb`. `count_rule()` counts matching `rule` entries across `0..min(t->count, 64) - 1`.
- **Lines 60–93 (`send_exec`, `send_exit`, `send_open`):** Synthetic `struct ms_event` builders using C11 designated initializers (zeroing omitted fields including `_pad[7]`) and `snprintf()` into `comm`, `parent_comm`, and `path`, dispatching directly to `ms_rules_handle_event()`. Note that `send_exec` always sets `tid = tgid` (never simulating non-leader `execve`), and `send_open` always sets `open_dfd = -100` (`AT_FDCWD`).
- **Lines 95–112 (`test_abi_and_padding`):** Zeroes `struct ms_event ev` and checks `ev._pad[0..6] == 0`; fills `k1` with `0xAA` and `k2` with `0x55`, then zeroes both with `memset(..., 0, sizeof(...))`, assigns identical `tgid = 1234` and `start_tick = 999999ULL`, and checks `memcmp(&k1, &k2, sizeof(k1)) == 0`.
- **Lines 114–135 (`test_proc_tree_pid_reuse_and_cleanup`):** Inserts two entries sharing `tgid = 4242` with distinct `start_tick` (`1000` vs. `2000`), verifies `size == 2` and distinct `comm` values, removes each independently until `size == 0`, then invokes live `ms_proc_tree_seed_from_proc(&tree)` against the host's `/proc`, asserts `seeded > 0`, and frees everything via `ms_proc_tree_destroy(&tree)`.
- **Lines 137–161 (`test_rule_r1_service_to_shell`):** Exercises: (1) 1-hop `nginx(100) -> sh(101)` (`R1 == 1`); (2) 3-hop `sshd(200) -> pyworker(201) -> helper(202) -> bash(203)` (`R1 == 2`); (3) negative non-shell `nginx(100) -> cat(105)`; (4) PID reuse where `nginx(300, tick=10)` exits, `benign_app(300, tick=99)` reuses PID `300` and spawns `sh(301)` (`R1` stays `2`).
- **Lines 163–178 (`test_rule_r2_unallowed_shell_creator`):** Exercises allowlisted `tmux -> bash` and `bash -> sh` (`R2 == 0`), non-shell `untrusted_app -> ls` (`R2 == 0`), and unallowed `untrusted_app -> dash` (`R2 == 1`).
- **Lines 180–210 (`test_rule_r3_sliding_window`):** Configures `limit_n = 3, window_sec = 2`:
  - L185–189: 3 execs for UID `1000` at `10.0..10.4s` and 2 execs for UID `2000` at `10.5..10.6s` (`R3 == 0`).
  - L191–193: 4th (`10.8s`) and 5th (`10.9s`) execs for UID `1000`: 4th exceeds limit `3` and alerts (`R3 == 1`); 5th is suppressed by cooldown.
  - L195–200: 3 execs at `15.0..15.2s` (previous window expired -> `R3` stays `1`), then 4th at `15.4s` alerts (`R3 == 2`).
  - L202–206: Loops `i = 0..1049` (1,050 exec+exit pairs across `500` UIDs `3000..3499`, spaced 1 second apart) to trigger the `(events_exec & 1023ULL) == 0` GC branch once (at `events_exec == 1024`), then destroys `t`.
- **Lines 212–228 (`test_rule_r4_sensitive_openat`):** Tests public file negative (`0`), `/etc/shadow` (`openat`, `arg4=0600`), `/tmp/minisentinel_test/secret/dummy_cred` (`openat2`, `arg4=24`), and `/root/.ssh/id_rsa`, asserting `R4 == 3` and verifying `t.items[1].detail` contains `"syscall=openat2"` and `"arg4=24"`.
- **Lines 230–267 (`test_lsm_deny_and_json_output` & `main`):** Opens `/dev/null`, enables `json_output = true`, dispatches one `MS_EVENT_LSM_DENY` with `comm = "cat\"\\test"` and `path = MS_LSM_CANARY_PATH`, asserts `LSM == 1` and `items[0].path` equality, destroys `t`, closes `/dev/null`, and runs all 7 tests sequentially in `main()`.

### 3. Adversarial Audit (`[BUG FOUND]`)

- **`[BUG FOUND at tests/test_replay.c:137–161]` (R1 Test Masks R1/R2 Double-Alert Violation):**
  When lines 143 (`nginx -> sh`) and 149 (`helper -> bash`) execute, `src/rules.c:369–370` fires **both** R1 and R2 (`alerts_r2 == 2` inside `test_rule_r1_service_to_shell`). Because lines 144, 150, and 157 assert only `count_rule(&t, MS_RULE_R1_SVC_SHELL)` and never assert `count_rule(&t, MS_RULE_R2_UNALLOWED) == 0`, the test suite fails to detect the locked R2-excludes-R1 violation.
- **`[BUG FOUND at tests/test_replay.c:230–254]` (`test_lsm_deny_and_json_output()` Discards Output to `/dev/null` Without Validating JSON Syntax or Non-UTF-8 Byte Escaping):**
  Line 233 routes JSON output to `/dev/null` and never inspects a single serialized byte (instead of writing to a `memstream` / `open_memstream()` buffer and validating escaping and RFC 8259 structure). Any syntax corruption in `emit_alert()` or raw `0x80..0xff` invalid UTF-8 output in `fprint_json_str()` passes undetected.
- **`[BUG FOUND at tests/test_replay.c:95–112]` (`test_abi_and_padding()` Tests Libc `memset()` Rather Than `proc_tree`'s Key-Padding Implementation):**
  Lines 104–110 poison and manually `memset` two local `struct ms_proc_key` variables inside the test itself without calling into `src/proc_tree.c`, giving zero verification that `ms_proc_tree_find()` / `upsert()` / `remove()` zero stack padding before `HASH_FIND`/`HASH_ADD`.
- **`[BUG FOUND at tests/test_replay.c:25, 53, 202–207]` (Silent 64-Item Capture Truncation & Unasserted R3 Periodic GC Reclaim):**
  `capture_cb()` drops alerts beyond index `63` silently while incrementing `t->count`, making `count_rule()` diverge from `t->eng.stats`. In `test_rule_r3_sliding_window()`, lines 202–208 run 1,050 events to hit the `& 1023` GC sweep but never assert `HASH_COUNT(t.eng.uid_windows) < 500` or `t.eng.stats.alerts_r3 == 2` before `test_ctx_destroy()`, so a completely broken GC sweep that leaked all 500 UID buckets until shutdown would still pass!
- **`[BUG FOUND at tests/test_replay.c:1–267]` (Uses `assert()` Compiling Away Under `-DNDEBUG` & Omits Non-Monotonic R3, Seeded Tick-0 Leak, & Reparenting Regressions):**
  Every invariant check relies on `<assert.h>` (disabled if built with `-DNDEBUG`), and the suite contains zero tests for non-monotonic cross-CPU R3 timestamps, seeded-process `execve()` tick-0 leakage, multi-line `/proc` `comm`, R4 path-boundary false positives, or `snprintf` truncation.

### 4. Expected VM Output & Pass/Fail Criteria

#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1 ./build/test_replay
==12345== Memcheck, a memory error detector
...
[PASS] test_abi_and_padding
[PASS] test_proc_tree_pid_reuse_and_cleanup (seeded=184)
[PASS] test_rule_r1_service_to_shell
[PASS] test_rule_r2_unallowed_shell_creator
[PASS] test_rule_r3_sliding_window
[PASS] test_rule_r4_sensitive_openat
[PASS] test_lsm_deny_and_json_output
=== ALL OFFLINE REPLAY UNIT TESTS PASSED ===
==12345==
==12345== FILE DESCRIPTORS: 3 open (3 std) at exit.
==12345== HEAP SUMMARY:
==12345==     in use at exit: 0 bytes in 0 blocks
==12345==   total heap usage: ... allocs, ... frees, ... bytes allocated
==12345== All heap blocks were freed -- no leaks are possible
==12345== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```
**Pass Criteria:** Exit status `0`; all 7 `[PASS]` lines printed; Valgrind reports `0 bytes in 0 blocks` in use at exit, `0 errors`, and only the 3 standard file descriptors (`0`, `1`, `2`) open at exit.

### 5. Safe VM Run Commands

```bash
# Unprivileged — never requires sudo
make test-valgrind
```

### 6. 2 Hard Veteran Questions (NO Answers, NO Hints)

1. **[Valgrind / Allocator / Compiler Trap]:** `Makefile` builds `build/test_replay` at `-O0` and runs it under Valgrind Memcheck (`--track-origins=yes`). Suppose a developer removes `memset(key, 0, sizeof(*key))` from `init_proc_key()` in `src/proc_tree.c` and leaves `key._pad` uninitialized on the stack while keeping `test_abi_and_padding()` unchanged. Explain why `test_abi_and_padding()` still prints `[PASS]`, trace the exact byte-level shadow-bit propagation (`V-bits`) inside Valgrind when `HASH_JEN()` mixes uninitialized `key._pad` bytes into `hashv` and branches on `bkt = hashv & (num_bkts - 1)`, and explain why Valgrind catches this whereas `-fsanitize=address` in `build/minisentinel-asan` does not.
2. **[Observability & Replay Semantics]:** In `tests/test_replay.c`, every `send_exec()` call advances `ts_ns` strictly monotonically. Construct the minimal sequence of 3 synthetic `MS_EVENT_EXEC` records with non-monotonic timestamps (modeling 2 CPUs racing across `BPF_MAP_TYPE_RINGBUF`) that passes through `check_r3_spawn_rate()` (`rate_limit_n = 2, rate_window_sec = 2`) and prove whether an offline replay engine that sorts a recorded JSONL event log by `ts_ns` before replay would produce different R1/R3 alert counts than consumption-order replay.

---

## File 2: `tests/run_live_tests.sh` (148 Lines, 5,229 Bytes)

### 1. Purpose & Roadmap Criterion Mapping

`tests/run_live_tests.sh` is the isolated live end-to-end integration test harness running `build/minisentinel-asan` (compiled with `-fsanitize=address,undefined` and executed with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1` and `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`) against the real Linux `6.8` kernel inside `/tmp/minisentinel_test/`.

| Roadmap Test ID | Required Criterion | Actual Coverage in `tests/run_live_tests.sh` | Status |
|---|---|---|---|
| `T1.3`–`T1.4` | Live BPF program verification, map creation, & least-privilege (`CAP_BPF`+`CAP_PERFMON` without `CAP_SYS_ADMIN`) | L104–106 verifies `bpftool prog list` & `bpftool map show`; L25 hard-requires `EUID == 0` | **Partial** (no non-root capability-only test) |
| `T2.1`–`T2.4` | Live `fork`/`exec`/`exit`, non-leader `execve` (`de_thread`), leader `pthread_exit` (`signal->live == 0`), & `/proc` bootstrap | L109–111 exercises `fork` + `execv` + `waitpid` only | **Missing** (no pthreads, no non-leader `execve`, no pre-attach service bootstrap) |
| `T3.1`–`T3.3` | Live PID-reuse under lowered `kernel.pid_max` (with `trap` restore) & double-fork orphan reparenting | Not present | **Missing** |
| `T4.1`–`T4.4` | Live R1–R4 triggers & `x86_64` `r10` arg-4 verification for `openat` (`mode`) and `openat2` (`sizeof(open_how)`) | L109–112 + L131–147 assert live JSON alerts for R1, R2, R3, R4 `openat` (`arg4=384 = 0600`), R4 `openat2` (`arg4=24`) | **Covered** (with pre-DAC `root` caveat audited below) |
| `T6.1`–`T6.3` | Live ring-buffer drop accounting (`sum(S_c) == sum(R_c) + sum(D_c)`), burst stress, & zero lingering BPF links/FDs | L125–128 checks `bpftool prog list` only; never verifies `ringbuf_drops=0` or `bpftool link list` | **Partial** |
| `T7.1`–`T7.2` | Live ASan/UBSan/LSan zero-error execution & clean `SIGTERM` teardown | L91–94, L116–124 verifies zero sanitizer errors on `stderr` | **Covered** |

### 2. Line-by-Line Mechanics & Subtle Pitfalls

- **Lines 1–29 (Strict Mode, Constants, `trap cleanup EXIT`, Root Check):** Enables `set -euo pipefail`. `cleanup()` preserves `$?`, sends `SIGTERM` + `wait` if `DAEMON_PID` is still alive, deletes `/tmp/minisentinel_test`, and exits with the original status code. Line 25 enforces `EUID == 0`; lines 28–29 wipe and recreate `/tmp/minisentinel_test/secret`.
- **Lines 31–88 (On-the-Fly Isolated C Trigger Binaries):**
  - `spawn_sh.c` (L32–45): Calls `fork()`, child calls `execv("/bin/sh", {"/bin/sh", "-c", "true", NULL})`, parent `waitpid()`s. Compiled to `ms_mid_worker` and copied to `ms_untrusted` so the kernel assigns distinct 15-byte `task->comm` names (`"ms_mid_worker"` and `"ms_untrusted"`).
  - `ms_test_svc.c` (L47–61): Forks and `execv()`s `argv[1]` (`ms_mid_worker`), creating a live 2-hop service-to-shell chain: `ms_test_svc -> ms_mid_worker -> /bin/sh`. Notice `waitpid()` keeps `ms_test_svc` and `ms_mid_worker` alive until `/bin/sh` exits, deliberately avoiding the fast-parent-exit race!
  - `ms_open_probe.c` (L63–81): Invokes raw `syscall(SYS_openat, AT_FDCWD, ".../nonexistent_cred", O_RDONLY, 0600)` (verifying `r10 = 0600 = 384` even when `openat` returns `-ENOENT`!) and raw `syscall(SYS_openat2, AT_FDCWD, ".../dummy_cred", &how, sizeof(how))` (verifying `r10 = sizeof(struct open_how) = 24`). Lines 87–88 create `dummy_cred` with `chmod 000`.
- **Lines 90–106 (Daemon Launch, Readiness Poll & Live `bpftool` Check):** Launches `build/minisentinel-asan` with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`, `--json`, `--output`, `--ready-file`, `--service ms_test_svc`, `--rate-limit 8`, `--window-sec 5`. Polls `[[ -f "${READY_FILE}" ]]` up to 50 times (`5 s` max) while checking `kill -0 "${DAEMON_PID}"`. Verifies loaded BPF programs and maps via `bpftool`.
- **Lines 108–128 (Live Triggers, Hardcoded `sleep 0.5`, `SIGTERM` Shutdown & Leak Checks):** Executes R1 (`ms_test_svc ms_mid_worker`), R2 (`ms_untrusted`), R3 (`14` x `/bin/true`, exceeding `--rate-limit 8`), and R4 (`ms_open_probe`), sleeps `0.5 s` (L113), sends `SIGTERM`, waits for exit, prints `STDERR_LOG`, greps `STDERR_LOG` for ASan/LSan/UBSan error strings, and greps `bpftool prog list` for lingering programs.
- **Lines 130–148 (Embedded Python JSONL Assertion Block):** Parses every non-empty line in `ALERT_LOG` with `json.loads()`, filters matches for R1 (`ms_test_svc` in `detail`), R2 (`parent_comm == "ms_untrusted"`), R3, R4 `openat` (`nonexistent_cred`, `syscall=openat `, `arg4=384`), and R4 `openat2` (`dummy_cred`, `syscall=openat2 `, `arg4=24`), and asserts all 5 lists are non-empty.

### 3. Adversarial Audit (`[BUG FOUND]`)

- **`[BUG FOUND at tests/run_live_tests.sh:87–88, 112]` (Pre-DAC `chmod 000` Test Executes as `root` With `CAP_DAC_OVERRIDE` — Never Tests `-EACCES`):**
  Lines 87–88 create `dummy_cred` with mode `000` intending to verify pre-DAC capture of a permission-denied `openat2()`, but because line 25 requires `EUID == 0` and line 112 invokes `ms_open_probe` directly as `root`, Linux grants `CAP_DAC_OVERRIDE` and `SYS_openat2` **succeeds** (`fd2 >= 0`). Only `nonexistent_cred` (`-ENOENT`) fails. Dropping privileges via `setpriv --reuid=65534 --regid=65534 --clear-groups` is required to truly verify pre-DAC `-EACCES` observation.
- **`[BUG FOUND at tests/run_live_tests.sh:97–102, 113]` (Flaky `sleep 0.5` Drain Window & Non-Atomic `READY_FILE` Poll):**
  Line 98 checks file existence `[[ -f "${READY_FILE}" ]]` (racing `main.c`'s non-atomic `fopen("w")`), and line 113 relies on an arbitrary `sleep 0.5` before `kill -TERM` to allow ringbuf consumption—flaky under CPU load or ASan instrumentation overhead, especially because `main.c` drops trailing ringbuf events during shutdown.
- **`[BUG FOUND at tests/run_live_tests.sh:115–120]` (`set -e` Aborts on Non-Zero `wait "${DAEMON_PID}"` Before Printing Sanitizer Diagnostics):**
  Under `set -e` (L4), if `build/minisentinel-asan` terminates non-zero due to an ASan/UBSan/LSan violation (`halt_on_error=1`), line 117 (`wait "${DAEMON_PID}"`) exits immediately and jumps to `cleanup()` (`rm -rf "${TEST_ROOT}"`), **destroying `STDERR_LOG` before line 119 (`cat "${STDERR_LOG}"`) ever displays the sanitizer stack trace!**
- **`[BUG FOUND at tests/run_live_tests.sh:125–128]` (Incomplete Post-Shutdown Resource Check & Global `bpftool` False Failure):**
  Line 125 only checks `bpftool prog list` (omitting `bpftool link list` and `bpftool map show`) and matches host-wide truncated names (`handle_sched_pr`) rather than specific IDs recorded at step 3, risking false failures if another instance exists or missing leaked maps/links.
- **`[BUG FOUND at tests/run_live_tests.sh:137–146]` (Loose Assertions Hide R1/R2 Double-Alert, Never Verify `ringbuf_drops=0`, & Lack Negative Controls):**
  Line 146 asserts only that each alert list is non-empty. It never checks that `ms_test_svc -> ms_mid_worker -> /bin/sh` did NOT fire an unintended R2 alert (it actually fires both R1 and R2!), never asserts `ringbuf_drops=0` in `STDERR_LOG`, and runs zero live false-positive negative controls (such as an allowlisted shell or non-sensitive `openat`). Furthermore, lines 20 and 28 use a fixed `/tmp/minisentinel_test` path without `mktemp -d`, wiping any pre-existing canary files.

### 4. Expected VM Output & Pass/Fail Criteria

#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
=== [1/6] Building isolated helper binaries inside /tmp/minisentinel_test ===
=== [2/6] Starting MiniSentinel (./build/minisentinel-asan) ===
=== [3/6] Verifying live BPF programs & maps via bpftool ===
42: tracing  name handle_sched_pr  tag ...  gpl
43: tracing  name handle_sched_pr  tag ...  gpl
44: tracing  name handle_sys_ente  tag ...  gpl
17: ringbuf  name events  flags 0x0
18: percpu_array  name drop_cnt  flags 0x0
19: array  name cfg_map  flags 0x0
=== [4/6] Triggering safe R1-R4 test scenarios inside /tmp/minisentinel_test ===
=== [5/6] Stopping MiniSentinel cleanly via SIGTERM ===
[INFO] MiniSentinel starting (pid=..., CapEff=0x000001ffffffffff [CAP_BPF=1 CAP_PERFMON=1 CAP_SYS_ADMIN=1], perf_event_paranoid=4)
[INFO] Seeded ... existing processes from /proc
[INFO] 'bpf' LSM is absent from /sys/kernel/security/lsm (lockdown,capability,landlock,yama,apparmor); skipping lsm/file_open and running full observability mode (R1-R4).
[INFO] MiniSentinel active (probes: tp_btf/sched_process_exec, tp_btf/sched_process_exit, tp_btf/sys_enter)
[SUMMARY] events=... (exec=... exit=... openat=... lsm_deny=0) alerts=(R1=1 R2=2 R3=1 R4=2 LSM=0) ringbuf_drops=0 tracked_procs=...
=== [6/6] Asserting R1-R4 structured JSON alerts ===
Matched alerts: R1=1 R2=1 R3=1 R4(openat)=1 R4(openat2)=1
=== ALL LIVE E2E TESTS (R1-R4 + ASAN/UBSAN + CLEAN TEARDOWN) PASSED ===
```
*(Notice the `[SUMMARY]` line above reveals `R2=2` even though Python filtered `R2=1` for `ms_untrusted`—the second R2 alert came from `ms_mid_worker` during the R1 trigger!)*
**Pass Criteria:** Exit status `0`; all 5 matched alert counts `>= 1`; zero ASan/LSan/UBSan diagnostics; zero lingering BPF programs in `bpftool prog list`; `ringbuf_drops=0` observed in `[SUMMARY]`.

### 5. Safe VM Run Commands

```bash
make asan
sudo bash tests/run_live_tests.sh ./build/minisentinel-asan
```

### 6. 2 Hard Veteran Questions (NO Answers, NO Hints)

1. **[Live Race Condition & Process Tree Timing]:** In `tests/run_live_tests.sh:35–43`, `ms_mid_worker` calls `waitpid(pid, NULL, 0)` after `fork()`. Suppose `ms_mid_worker` were modified to skip `waitpid()` and call `_exit(0)` immediately after `fork()` while the child invokes `execv("/bin/sh", ...)`. Trace the exact race between `sched_process_exit(ms_mid_worker)` and `sched_process_exec(/bin/sh)` across two CPUs on Linux `6.8`, and determine which two independent defects in `bpf/minisentinel.bpf.c`, `src/proc_tree.c`, and `src/rules.c` determine whether the `R1_SERVICE_TO_SHELL` assertion on line 146 passes or flakes.
2. **[Kernel `pid_max` Stress & Cleanup Safety]:** Suppose you extend `tests/run_live_tests.sh` with a live PID-reuse test (`T3.x`) that temporarily lowers `/proc/sys/kernel/pid_max` to `1024` (after saving the original value), rapidly spawns processes to force PID wrap-around, and verifies `(tgid, start_tick)` disambiguation. Why can `sysctl -w kernel.pid_max=1024` fail with `-EINVAL` on a host with `N` online CPUs (`kernel/pid.c:pid_max_min` and `RESERVED_PIDS`), what catastrophic failure mode occurs on the host if the script is killed with `SIGKILL` before its `EXIT` trap restores `pid_max`, and how does a dedicated PID namespace (`unshare --pid --fork --mount-proc`) change that safety profile?
