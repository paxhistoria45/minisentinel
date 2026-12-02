# MiniSentinel Deep-Dive — Chapter 00: Architecture, Build Pipeline & Repository Inventory

## 1. Repository File Inventory

The table below catalogs every tracked source file, header, build definition, test harness, benchmark runner, and documentation artifact in `/home/ubuntu/minisentinel` on the target Ubuntu 24.04 (`x86_64`, Linux `6.8`) environment.

| Relative Path | Size (Bytes) | Lines (`wc -l`) | Subsystem Role | Deep-Dive Batch |
|---|---:|---:|---|---|
| `Makefile` | 2,322 | 68 | CO-RE BTF dump, Clang BPF object compilation, `bpftool` skeleton generation, GCC daemon/ASan/Valgrind builds, and test/benchmark targets | Batch 1 (`01_makefile.md`) |
| `include/common.h` | 3,463 | 100 | Shared kernel/userspace wire ABI (`struct ms_event`, `struct ms_config`, `struct ms_proc_key`), syscall constants, and compile-time `_Static_assert` offset/size guards | Batch 1 (`02_common_h.md`) |
| `bpf/minisentinel.bpf.c` | 5,359 | 196 | Kernel CO-RE eBPF programs (`tp_btf/sched_process_exec`, `tp_btf/sched_process_exit`, `tp_btf/sys_enter`, `lsm/file_open`) and BPF map definitions (`events`, `drop_cnt`, `cfg_map`, `path_scratch`) | Batch 1 (`03_minisentinel_bpf_c.md`) |
| `bpf/vmlinux.h` | 3,158,837 | 139,343 | Auto-generated kernel BTF C type header dumped from `/sys/kernel/btf/vmlinux` via `bpftool btf dump` | Batch 1 (referenced in `01` & `03`) |
| `src/proc_tree.h` | 1,518 | 48 | Userspace `uthash` process lineage table interface keyed on 16-byte composite `(start_tick, tgid, _pad)` | Batch 2 |
| `src/proc_tree.c` | 4,741 | 167 | Userspace `uthash` insert/lookup/delete implementation, zeroed composite key construction, `/proc` startup seeding, and tick-0 parent fallback | Batch 2 |
| `src/rules.h` | 2,836 | 99 | Userspace R1–R4 detection engine structures (`struct ms_alert`, `struct ms_rule_config`, `struct ms_uid_window`, `struct ms_rule_engine`) | Batch 2 |
| `src/rules.c` | 13,196 | 392 | Userspace evaluation of R1 (service-to-shell chain), R2 (unallowed shell creator), R3 (per-UID sliding-window spawn rate), R4 (sensitive-prefix `openat`/`openat2`), and JSON/text alert formatting | Batch 2 |
| `src/main.c` | 10,405 | 316 | Userspace daemon entrypoint: CLI parser, `/proc/self/status` capability decoding, `/sys/kernel/security/lsm` inspection, `libbpf` skeleton lifecycle, `ring_buffer__poll()` loop, and signal teardown | Batch 3 |
| `tests/test_replay.c` | 9,581 | 267 | Pure-userspace offline unit and synthetic event-replay test harness executed under Valgrind | Batch 3 |
| `tests/run_live_tests.sh` | 5,229 | 148 | Isolated live end-to-end test runner operating in `/tmp/minisentinel_test/` against `build/minisentinel-asan` | Batch 4 |
| `bench/run_cp6_bench.sh` | 3,344 | 85 | `hyperfine` + `stress-ng` overhead benchmark comparing baseline, MiniSentinel, and `auditctl` | Batch 4 |
| `bench/cp6_lsm_enable_vm.md` | 1,116 | 24 | Opt-in guide for enabling `lsm=...,bpf` on a disposable Ubuntu 24.04 VM | Batch 4 |
| `README.md` | 2,981 | 62 | Project overview, capability matrix, and build/test commands | Batch 4 |
| `SPEC.md` | 10,909 | 97 | Project specification and architectural requirements | Reference |

---

## 2. End-to-End Kernel -> Ring Buffer -> Userspace Dataflow Architecture

The diagram below traces a kernel event from hardware/syscall entry in ring 0 through the eBPF execution environment, the lock-free `BPF_MAP_TYPE_RINGBUF` shared memory pages, and the ring 3 userspace consumer loop in `minisentinel`. Both the **actual code paths present in `bpf/minisentinel.bpf.c`** and the **divergences from the locked reference invariants** are annotated directly on the diagram.

```text
====================================================================================================
                        RING 0: LINUX KERNEL v6.8 (x86_64)
====================================================================================================

 [User Thread invokes syscall: execve / exit_group / openat / openat2]
        |
        v
 entry_SYSCALL_64 (arch/x86/entry/entry_64.S)
   Saves user registers into kernel stack struct pt_regs
   (rax = syscall_nr, rdi = arg1, rsi = arg2, rdx = arg3, r10 = arg4, r8 = arg5, r9 = arg6)
        |
        +-----------------------------------+-----------------------------------+
        |                                   |                                   |
        v                                   v                                   v
  do_syscall_64()                     fs/exec.c                           kernel/exit.c
  syscall_trace_enter()               bprm_execve() -> exec_binprm()      do_exit()
  trace_sys_enter(regs, id)           trace_sched_process_exec(           trace_sched_process_exit(tsk)
        |                               current, old_pid, bprm)                 |
        |                                   |                                   |
        v                                   v                                   v
 +------------------------------+   +-------------------------------+   +-------------------------------+
 | SEC("tp_btf/sys_enter")      |   | SEC("tp_btf/sched_process_    |   | SEC("tp_btf/sched_process_    |
 | handle_sys_enter(regs, id)   |   |      exec")                   |   |      exit")                   |
 |                              |   | handle_sched_process_exec(    |   | handle_sched_process_exit(p)  |
 | 1. Filter id == 257 (openat) |   |   p, old_pid, bprm)           |   |                               |
 |    or id == 437 (openat2)    |   |                               |   | 1. Check p->tgid == p->pid    |
 |    [AUDIT NOTE: fires on ALL |   | 1. (void)old_pid;             |   |    [AUDIT NOTE: misses        |
 |     syscalls instead of      |   |    [AUDIT NOTE: discards      |   |     p->signal->live == 0      |
 |     tp/syscalls/             |   |     pre-de_thread() PID]      |   |     last-thread exit check]   |
 |     sys_enter_openat]        |   | 2. reserve_event(EXEC, p)     |   | 2. reserve_event(EXIT, p)     |
 | 2. Lookup cfg_map[0]:        |   | 3. Read bprm->filename via    |   | 3. bpf_ringbuf_submit(e, 0)   |
 |    skip if self_tgid == tgid |   |    bpf_probe_read_kernel_str  |   +-------------------------------+
 |    [AUDIT NOTE: runtime map  |   | 4. bpf_ringbuf_submit(e, 0)   |
 |     lookup instead of        |   +-------------------------------+
 |     .rodata monitor_tgid]    |
 | 3. reserve_event(OPENAT, cur)|   +-------------------------------+   +-------------------------------+
 | 4. Read dfd/flags/arg4 via   |   | MISSING HOOK (AUDIT FINDING): |   | EXTRA HOOK (AUDIT FINDING):   |
 |    PT_REGS_PARM*_CORE_SYSCALL|   | sched_process_fork            |   | SEC("lsm/file_open")          |
 | 5. bpf_probe_read_user_str   |   | Forked children that do not   |   | handle_file_open(file)        |
 |    -> discard on <= 0        |   | call execve() are not         |   | Uses bpf_d_path() + per-CPU   |
 |    [AUDIT NOTE: silent drop  |   | inserted into proc_tree.      |   | path_scratch[0] to block      |
 |     on -EFAULT, no           |   +-------------------------------+   | MS_LSM_CANARY_PATH (-EACCES). |
 |     PATH_TRUNCATED flag]     |                                       +-------------------------------+
 | 6. bpf_ringbuf_submit(e, 0)  |
 +--------------+---------------+
                |
                +---------------------------+---------------------------+
                                            |
                                            v
                   +-------------------------------------------------+
                   | reserve_event(type, task)                       |
                   |                                                 |
                   |  bpf_ringbuf_reserve(&events, 360, 0)           |
                   |     |                                           |
                   |     +-- if NULL:                                |
                   |     |     cnt = bpf_map_lookup_elem(&drop_cnt,0)|
                   |     |     __sync_fetch_and_add(cnt, 1)          |
                   |     |     [AUDIT NOTE: no pre-reserve cpu_seq   |
                   |     |      increment; S_c = R_c + D_c broken]   |
                   |     |                                           |
                   |     +-- if non-NULL:                            |
                   |           Zero first 104 B (up to path[0])      |
                   |           e->ts_ns = bpf_ktime_get_ns()         |
                   |           Read tgid, tid, uid, gid,             |
                   |           start_boottime, comm, and             |
                   |           real_parent->{tgid,start_boottime,comm}|
                   +------------------------+------------------------+
                                            |
                                            v
====================================================================================================
              SHARED KERNEL/USERSPACE MEMORY: BPF_MAP_TYPE_RINGBUF (1 MiB)
====================================================================================================
  +----------------------------------------------------------------------------------------------+
  | Consumer Page (R/W mmap) | Producer Page (R/O mmap) | Data Pages (2 x 1 MiB virtual alias)   |
  |   unsigned long cons_pos |   unsigned long prod_pos |   [8-byte hdr][360-byte struct ms_event]|
  +----------------------------------------------------------------------------------------------+
  * Ordering property: Slots are allocated in bpf_ringbuf_reserve() order (atomic xadd on prod_pos),
    NOT bpf_ringbuf_submit() order. Cross-CPU e->ts_ns timestamps can arrive out-of-order.
                                            |
                                            | epoll_wait() wakeup on ringbuf FD
                                            v
====================================================================================================
                        RING 3: USERSPACE DAEMON (build/minisentinel)
====================================================================================================
  main() -> ring_buffer__poll(rb, 100 ms)
               |
               v
        on_ringbuf_event(ctx, data, data_sz)
               |
               v
        ms_rules_handle_event(&engine, (const struct ms_event *)data)
               |
               +---> MS_EVENT_EXEC:
               |       1. ms_proc_tree_upsert(&tree, tgid, start_tick, ppid, parent_start_tick, ...)
               |          (16-byte memset-zeroed struct ms_proc_key in uthash)
               |       2. If shell binary:
               |            - check_r1_service_to_shell() [walks proc_tree up to 64 hops]
               |            - check_r2_unallowed_shell()  [checks parent_comm against allowlist]
               |       3. check_r3_spawn_rate()           [per-UID circular timestamp deque]
               |
               +---> MS_EVENT_EXIT:
               |       ms_proc_tree_remove(&tree, tgid, start_tick) [+ tick-0 /proc fallback]
               |
               +---> MS_EVENT_OPENAT:
               |       check_r4_sensitive_openat()        [matches path against sensitive_prefixes]
               |
               +---> MS_EVENT_LSM_DENY:
                       emit_alert(MS_RULE_LSM_ENFORCE)
```

---

## 3. CO-RE Skeleton & Dual-Compiler Build Pipeline

MiniSentinel bridges two distinct instruction sets (`bpfel` virtual ISA and `x86_64` native ISA) across two compilers (`clang 18.1.3` and `gcc 13.3.0`) while guaranteeing byte-identical struct layouts via `include/common.h`.

```text
  +-----------------------------------------+
  |Running Kernel BTF                       |
  | /sys/kernel/btf/vmlinux (6.1 MB raw BTF)|
  +--------------------+--------------------+
                       |
                       |  bpftool btf dump file /sys/kernel/btf/vmlinux format c
                       v
  +-----------------------------------------+      +-----------------------------------------+
  | bpf/vmlinux.h (3.1 MB, 139,343 lines)   |      | include/common.h (100 lines)            |
  | All kernel types: struct task_struct,   |      | Shared ABI: struct ms_event (360 B),    |
  | struct linux_binprm, struct pt_regs,    |      | struct ms_config (8 B),                 |
  | struct file, struct path                |      | struct ms_proc_key (16 B),              |
  +--------------------+--------------------+      | 25 x _Static_assert(sizeof/offsetof)    |
                       |                           +--------+-----------------------+--------+
                       |                                    |                       |
                       +-----------------+------------------+                       |
                                         |                                          |
                                         v                                          |
                   +-------------------------------------------+                    |
                   | bpf/minisentinel.bpf.c (196 lines)        |                    |
                   +---------------------+---------------------+                    |
                                         |                                          |
                                         | clang -target bpf -O2 -g                 |
                                         |   -D__TARGET_ARCH_x86                    |
                                         |   -Wall -Wextra -Werror                  |
                                         v                                          |
                   +-------------------------------------------+                    |
                   | build/minisentinel.bpf.o (ELF64 BPF)      |                    |
                   |  - Prog sections: tp_btf/*, lsm/file_open |                    |
                   |  - Map sections:  .maps, .rodata          |                    |
                   |  - CO-RE sections: .BTF, .BTF.ext         |                    |
                   +---------------------+---------------------+                    |
                                         |                                          |
                                         | bpftool gen skeleton                     |
                                         v                                          |
                   +-------------------------------------------+                    |
                   | build/minisentinel.skel.h                 |                    |
                   |  Embeds minisentinel.bpf.o bytecode array |                    |
                   |  and typed C accessors for maps/progs/links|                   |
                   +---------------------+---------------------+                    |
                                         |                                          |
                                         +--------------------+---------------------+
                                                              |
                      +---------------------------------------+---------------------------------------+
                      |                                       |                                       |
                      | gcc -std=gnu11 -O2 -g                 | gcc -std=gnu11 -O1 -g                 | gcc -std=gnu11 -O0 -g
                      |  -Wall -Wextra -Werror                |  -fno-omit-frame-pointer              |  -Wall -Wextra -Werror
                      |  src/main.c src/proc_tree.c           |  -fsanitize=address,undefined         |  tests/test_replay.c
                      |  src/rules.c -lbpf -lelf -lz          |  src/main.c src/proc_tree.c           |  src/proc_tree.c src/rules.c
                      |                                       |  src/rules.c -lbpf -lelf -lz          |  (No libbpf, no ASan)
                      v                                       v                                       v
        +---------------------------+           +--------------------------------+      +---------------------------+
        | build/minisentinel        |           | build/minisentinel-asan        |      | build/test_replay         |
        | Production / CP6 bench    |           | Live kernel E2E sanitizer test |      | Offline Valgrind harness  |
        +---------------------------+           +--------------------------------+      +---------------------------+
```

---

## 4. Master Bug Ledger (Complete Audit — Chapters 01–08)

This section catalogs all **50 distinct bugs, missing locked invariants, verifier/ABI risks, test blind spots, and benchmark methodology defects** flagged as `[BUG FOUND]` across Chapters `01` through `08`.

| ID | File & Line Range | Severity | Category | Summary |
|---|---|---|---|---|
| `BUG-01` | `Makefile:35–36, 41–42` | Medium | Build / Atomicity | Non-atomic redirection (`> $@`) for `bpf/vmlinux.h` and `build/minisentinel.skel.h` leaves corrupt targets on failure *(Chapter 01)* |
| `BUG-02` | `Makefile:52–53` | Low | Build / Warning Parity | `test_replay` built at `-O0` without optimization-dependent dataflow diagnostics *(Chapter 01)* |
| `BUG-03` | `include/common.h:34–39` | High | Locked Invariant | Missing `MS_EVENT_FORK` in `enum ms_event_type` *(Chapter 02)* |
| `BUG-04` | `include/common.h:41–59` | High | Locked Invariant | Missing `cpu_seq` and `cpu_id` fields in `struct ms_event` required for `sum(S_c) = sum(R_c) + sum(D_c)` loss accounting *(Chapter 02)* |
| `BUG-05` | `include/common.h:41–59` | Medium | Telemetry Integrity | Missing `path_truncated` / `read_err` flags and `old_pid` field in `struct ms_event` *(Chapter 02)* |
| `BUG-06` | `bpf/minisentinel.bpf.c:1–196` | High | Locked Invariant | Missing `sched_process_fork` eBPF hook *(Chapter 03)* |
| `BUG-07` | `bpf/minisentinel.bpf.c:18–30, 46–56, 135–137` | High | Locked Invariant | Missing pre-reserve atomic `cpu_seq` counter and `.rodata` `monitor_tgid` constant *(Chapter 03)* |
| `BUG-08` | `bpf/minisentinel.bpf.c:81–101` | Medium | Process Lifecycle | `handle_sched_process_exec` discards `old_pid` on non-leader `execve` (`de_thread()`) and does not flag path truncation *(Chapter 03)* |
| `BUG-09` | `bpf/minisentinel.bpf.c:103–118` | High | Process Lifecycle | `handle_sched_process_exit` checks `tgid != pid` instead of `signal->live == 0`, prematurely reaping multi-threaded processes when the leader thread calls `pthread_exit()` *(Chapter 03)* |
| `BUG-10` | `bpf/minisentinel.bpf.c:121–159` | High | Hook & Fault Handling | Attaches to global `tp_btf/sys_enter` instead of `tp/syscalls/sys_enter_openat`; silently discards `OPENAT` events on `bpf_probe_read_user_str()` `-EFAULT` and does not flag truncation *(Chapter 03)* |
| `BUG-11` | `bpf/minisentinel.bpf.c:162–196` | Low | Scope / Hook Set | Includes `SEC("lsm/file_open")` outside the four locked observability hooks *(Chapter 03)* |
| `BUG-12` | `src/proc_tree.c:110–140, 159–162` | High | `/proc` Parsing | `parse_proc_stat()` skips field 22 (`starttime`), hardcoding `start_tick = 0`, `parent_start_tick = 0`, and `parent_comm = ""`; `fgets()` breaks on embedded `'\n'` inside `comm` *(Chapter 04)* |
| `BUG-13` | `src/proc_tree.c:16–32` | Low | API Safety | `ms_proc_tree_init()` and `ms_proc_tree_destroy()` omit `NULL` pointer guards on `tree` *(Chapter 04)* |
| `BUG-14` | `src/proc_tree.c:34–85, 110–167` | High | Unit Mismatch | Missing `sysconf(_SC_CLK_TCK)` nanosecond-to-tick truncating division reconciling BPF `start_boottime` ns with `/proc/<pid>/stat` field 22 ticks *(Chapter 04)* |
| `BUG-15` | `src/proc_tree.c:34–60, 76–108` | High | Memory Leak & PID Reuse | Tick-0 fallback permanently leaks `(tgid, 0)` when a seeded process runs `execve()` and enables false PID-reuse attribution *(Chapter 04)* |
| `BUG-16` | `src/proc_tree.h:13–20 & src/proc_tree.c:34–60` | High | Process Lifecycle | Conflates immutable creator parent with mutable current parent (overwriting lineage on orphan reparenting) and lacks non-leader `execve` (`old_pid`) identity preservation *(Chapter 04)* |
| `BUG-17` | `src/proc_tree.h:13–20, 40 & src/proc_tree.c:87–108` | High | Process Lifecycle & GC | Hard-deletes entries immediately on `MS_EVENT_EXIT` instead of last-thread exit marking + delayed TTL GC, breaking fast-parent-exit / cross-CPU chains and leaking dropped-exit nodes *(Chapter 04)* |
| `BUG-18` | `src/rules.c:210–270, 367–371` | High | Locked Rule Mismatch | R2 does not exclude R1 (`check_r1_service_to_shell` returns `void`), double-alerting on every service-to-shell execution *(Chapter 05)* |
| `BUG-19` | `src/rules.c:123–135, 191–195` | High | Escaping / Log Injection | `fprint_json_str()` emits raw non-UTF-8 bytes `0x80..0xff` and `0x7f` (RFC 8259 violation); plain-text alert formatting prints untrusted strings unescaped (newline/quote log forging) *(Chapter 05)* |
| `BUG-20` | `src/rules.c:17–27, 76–86, 152–159, 199–208, 212` | Medium | Truncation & Bounds | Unchecked `snprintf`/`vsnprintf` truncations break list deduplication and widen truncated R4 prefixes; unbounded `%s` reads on wire buffers; silent truncation of deep R1 chains without marker *(Chapter 05)* |
| `BUG-21` | `src/rules.c:341–354` | Medium | Detection Accuracy / DoS | R4 `strncmp()` lacks path-component boundary checks and lexical normalization (`//`, `/./`, `/../`), mislabels unknown syscalls as `"openat"`, and lacks rate limiting *(Chapter 05)* |
| `BUG-22` | `src/rules.h:58–66, 81–86 & src/rules.c:272–339` | High | Concurrency / Timestamps | R3 lacks monotonic high-water mark `t_hw = max(ts)` for non-monotonic cross-CPU ringbuf timestamps (breaking FIFO pruning and periodic GC) and has `last_alert_ns + window_ns` wrap-around + `0`-sentinel ambiguity *(Chapter 05)* |
| `BUG-23` | `src/rules.c:280–296, 309–318, 332–335` | Medium | Memory / Cooldown | R3 GC runs only every `1,024` `exec` events (leaking idle UIDs), `w->ts` doubles without cap/overflow guard/shrink (pinning multi-MiB per active UID), and couples cooldown lifetime to `window_ns` *(Chapter 05)* |
| `BUG-24` | `src/rules.h:25–36 & src/rules.c:137–197` | High | Locked Invariant | Missing `(cpu, cpu_seq)` evidence ID resolution in `struct ms_alert` and alert logs; `a.syscall_nr` populated but omitted from output *(Chapter 05)* |
| `BUG-25` | `src/rules.h:22 & src/rules.c:40–109, 118, 166, 356–392` | Low | Scope & API Safety | Includes 5th rule `MS_RULE_LSM_ENFORCE` outside locked R1–R4 observability ruleset and lacks `NULL` guards on public API entrypoints *(Chapter 05)* |
| `BUG-26` | `src/main.c:295–315` | High | Shutdown / Loss Accounting | Inverted teardown drains ringbuf (single unchecked pass) and reads `drop_cnt` *while BPF links are still attached* (never calls `minisentinel_bpf__detach()` first); omits `cpu_seq` / `sum(S_c) == sum(R_c) + sum(D_c)` check, interior-vs-trailing loss report, and checked `fclose`/`fflush` *(Chapter 06)* |
| `BUG-27` | `src/main.c:198–202` | Medium | Signals | Missing `SIGPIPE` (`SIG_IGN`) handling (broken pipe kills daemon bypassing `cleanup:`) and unchecked `sigaction()` return values *(Chapter 06)* |
| `BUG-28` | `src/main.c:175–182` | Medium | CLI Validation | Unchecked `strtoul(optarg, NULL, 10)` accepts malformed/negative/overflowing values (silently disabling R3) and ignores `ms_rule_config_add_*()` failures *(Chapter 06)* |
| `BUG-29` | `src/main.c:223–257` | Medium | Skeleton Lifecycle | Updates mutable `cfg_map` post-load instead of pre-load `.rodata` `monitor_tgid`, and omits pre-load `bpf_map__set_max_entries()` ring-buffer sizing *(Chapter 06)* |
| `BUG-30` | `src/main.c:218–269` | Medium | Startup Race | Runs `/proc` seeding before `open()`/`load()`/`attach()`, leaving a 50–200 ms startup blind-spot window *(Chapter 06)* |
| `BUG-31` | `src/main.c:92–112` | Low | Telemetry Reliability | `read_ringbuf_drops()` lacks `NULL` check on `skel` and silently returns `0` on `calloc()` or `bpf_map_lookup_elem()` error *(Chapter 06)* |
| `BUG-32` | `src/main.c:231–245` | Low | Operator UX / Security | Silently downgrades `--enforce` without a `[WARN]` when `bpf` LSM is active without `CAP_SYS_ADMIN` *(Chapter 06)* |
| `BUG-33` | `src/main.c:114–119, 170–196, 276–282, 313–314` | Medium | Logging / Replay | Silently drops undersized ringbuf records, writes `ready_file` non-atomically, discards `setvbuf`/`fclose` errors, and lacks JSONL rotation or `--replay` CLI mode *(Chapter 06)* |
| `BUG-34` | `tests/test_replay.c:137–161` | Medium | Test Blind Spot | R1 test never asserts `count_rule(R2) == 0`, masking the R1/R2 double-alert bug *(Chapter 07)* |
| `BUG-35` | `tests/test_replay.c:230–254` | Medium | Test Blind Spot | JSON output test writes to `/dev/null` and never parses or validates emitted JSON syntax or non-UTF-8 byte escaping *(Chapter 07)* |
| `BUG-36` | `tests/test_replay.c:95–112` | Low | Test Fidelity | `test_abi_and_padding()` tests local libc `memset()` instead of exercising `proc_tree.c`'s own key-padding hygiene *(Chapter 07)* |
| `BUG-37` | `tests/test_replay.c:25, 53, 202–207` | Medium | Test Blind Spot | Silent alert-capture overflow above 64 items and unasserted periodic GC reclamation after the 1,050-event R3 loop *(Chapter 07)* |
| `BUG-38` | `tests/test_replay.c:1–267` | Medium | Test Coverage | Relies on `assert()` (no-op under `-DNDEBUG`) and omits non-monotonic R3 timestamps, `fork`/reparenting, non-leader `execve`, and tick-0 leak tests *(Chapter 07)* |
| `BUG-39` | `tests/run_live_tests.sh:87–88, 112` | High | Test Fidelity | Pre-DAC `chmod 000` test executes as `root` (`CAP_DAC_OVERRIDE`), so `openat2` succeeds instead of testing `-EACCES` *(Chapter 07)* |
| `BUG-40` | `tests/run_live_tests.sh:97–102, 113` | Medium | Flakiness | Uses non-atomic `READY_FILE` poll and arbitrary `sleep 0.5` drain window before `SIGTERM` *(Chapter 07)* |
| `BUG-41` | `tests/run_live_tests.sh:115–120` | Medium | Diagnostics | `set -e` aborts on non-zero `wait "${DAEMON_PID}"` and deletes `STDERR_LOG` in `trap cleanup` before printing sanitizer stack traces *(Chapter 07)* |
| `BUG-42` | `tests/run_live_tests.sh:125–128` | Low | Leak Verification | Post-shutdown `bpftool` check inspects host-wide truncated program names only, omitting `bpftool link list` and `bpftool map show` *(Chapter 07)* |
| `BUG-43` | `tests/run_live_tests.sh:137–146` | Medium | Assertion Strength | Python assertions check only non-empty lists, hiding R1/R2 double-alerts, skipping `ringbuf_drops=0` and negative controls, and reusing a fixed `/tmp` path without `mktemp -d` *(Chapter 07)* |
| `BUG-44` | `bench/run_cp6_bench.sh:36, 39, 50, 63` | High | Benchmark Validity | Closed-loop unpinned `stress-ng`, sequential non-interleaved blocks, and `n = 5` mean ± stddev without bootstrap CIs or open-loop saturation sweeps (`N_B`, `t*`) *(Chapter 08)* |
| `BUG-45` | `bench/run_cp6_bench.sh:42, 59–66` | High | Experimental Bias | Apples-to-oranges comparison (MiniSentinel `--quiet` zero-I/O vs. `auditctl` full audit records) without controlling `auditd` state or disk-vs-`tmpfs` bias *(Chapter 08)* |
| `BUG-46` | `bench/run_cp6_bench.sh:36–67` | High | Measurement Contamination | Never checks or enforces `kernel.bpf_stats_enabled == 0` prior to wall-clock overhead runs *(Chapter 08)* |
| `BUG-47` | `bench/run_cp6_bench.sh:47, 52, 57, 84` | Medium | Metric Integrity | Mislabels post-run `VmRSS` as `peak/post` instead of `VmHWM` and never asserts `ringbuf_drops == 0` *(Chapter 08)* |
| `BUG-48` | `bench/run_cp6_bench.sh:20–23, 44, 60–66` | Medium | Cleanup Safety | Sets `AUDIT_ADDED=1` only *after* both `auditctl -a` commands (leaking the first rule if the second fails), and readiness poll omits `kill -0` liveness check *(Chapter 08)* |
| `BUG-49` | `bench/cp6_lsm_enable_vm.md:5–10` | Medium | Operator Safety | Omits post-reboot `/sys/kernel/security/lsm` verification, `/etc/default/grub.d/` override warning, and explicit GRUB rollback steps *(Chapter 08)* |
| `BUG-50` | `bench/cp6_lsm_enable_vm.md:14–24` | Low | Verification Completeness | Lacks scripted `-EACCES`/JSON verification, cleanup steps, and hardlink/bind-mount bypass caveat for `bpf_d_path()` *(Chapter 08)* |

---

# MiniSentinel Deep-Dive — Chapter 01: `Makefile`

## 1. The Systems / Kernel Problem This File Solves

An eBPF security agent is not a single-architecture C program. It is a heterogeneous system spanning two distinct instruction set architectures (ISAs), two compilers, a kernel type-introspection database (BTF), a code-generating metaprogram (`bpftool gen skeleton`), and three incompatible memory-checking runtimes:

1. **Kernel-Space eBPF Bytecode (`bpfel` ISA):** The kernel probes in `bpf/minisentinel.bpf.c` must be compiled by `clang` (`-target bpf`) into a 64-bit little-endian eBPF ELF relocatable object (`build/minisentinel.bpf.o`). This object cannot link against glibc or standard userspace headers (`/usr/include/linux/*`); instead, it compiles against a single monolithic header (`bpf/vmlinux.h`) extracted from the running kernel's raw Type Format image (`/sys/kernel/btf/vmlinux`) and emits CO-RE (Compile Once – Run Everywhere) field-offset relocation records into the `.BTF.ext` ELF section.
2. **Skeleton Code Generation:** Rather than parsing ELF files manually at daemon startup, `bpftool gen skeleton` serializes the compiled `build/minisentinel.bpf.o` object into a C byte array inside `build/minisentinel.skel.h`, generating strongly typed C structs matching every BPF map (`events`, `drop_cnt`, `cfg_map`, `path_scratch`) and program (`handle_sched_process_exec`, `handle_sched_process_exit`, `handle_sys_enter`, `handle_file_open`).
3. **Userspace Native Binaries (`x86_64` ISA) & Sanitizer Separation:** Userspace code (`src/main.c`, `src/proc_tree.c`, `src/rules.c`, `tests/test_replay.c`) is compiled by `gcc` into `x86_64` ELF executables. Because AddressSanitizer (`-fsanitize=address`) reserves 16 TiB of virtual shadow memory at startup and intercepts `malloc`/`free`, a binary compiled with ASan cannot execute under Valgrind Memcheck. Conversely, Valgrind cannot easily track kernel-populated pages mapped via `BPF_MAP_TYPE_RINGBUF` `mmap()` or unrecognized `bpf()` subcommands. `Makefile` solves this by splitting compilation into three distinct userspace targets:
   - `build/minisentinel`: Production `-O2` daemon for live deployment and CP6 benchmarking.
   - `build/minisentinel-asan`: `-O1 -fsanitize=address,undefined` daemon for live kernel end-to-end testing.
   - `build/test_replay`: `-O0 -g` pure-userspace offline replay harness (no `libbpf`, no ASan) for Valgrind heap, origin, and file-descriptor verification.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 GNU Make Assignment & Dependency Mechanics
- **`?=` (Conditional Variable Assignment, lines 1–3):** Assigns a value (`CC ?= gcc`) only if the variable is not already defined in the environment or on the `make` command line (`make CC=clang`).
- **`:=` (Simply Expanded Variable Assignment, lines 5–25):** Evaluates the right-hand side immediately once at parse time rather than recursively on every reference, preventing repeated shell evaluations and ensuring deterministic flag expansion.
- **`$@` and `$<` (Automatic Variables, lines 36, 39, 42, 45, 49, 53):**
  - `$@` expands to the file path of the target currently being built (for example, `build/minisentinel.bpf.o`).
  - `$<` expands to the file path of the *first* prerequisite in the rule (for example, `build/minisentinel.bpf.o` in the `$(BPF_SKEL)` rule at line 41).
- **`| $(BUILD_DIR)` (Order-Only Prerequisite, lines 38, 41, 44, 48, 52):** Any prerequisite placed to the right of the pipe symbol `|` must exist before the recipe runs, but changes to its modification timestamp (`mtime`) do *not* trigger a rebuild of the target. Because creating or deleting files inside `build/` updates the `build/` directory's `mtime` on ext4/xfs, listing `$(BUILD_DIR)` as a normal prerequisite would cause unnecessary rebuilds on subsequent `make` invocations.
- **`.PHONY` (Line 27):** Declares targets (`all`, `vmlinux`, `asan`, `valgrind-harness`, `test-unit`, `test-valgrind`, `test-live`, `bench`, `clean`) as action names rather than physical filesystem paths, ensuring Make executes their recipes even if a file of the same name happens to exist.

### 2.2 Compiler, Linker, and Tool Flags Grounded in `x86_64` & Linux `v6.8`
- **`-target bpf` (Line 24):** Instructs Clang's LLVM backend to emit instructions for the 64-bit eBPF virtual machine (`EM_BPF` = `247` in ELF header `e_machine`, using 64-bit registers `R0`–`R10`) matching the host's little-endian byte order (`bpfel`).
- **`-O2 -g` on BPF (Line 24):** Both flags are mandatory for CO-RE eBPF compilation:
  - `-O2` forces LLVM to inline `__always_inline` helpers, unroll `#pragma unroll` loops, eliminate dead stores, and keep register pressure within `R1`–`R9` so the kernel verifier (`kernel/bpf/verifier.c:bpf_check()`) accepts the control-flow graph.
  - `-g` causes Clang to emit DWARF debug info and, critically for eBPF, the `.BTF` (BPF Type Format) and `.BTF.ext` (CO-RE relocation records and source line info) ELF sections consumed by `libbpf` and the kernel verifier.
- **`-D__TARGET_ARCH_x86` (Line 24):** Defines the preprocessor macro consumed by `/usr/include/bpf/bpf_tracing.h` (see Linux `v6.8` `tools/lib/bpf/bpf_tracing.h`, symbol `PT_REGS_PARM4_CORE_SYSCALL`). Without `-D__TARGET_ARCH_x86`, `bpf_tracing.h` cannot map syscall argument macros to `struct pt_regs` fields (`rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`) and aborts compilation with a missing-target pragma error.
- **`-std=gnu11` (Lines 22, 23, 53):** Enables ISO C11 features (specifically `_Static_assert` and anonymous structs/unions) alongside POSIX/GNU extensions (`clock_gettime`, `CLOCK_MONOTONIC`, `strtok_r`, `getopt_long`).
- **`-Wall -Wextra -Werror` (Line 21):** Enables standard and extra compiler diagnostics (including `-Wunused-parameter`, `-Wformat-truncation`, `-Wsign-compare`, `-Wmissing-field-initializers`) and promotes every warning to a hard compilation failure.
- **`-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined` (Line 23):**
  - `-fsanitize=address` (ASan) instruments every memory load/store with a shadow-memory bounds/use-after-free check and replaces `malloc`/`calloc`/`free` with redzone-poisoning allocators (plus LeakSanitizer at process exit).
  - `-fsanitize=undefined` (UBSan) inserts runtime traps for signed integer overflow, null/misaligned pointer dereference, and out-of-bounds shifts.
  - `-fno-omit-frame-pointer` forces `gcc` to maintain the `rbp` frame-pointer chain across function prologues (`push %rbp; mov %rsp, %rbp`) so ASan's fast stack unwinder records complete stack traces on every allocation.
- **`-lbpf -lelf -lz` (Line 20):** Links against `/usr/lib/x86_64-linux-gnu/libbpf.so` (BPF ELF loader, CO-RE relocator, and ring-buffer consumer), `libelf.so` (ELF section parser used by `libbpf` to read `.BTF` and `.maps`), and `libz.so` (ELF compressed section decompression required by `libelf`).
- **`VALGRIND_ARGS` (Line 25):**
  - `--leak-check=full --show-leak-kinds=all`: Reports definite, indirect, possible, and still-reachable heap blocks at exit.
  - `--track-origins=yes`: Tracks the allocation site of every uninitialized byte on the stack or heap (vital for catching unzeroed `uthash` padding bytes).
  - `--track-fds=yes`: Audits the kernel file-descriptor table of the process at exit to verify every file or directory opened via `fopen()`/`opendir()` was closed.
  - `--error-exitcode=1`: Forces Valgrind to exit with status `1` (failing `make test-valgrind`) if even a single memory error or leak is detected.

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

### 3.1 Build Dependency DAG (Directed Acyclic Graph)

```text
  /sys/kernel/btf/vmlinux (Kernel BTF pseudo-file)
             |
             | [Rule: bpf/vmlinux.h, lines 35-36]
             v
       bpf/vmlinux.h  +  include/common.h  +  bpf/minisentinel.bpf.c
             |
             | [Rule: build/minisentinel.bpf.o, lines 38-39]  | build/ (order-only)
             v
  build/minisentinel.bpf.o (ELF64 relocatable, EM_BPF)
             |
             | [Rule: build/minisentinel.skel.h, lines 41-42] | build/ (order-only)
             v
  build/minisentinel.skel.h  +  src/main.c  +  src/proc_tree.{c,h}  +  src/rules.{c,h}  +  include/common.h
             |
             +------------------------------------+
             |                                    |
             | [lines 44-45: -O2]                 | [lines 48-49: -O1 -fsanitize=address,undefined]
             v                                    v
    build/minisentinel                 build/minisentinel-asan
             |                                    |
             | [make bench, lines 64-65]          | [make test-live, lines 61-62]
             v                                    v
  bench/run_cp6_bench.sh               tests/run_live_tests.sh


  tests/test_replay.c  +  src/proc_tree.{c,h}  +  src/rules.{c,h}  +  include/common.h
             |
             | [Rule: build/test_replay, lines 52-53: -O0 -g, NO libbpf, NO ASan]
             v
      build/test_replay
             |
             +------------------------------------+
             | [make test-unit, lines 55-56]      | [make test-valgrind, lines 58-59]
             v                                    v
     ./build/test_replay              valgrind ./build/test_replay
```

### 3.2 Generated BPF ELF Object Layout (`build/minisentinel.bpf.o`)

When rule `$(BPF_OBJ)` (lines 38–39) executes `clang -target bpf -O2 -g -D__TARGET_ARCH_x86`, it produces an `ELF64` relocatable object containing the following sections consumed by `bpftool gen skeleton`:

```text
+-----------------------------------------------------------------------------------+
| ELF64 Header: e_type = ET_REL (1), e_machine = EM_BPF (247), little-endian        |
+-----------------------------------------------------------------------------------+
| Section: tp_btf/sched_process_exec | 64-bit eBPF insns for handle_sched_process_exec |
| Section: tp_btf/sched_process_exit | 64-bit eBPF insns for handle_sched_process_exit |
| Section: tp_btf/sys_enter          | 64-bit eBPF insns for handle_sys_enter          |
| Section: lsm/file_open             | 64-bit eBPF insns for handle_file_open          |
+-----------------------------------------------------------------------------------+
| Section: .maps                     | BTF-defined map descriptors:                    |
|                                    |   events (RINGBUF), drop_cnt (PERCPU_ARRAY),    |
|                                    |   cfg_map (ARRAY), path_scratch (PERCPU_ARRAY)  |
+-----------------------------------------------------------------------------------+
| Section: .rodata                   | Read-only data: canary[40] =                    |
|                                    |   "/tmp/minisentinel_test/lsm_blocked_file\0"   |
+-----------------------------------------------------------------------------------+
| Section: license                   | "Dual BSD/GPL\0" (13 bytes)                     |
+-----------------------------------------------------------------------------------+
| Section: .BTF                      | Type graph for maps, progs, and kernel structs  |
| Section: .BTF.ext                  | CO-RE field relocation records + line_info      |
+-----------------------------------------------------------------------------------+
```

### 3.3 Virtual Address Space Conflict: Why `TARGET_ASAN` and `TARGET_VALGRIND` Are Separate

```text
  x86_64 User Virtual Address Space (48-bit canonical: 0x0000000000000000 .. 0x00007fffffffffff)

  build/minisentinel-asan (AddressSanitizer)              build/test_replay under Valgrind Memcheck
  +-----------------------------------------+             +-----------------------------------------+
  | 0x7fff8000 .. 0x10007fff7fff (~16 TiB)  |             | Valgrind VEX dynamic binary translator  |
  | ASan Shadow Memory (1 B per 8 B RAM)    |             | Replaces libc malloc/free via           |
  | Reserved via mmap(MAP_NORESERVE)        |             | vgpreload_memcheck-amd64-linux.so       |
  +-----------------------------------------+             | Tracks 2 V-bits (validity) + 1 A-bit    |
  | Live bpf() syscalls + 2 x 1 MiB         |             | (addressability) per byte in software.  |
  | ringbuf shared kernel-user mmap() pages |             | Fails if ASan reserves 16 TiB shadow VM.|
  +-----------------------------------------+             +-----------------------------------------+
```

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Lines 1–3: Toolchain Binary Selectors
```makefile
1: CC       ?= gcc
2: CLANG    ?= clang
3: BPFTOOL  ?= bpftool
```
- **(a) Syntax & Mechanics:** Uses conditional assignment (`?=`) to set default executable names for the host C compiler (`gcc`), the LLVM/BPF compiler (`clang`), and the kernel BPF utility (`bpftool`).
- **(b) Runtime State:** Stored in GNU Make's internal variable hash table; resolved via `$PATH` (`/usr/bin/gcc`, `/usr/bin/clang`, `/usr/sbin/bpftool`) when recipes spawn child shells.
- **(c) Engineering Rationale:** Allows pinning specific compiler versions (such as `make CLANG=clang-18`) without editing the file.

### Lines 5–9: Build & BPF Artifact Paths
```makefile
5: BUILD_DIR := build
6: VMLINUX_H := bpf/vmlinux.h
7: BPF_SRC   := bpf/minisentinel.bpf.c
8: BPF_OBJ   := $(BUILD_DIR)/minisentinel.bpf.o
9: BPF_SKEL  := $(BUILD_DIR)/minisentinel.skel.h
```
- **(a) Syntax & Mechanics:** Simply expanded (`:=`) path variables for the output directory (`build`), the BTF header (`bpf/vmlinux.h`), the eBPF source (`bpf/minisentinel.bpf.c`), the compiled BPF ELF object (`build/minisentinel.bpf.o`), and the generated skeleton header (`build/minisentinel.skel.h`).
- **(b) Runtime State:** All generated binary and skeleton artifacts are isolated inside `build/` so `make clean` (`rm -rf build`) restores a clean tree while preserving `bpf/vmlinux.h`.
- **(c) Engineering Rationale:** Separating `bpf/vmlinux.h` from `build/` avoids regenerating a 3.1 MB, 139,343-line BTF dump on every `make clean`.

### Lines 11–18: Userspace Source Lists & Output Binaries
```makefile
11: CORE_SRCS   := src/proc_tree.c src/rules.c
12: DAEMON_SRCS := src/main.c $(CORE_SRCS)
13: REPLAY_SRCS := tests/test_replay.c $(CORE_SRCS)
14: HEADERS     := include/common.h src/proc_tree.h src/rules.h
15: 
16: TARGET_DAEMON   := $(BUILD_DIR)/minisentinel
17: TARGET_ASAN     := $(BUILD_DIR)/minisentinel-asan
18: TARGET_VALGRIND := $(BUILD_DIR)/test_replay
```
- **(a) Syntax & Mechanics:** Factors the pure-userspace state engine (`src/proc_tree.c` and `src/rules.c`) into `CORE_SRCS`. `DAEMON_SRCS` combines `src/main.c` with `CORE_SRCS`, while `REPLAY_SRCS` combines `tests/test_replay.c` with `CORE_SRCS`. `HEADERS` lists all three project headers so edits to any struct or prototype trigger automatic recompilation.
- **(b) Runtime State:** Notice that `REPLAY_SRCS` does *not* include `src/main.c` or `build/minisentinel.skel.h`, keeping `build/test_replay` completely decoupled from `libbpf` and kernel `bpf()` syscalls.
- **(c) Engineering Rationale:** Guarantees that the exact same `proc_tree.c` and `rules.c` C source lines audited under Valgrind in `build/test_replay` run in the live daemon (`build/minisentinel` and `build/minisentinel-asan`).

### Lines 20–25: Compiler, Sanitizer, BPF, and Valgrind Flags
```makefile
20: LIBBPF_LIBS   := -lbpf -lelf -lz
21: WARN_FLAGS    := -Wall -Wextra -Werror
22: COMMON_CFLAGS := -std=gnu11 -O2 -g $(WARN_FLAGS) -Iinclude -Isrc -I$(BUILD_DIR)
23: ASAN_CFLAGS   := -std=gnu11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined $(WARN_FLAGS) -Iinclude -Isrc -I$(BUILD_DIR)
24: BPF_CFLAGS    := -target bpf -O2 -g -D__TARGET_ARCH_x86 $(WARN_FLAGS) -Iinclude -Ibpf
25: VALGRIND_ARGS := --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1
```
- **(a) Syntax & Mechanics:** Defines library link flags (`LIBBPF_LIBS`), strict warning flags (`WARN_FLAGS`), optimization/header search paths (`-Iinclude -Isrc -Ibuild`) for the release daemon (`COMMON_CFLAGS`) and sanitizer daemon (`ASAN_CFLAGS`), BPF target flags (`BPF_CFLAGS` with `-Iinclude -Ibpf`), and Valgrind CLI flags (`VALGRIND_ARGS`).
- **(b) Runtime State:** `-I$(BUILD_DIR)` allows `src/main.c` to `#include "minisentinel.skel.h"` directly from `build/minisentinel.skel.h`. `-Iinclude` allows both `bpf/minisentinel.bpf.c` and `src/*.c` to `#include "common.h"`.
- **(c) Engineering Rationale:** Enforces `-Wall -Wextra -Werror` uniformly across both Clang (BPF) and GCC (userspace) so no type mismatch, unused parameter, or format truncation can slip through either compiler.

### Lines 27–36: Phony Targets, Default `all`, Build Directory & `vmlinux.h` Generation
```makefile
27: .PHONY: all vmlinux asan valgrind-harness test-unit test-valgrind test-live bench clean
28: 
29: all: $(TARGET_DAEMON) $(TARGET_ASAN) $(TARGET_VALGRIND)
30: 
31: $(BUILD_DIR):
32: 	@mkdir -p $(BUILD_DIR)
33: 
34: vmlinux: $(VMLINUX_H)
35: $(VMLINUX_H):
36: 	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@
```
- **(a) Syntax & Mechanics:** Declares phony targets; makes `all` the default goal depending on all three userspace binaries; defines the directory creation rule `@mkdir -p build` (`@` suppresses echoing the `mkdir` command); and defines the rule to generate `bpf/vmlinux.h` via `bpftool btf dump`.
- **(b) Runtime State:** When `bpftool btf dump file /sys/kernel/btf/vmlinux format c` runs, `bpftool` opens the kernel's in-memory BTF blob exported by `CONFIG_DEBUG_INFO_BTF=y` at `/sys/kernel/btf/vmlinux` (implemented in Linux `v6.8` `kernel/bpf/sysfs_btf.c`), parses the BTF type table via `libbpf`'s `btf_dump__new()`, and writes C declarations for every kernel struct, union, enum, and typedef to `stdout`, which the shell redirects (`> $@`) to `bpf/vmlinux.h`.
- **(c) Engineering Rationale:** Provides complete kernel type definitions for CO-RE (`BPF_CORE_READ`) without requiring `linux-headers-$(uname -r)` to be included in the BPF translation unit.

### Lines 38–42: eBPF Object Compilation & Skeleton Generation
```makefile
38: $(BPF_OBJ): $(BPF_SRC) include/common.h $(VMLINUX_H) | $(BUILD_DIR)
39: 	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $@
40: 
41: $(BPF_SKEL): $(BPF_OBJ) | $(BUILD_DIR)
42: 	$(BPFTOOL) gen skeleton $< > $@
```
- **(a) Syntax & Mechanics:**
  - Lines 38–39 compile `bpf/minisentinel.bpf.c` into `build/minisentinel.bpf.o` whenever `minisentinel.bpf.c`, `include/common.h`, or `bpf/vmlinux.h` changes.
  - Lines 41–42 invoke `bpftool gen skeleton build/minisentinel.bpf.o > build/minisentinel.skel.h`.
- **(b) Runtime State:** During `clang -c`, Clang evaluates all 25 `_Static_assert` checks in `include/common.h` under the 64-bit `bpf` target layout, lowers `BPF_CORE_READ` macros into `__builtin_preserve_access_index()` intrinsics, and emits CO-RE relocations into `.BTF.ext`. Next, `bpftool gen skeleton` (Linux `v6.8` `tools/bpf/bpftool/gen.c:do_skeleton()`) opens `build/minisentinel.bpf.o`, parses its `.maps`, `.rodata`, and program sections, and emits inline C lifecycle functions (`minisentinel_bpf__open`, `minisentinel_bpf__load`, `minisentinel_bpf__attach`, `minisentinel_bpf__destroy`) plus an embedded byte literal of the ELF object.
- **(c) Engineering Rationale:** Embedding the BPF ELF inside `minisentinel.skel.h` produces a self-contained single-file executable (`build/minisentinel`) that never fails at runtime due to a missing external `.bpf.o` file path.

### Lines 44–53: Userspace Binaries (`minisentinel`, `minisentinel-asan`, `test_replay`)
```makefile
44: $(TARGET_DAEMON): $(DAEMON_SRCS) $(HEADERS) $(BPF_SKEL) | $(BUILD_DIR)
45: 	$(CC) $(COMMON_CFLAGS) $(DAEMON_SRCS) -o $@ $(LIBBPF_LIBS)
46: 
47: asan: $(TARGET_ASAN)
48: $(TARGET_ASAN): $(DAEMON_SRCS) $(HEADERS) $(BPF_SKEL) | $(BUILD_DIR)
49: 	$(CC) $(ASAN_CFLAGS) $(DAEMON_SRCS) -o $@ -fsanitize=address,undefined $(LIBBPF_LIBS)
50: 
51: valgrind-harness: $(TARGET_VALGRIND)
52: $(TARGET_VALGRIND): $(REPLAY_SRCS) $(HEADERS) | $(BUILD_DIR)
53: 	$(CC) -std=gnu11 -O0 -g $(WARN_FLAGS) -Iinclude -Isrc $(REPLAY_SRCS) -o $@
```
- **(a) Syntax & Mechanics:**
  - Lines 44–45 build `build/minisentinel` with `-O2 -g` and link `-lbpf -lelf -lz`.
  - Lines 47–49 build `build/minisentinel-asan` with `-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined` passed to both compilation and linking.
  - Lines 51–53 build `build/test_replay` with `-O0 -g` from `tests/test_replay.c src/proc_tree.c src/rules.c` without `libbpf` or sanitizers.
- **(b) Runtime State:** When `gcc` compiles each target, it re-evaluates all 25 `_Static_assert` checks in `include/common.h` under the `x86_64` System V ABI, proving at compile time that the userspace layout of `struct ms_event`, `struct ms_config`, and `struct ms_proc_key` matches the BPF layout byte-for-byte.
- **(c) Engineering Rationale:** Provides dedicated binaries for low-overhead benchmarking (`minisentinel`), live kernel sanitizer verification (`minisentinel-asan`), and Valgrind verification (`test_replay`).

### Lines 55–68: Test, Benchmark, and Clean Targets
```makefile
55: test-unit: $(TARGET_VALGRIND)
56: 	./$(TARGET_VALGRIND)
57: 
58: test-valgrind: $(TARGET_VALGRIND)
59: 	valgrind $(VALGRIND_ARGS) ./$(TARGET_VALGRIND)
60: 
61: test-live: $(TARGET_ASAN)
62: 	sudo bash tests/run_live_tests.sh ./$(TARGET_ASAN)
63: 
64: bench: $(TARGET_DAEMON)
65: 	sudo bash bench/run_cp6_bench.sh ./$(TARGET_DAEMON)
66: 
67: clean:
68: 	rm -rf $(BUILD_DIR)
```
- **(a) Syntax & Mechanics:**
  - `test-unit` runs `./build/test_replay` directly as an unprivileged user.
  - `test-valgrind` runs `./build/test_replay` under `valgrind $(VALGRIND_ARGS)` as an unprivileged user.
  - `test-live` invokes `sudo bash tests/run_live_tests.sh ./build/minisentinel-asan`.
  - `bench` invokes `sudo bash bench/run_cp6_bench.sh ./build/minisentinel`.
  - `clean` removes `build/`.
- **(b) Runtime State:** Notice that neither `test-unit` nor `test-valgrind` uses `sudo`; only `test-live` and `bench` elevate privileges to load BPF programs into the kernel and configure `auditctl`.
- **(c) Engineering Rationale:** Enforces the least-privilege requirement that offline unit and Valgrind tests never require root access.

---

## 5. Concrete Execution Trace & Decoded Expected Output

Tracing a clean build (`make clean && make all`) on the Ubuntu `6.8` VM:

1. `make clean` executes `rm -rf build`.
2. `make all` evaluates `all: build/minisentinel build/minisentinel-asan build/test_replay`.
3. To build `build/minisentinel`, Make checks its prerequisites:
   - `bpf/vmlinux.h` already exists on disk (3,158,837 bytes), so line 36 is skipped.
   - Order-only prerequisite `build` is missing, so line 32 runs `mkdir -p build`.
   - Rule `build/minisentinel.bpf.o` (line 39) spawns:
     `clang -target bpf -O2 -g -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Iinclude -Ibpf -c bpf/minisentinel.bpf.c -o build/minisentinel.bpf.o`
   - Rule `build/minisentinel.skel.h` (line 42) spawns:
     `bpftool gen skeleton build/minisentinel.bpf.o > build/minisentinel.skel.h`
   - Rule `build/minisentinel` (line 45) spawns:
     `gcc -std=gnu11 -O2 -g -Wall -Wextra -Werror -Iinclude -Isrc -Ibuild src/main.c src/proc_tree.c src/rules.c -o build/minisentinel -lbpf -lelf -lz`
4. Next, Make builds `build/minisentinel-asan` (line 49) reusing the already-built `build/minisentinel.skel.h`.
5. Finally, Make builds `build/test_replay` (line 53).

Observed output from our live execution on the VM:
```text
rm -rf build
clang -target bpf -O2 -g -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Iinclude -Ibpf -c bpf/minisentinel.bpf.c -o build/minisentinel.bpf.o
bpftool gen skeleton build/minisentinel.bpf.o > build/minisentinel.skel.h
cc -std=gnu11 -O2 -g -Wall -Wextra -Werror -Iinclude -Isrc -Ibuild src/main.c src/proc_tree.c src/rules.c -o build/minisentinel -lbpf -lelf -lz
cc -std=gnu11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra -Werror -Iinclude -Isrc -Ibuild src/main.c src/proc_tree.c src/rules.c -o build/minisentinel-asan -fsanitize=address,undefined -lbpf -lelf -lz
cc -std=gnu11 -O0 -g -Wall -Wextra -Werror -Iinclude -Isrc tests/test_replay.c src/proc_tree.c src/rules.c -o build/test_replay
```

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Error, Truncation, and Fault Handling in Build Recipes
- **`[BUG FOUND at lines 35–36]` & `[BUG FOUND at lines 41–42]` (Non-Atomic Redirection Corrupts Build Graph on Failure):**
  ```makefile
  35: $(VMLINUX_H):
  36: 	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@
  ...
  41: $(BPF_SKEL): $(BPF_OBJ) | $(BUILD_DIR)
  42: 	$(BPFTOOL) gen skeleton $< > $@
  ```
  In POSIX shell, `> $@` opens and truncates the target file (`bpf/vmlinux.h` or `build/minisentinel.skel.h`) *before* `bpftool` executes. Furthermore, the `Makefile` does not declare `.DELETE_ON_ERROR:`. If `bpftool` fails mid-execution (for example, `/sys/kernel/btf/vmlinux` is unavailable, `build/minisentinel.bpf.o` is malformed, or the process receives `SIGINT`), GNU Make leaves behind a 0-byte or half-written `bpf/vmlinux.h` or `build/minisentinel.skel.h` whose modification timestamp is newer than its prerequisites. On the next `make` run, Make sees that the target file exists and is newer than its inputs, skips regenerating it, and fails inside `clang` or `gcc` with cryptic syntax errors. Both rules should either write to `$@.tmp && mv $@.tmp $@` or the `Makefile` should specify `.DELETE_ON_ERROR:`.

### 6.2 Struct Padding, `_Static_assert`, and Kernel/Userspace ABI Alignment
- `Makefile` correctly includes `include/common.h` in the prerequisite lists of `$(BPF_OBJ)` (line 38), `$(TARGET_DAEMON)` (line 44), `$(TARGET_ASAN)` (line 48), and `$(TARGET_VALGRIND)` (line 52), ensuring both `clang -target bpf` and `gcc` re-verify every `_Static_assert` whenever `include/common.h` is modified.

### 6.3 Locked Roadmap Invariants & Build Parity
- **`[BUG FOUND at lines 52–53]` (`-O0` Diagnostic Blind Spot in `TARGET_VALGRIND`):**
  ```makefile
  52: $(TARGET_VALGRIND): $(REPLAY_SRCS) $(HEADERS) | $(BUILD_DIR)
  53: 	$(CC) -std=gnu11 -O0 -g $(WARN_FLAGS) -Iinclude -Isrc $(REPLAY_SRCS) -o $@
  ```
  While `-O0 -g` is convenient for line-accurate Valgrind stack traces, GCC disables flow-sensitive static warnings (`-Wmaybe-uninitialized`, `-Wformat-truncation`, `-Wstringop-overflow`, `-Warray-bounds`, and `_FORTIFY_SOURCE` checks) at `-O0` because GCC's value-range propagation (VRP) and inlining passes do not run at `-O0`. As a result, running `make test-valgrind` alone will not catch `-Wformat-truncation` or `-Wmaybe-uninitialized` bugs in `tests/test_replay.c` (and would miss them in `src/proc_tree.c` / `src/rules.c` if `make all` wasn't also run).

### 6.4 eBPF Verifier Hygiene & Toolchain Flags
- `BPF_CFLAGS` (line 24) passes `-target bpf -O2 -g -D__TARGET_ARCH_x86 -Wall -Wextra -Werror`, which emits valid BTF/CO-RE sections and keeps the BPF object verifiable by `kernel/bpf/verifier.c`.

---

## 7. Failure Modes, Verifier Landmines & Security Limits

1. **Corrupted `bpf/vmlinux.h` Persistent Failure:** Because `make clean` (line 68: `rm -rf $(BUILD_DIR)`) intentionally does not delete `bpf/vmlinux.h`, a partial write to `bpf/vmlinux.h` caused by the non-atomic `> $@` redirection at line 36 survives `make clean` and breaks all future builds until `rm -f bpf/vmlinux.h` is run manually.
2. **Omitting `-O2` in `BPF_CFLAGS`:** If a developer changes `-O2` to `-O0` in `BPF_CFLAGS` (line 24) to debug BPF code, Clang stops unrolling `#pragma unroll` loops, spills variables onto the 512-byte BPF stack, and emits non-inlined function calls that cause the Linux `6.8` eBPF verifier to reject the program.
3. **Kernel Upgrade Drift on `bpf/vmlinux.h`:** `bpf/vmlinux.h` has no prerequisite file in line 35 (`$(VMLINUX_H):`). If the VM kernel is upgraded and rebooted into a new kernel with altered internal struct layouts, Make will not regenerate `bpf/vmlinux.h` automatically; CO-RE relocations in `.BTF.ext` handle field offset shifts at `minisentinel_bpf__load()` time, provided renamed/removed fields do not occur.

---

## 8. Primary Sources & References

- **Books:**
  - Liz Rice, *Learning eBPF* (O'Reilly, 2023), Chapter 5: "CO-RE, BTF, and Libbpf" (pp. 75–98, detailing `vmlinux.h` generation, `.BTF.ext` relocations, and `bpftool gen skeleton`).
  - Michael Kerrisk, *The Linux Programming Interface* (No Starch Press, 2010), Chapter 41: "Fundamentals of Shared Libraries" (`-lbpf -lelf -lz` dynamic linking).
- **Man Pages & Manuals:**
  - *GNU Make Manual* (Free Software Foundation), Section 4.3 "Types of Prerequisites" (order-only prerequisites `|`), Section 5.4 "Errors in Recipes" (`.DELETE_ON_ERROR`), Section 10.5.3 "Automatic Variables" (`$@`, `$<`).
  - `bpftool-btf(8)` and `bpftool-gen(8)` manual pages.
  - `valgrind(1)` manual page (Memcheck options `--track-origins=yes` and `--track-fds=yes`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `tools/bpf/bpftool/btf.c`, function `dump_btf_c()` (implements `bpftool btf dump file ... format c`).
  - `tools/bpf/bpftool/gen.c`, function `do_skeleton()` (implements `bpftool gen skeleton`).
  - `tools/lib/bpf/bpf_tracing.h`, macro `__TARGET_ARCH_x86` and `PT_REGS_PARM4_CORE_SYSCALL`.
  - `kernel/bpf/sysfs_btf.c`, symbol `btf_vmlinux_bin_attr` (exports `/sys/kernel/btf/vmlinux`).

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Dry-Run the Full Build Graph (`make -nB all`)
```bash
make -nB all
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
mkdir -p build
clang -target bpf -O2 -g -D__TARGET_ARCH_x86 -Wall -Wextra -Werror -Iinclude -Ibpf -c bpf/minisentinel.bpf.c -o build/minisentinel.bpf.o
bpftool gen skeleton build/minisentinel.bpf.o > build/minisentinel.skel.h
gcc -std=gnu11 -O2 -g -Wall -Wextra -Werror -Iinclude -Isrc -Ibuild src/main.c src/proc_tree.c src/rules.c -o build/minisentinel -lbpf -lelf -lz
gcc -std=gnu11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra -Werror -Iinclude -Isrc -Ibuild src/main.c src/proc_tree.c src/rules.c -o build/minisentinel-asan -fsanitize=address,undefined -lbpf -lelf -lz
gcc -std=gnu11 -O0 -g -Wall -Wextra -Werror -Iinclude -Isrc tests/test_replay.c src/proc_tree.c src/rules.c -o build/test_replay
```

### Command 2: Inspect BPF ELF Sections in `build/minisentinel.bpf.o`
```bash
readelf -SW build/minisentinel.bpf.o
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
Section Headers:
  [Nr] Name                      Type            Address          Off    Size   ES Flg Lk Inf Al
  [ 0]                           NULL            0000000000000000 000000 000000 00      0   0  0
  [ 1] .strtab                   STRTAB          0000000000000000 0d29c8 000178 00      0   0  1
  [ 2] .text                     PROGBITS        0000000000000000 000040 000000 00  AX  0   0  4
  [ 3] tp_btf/sched_process_exec PROGBITS        0000000000000000 000040 000248 00  AX  0   0  8
  [ 4] tp_btf/sched_process_exit PROGBITS        0000000000000000 000288 0001e8 00  AX  0   0  8
  [ 5] tp_btf/sys_enter          PROGBITS        0000000000000000 000470 0002b8 00  AX  0   0  8
  [ 6] lsm/file_open             PROGBITS        0000000000000000 000728 000370 00  AX  0   0  8
  [ 7] license                   PROGBITS        0000000000000000 000a98 00000d 00  WA  0   0  1
  [ 8] .maps                     PROGBITS        0000000000000000 000aa8 000078 00  WA  0   0  8
  [ 9] .rodata                   PROGBITS        0000000000000000 000b20 000028 00   A  0   0  1
  [10] .BTF                      PROGBITS        0000000000000000 000b48 00d279 00      0   0  4
  [11] .BTF.ext                  PROGBITS        0000000000000000 00ddc4 000830 00      0   0  4
```

### Command 3: Verify Shared Library Dependencies Between Daemon Targets and Replay Harness
```bash
ldd build/minisentinel build/minisentinel-asan build/test_replay
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
build/minisentinel:
	linux-vdso.so.1 (0x00007ffd...)
	libbpf.so.1 => /lib/x86_64-linux-gnu/libbpf.so.1 (0x00007f...)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f...)
	libelf.so.1 => /lib/x86_64-linux-gnu/libelf.so.1 (0x00007f...)
	libz.so.1 => /lib/x86_64-linux-gnu/libz.so.1 (0x00007f...)
build/minisentinel-asan:
	linux-vdso.so.1 (0x00007ffd...)
	libasan.so.8 => /lib/x86_64-linux-gnu/libasan.so.8 (0x00007f...)
	libubsan.so.1 => /lib/x86_64-linux-gnu/libubsan.so.1 (0x00007f...)
	libbpf.so.1 => /lib/x86_64-linux-gnu/libbpf.so.1 (0x00007f...)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f...)
build/test_replay:
	linux-vdso.so.1 (0x00007ffd...)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f...)
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** Trace how `do_skeleton()` in `tools/bpf/bpftool/gen.c` and `bpf_object__open_skeleton()` in `tools/lib/bpf/libbpf.c` handle `.rodata` and `.bss` data sections via `mmap()` onto a kernel `BPF_MAP_TYPE_ARRAY` freezeable map (`BPF_F_RDONLY_PROG`), and explain the exact condition under which the kernel verifier allows dead-branch elimination on a `const volatile` variable stored in `.rodata`.
2. **[ABI / Memory-Layout / Verifier Register Trap]:** When `clang -target bpf` compiles a program on an `x86_64` host without `-mcpu=v3` or `-mcpu=v4`, which BPF ISA version (v1, v2, v3, or v4) does Clang 18 emit by default, how does the absence of 32-bit sign-extension or signed division instructions affect code generation for `ms_s32` fields (`open_dfd`, `open_flags`), and how do zero-extension subregister writes (`w0 = w1`) interact with the upper 32 bits of `R0` inside `kernel/bpf/verifier.c`?
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** During `make test-live`, `build/minisentinel-asan` runs with LeakSanitizer enabled (`ASAN_OPTIONS=detect_leaks=1`). When `SIGTERM` interrupts `ring_buffer__poll()`, what happens inside `libasan`'s `StopTheWorld()` `clone(..., CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_UNTRACED)` tracer thread if an eBPF program attached to `tp_btf/sched_process_exit` or `tp_btf/sys_enter` fires on that tracer thread while the ring buffer is being drained or unmapped?
4. **[Adversarial Evasion / Bypass Mechanic]:** Given that `bpf/vmlinux.h` is dumped once at build time while CO-RE relocations are resolved at daemon load time against `/sys/kernel/btf/vmlinux`, how could an adversary with access to an unprivileged user namespace or custom kernel module exploit BTF type-ID resolution or `bpf_core_field_exists()` fallbacks if a security monitor relies on soft CO-RE existence checks rather than failing closed on missing kernel fields?

---

# MiniSentinel Deep-Dive — Chapter 02: `include/common.h`

## 1. The Systems / Kernel Problem This File Solves

When a kernel eBPF program reserves a record in a `BPF_MAP_TYPE_RINGBUF` map via `bpf_ringbuf_reserve(&events, sizeof(struct ms_event), 0)`, it writes raw bytes directly into a kernel memory page that is simultaneously memory-mapped (`mmap()`) read-only into the userspace daemon's virtual address space. There is no serialization layer (no Protocol Buffers, no Netlink TLV encoding, no XDR marshaling) between the kernel producer and the userspace consumer: userspace simply casts the ring-buffer data pointer `void *data` directly to `const struct ms_event *` (`src/main.c:127`).

This zero-copy architecture creates three acute systems hazards that `include/common.h` must solve:

1. **Dual-Toolchain Header Conflict (`vmlinux.h` vs `<stdint.h>`):** The eBPF translation unit (`bpf/minisentinel.bpf.c`) includes `bpf/vmlinux.h`, which defines every kernel type (`__u64`, `__u32`, `__s32`, `__u8`, `uint64_t`) from the kernel's BTF graph. Including glibc's `<stdint.h>` or `<stddef.h>` alongside `vmlinux.h` triggers redefinition conflicts. Conversely, userspace C files (`src/*.c`, `tests/test_replay.c`) do not include `vmlinux.h` and require standard ISO C headers.
2. **Cross-Compiler Struct Alignment & Implicit Padding Drift:** If a C struct orders narrow fields (such as a 1-byte `uint8_t type`) before wider fields (such as an 8-byte `uint64_t ts_ns`), the compiler silently inserts 7 bytes of unnamed internal padding to align the 8-byte field on an 8-byte boundary. If `clang -target bpf` and `gcc` ever disagree on field alignment or struct tail padding, every subsequent field read in userspace is shifted by 4 or 8 bytes, corrupting PIDs, UIDs, and file paths.
3. **Hash Table Key Corruption via Uninitialized Struct Padding:** In userspace, `uthash` computes bucket hashes (`HASH_JEN`) and tests key equality (`memcmp(&a, &b, sizeof(struct ms_proc_key))`) across the *entire* `sizeof(struct ms_proc_key)` byte range—including any compiler padding bytes. Making the 4-byte padding field explicit (`ms_u32 _pad;`) and enforcing `_Static_assert(sizeof(struct ms_proc_key) == 16)` makes the padding visible to the programmer and enforces the contract that every key instance must be cleared with `memset(&key, 0, sizeof(key))` before use.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 Preprocessor & Compiler Intrinsics
- **`#ifndef MINISENTINEL_COMMON_H` / `#define MINISENTINEL_COMMON_H` / `#endif` (Lines 1–2, 100):** Include guard preventing multiple-definition errors when `common.h` is transitively included through both `proc_tree.h` and `rules.h` in `src/main.c`.
- **`#ifdef __BPF__` (Line 10):** Predefined target macro automatically injected by Clang whenever `-target bpf` is passed on the command line. It partitions the translation unit between the eBPF target environment (lines 11–14) and the hosted `x86_64` userspace environment (lines 16–21).
- **`__builtin_offsetof(type, member)` (Line 24):** Compiler intrinsic supported by both Clang and GCC that evaluates at compile time to an integer constant expression (`size_t`) representing the byte offset of `member` from the start of `type`, without requiring `<stddef.h>` to be included in the BPF build.
- **`_Static_assert(constant_expression, string_literal)` (Lines 61–78, 85–87, 95–98):** ISO C11 keyword evaluated during the semantic analysis phase of compilation. If `constant_expression` evaluates to `0`, compilation aborts immediately with `string_literal`.

### 2.2 Fixed-Width Integer Types & Little-Endian `x86_64` Representation
- **`ms_u64` (`__u64` / `uint64_t`):** Unsigned 64-bit integer (8 bytes, natural alignment 8 bytes, range `0` to `18,446,744,073,709,551,615`). Stored in little-endian byte order on `x86_64` and `bpfel` (least-significant byte at lowest memory address `offset + 0`, most-significant byte at `offset + 7`).
- **`ms_u32` (`__u32` / `uint32_t`):** Unsigned 32-bit integer (4 bytes, natural alignment 4 bytes, range `0` to `4,294,967,295`).
- **`ms_s32` (`__s32` / `int32_t`):** Two's-complement signed 32-bit integer (4 bytes, natural alignment 4 bytes, range `-2,147,483,648` to `2,147,483,647`). Required for `open_dfd` because `AT_FDCWD` is negative (`-100` = `0xffffff9c`), and for `open_flags`.
- **`ms_u8` (`__u8` / `uint8_t`):** Unsigned 8-bit integer (1 byte, natural alignment 1 byte, range `0` to `255`).
- **`(1U << 20)` (Line 28):** Bitwise left shift of the unsigned integer constant `1U` (`0x00000001`) by 20 bit positions, yielding `2^20 = 1,048,576` bytes (`0x00100000` = 1 MiB = 256 4-KiB hardware pages). The `U` suffix prevents undefined behavior from shifting into the sign bit of a signed `int`.

### 2.3 Natural Alignment & Struct Tail Padding Rules
Under both the System V AMD64 ABI and the eBPF C ABI:
1. Every scalar member of size $k \in \{1, 2, 4, 8\}$ bytes must sit at a byte offset divisible by $k$ ($\text{offset} \bmod k = 0$).
2. The alignment requirement of a `struct` is the maximum alignment requirement of any of its members ($\max(k_i)$).
3. The total `sizeof(struct)` is rounded up to the nearest multiple of the struct's alignment requirement so that in an array of structs, element `arr[1]` also satisfies every member's alignment.

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

### 3.1 `struct ms_event` Complete Byte Map (360 Bytes, 8-Byte Aligned)

```text
Byte Offset   0                   1                   2                   3
(Decimal)     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +---------------+---------------+---------------+---------------+
  0 ..  31   |     ts_ns     |   start_tick  |parent_start_tk|   open_arg4   |  (4 x 8B = 32B)
             +-------+-------+-------+-------+-------+-------+-------+-------+
 32 ..  63   | tgid  |  tid  | ppid  |  uid  |  gid  |sys_nr |open_df|open_fl|  (8 x 4B = 32B)
             +-+-----+-------+-------+-------+-------+-------+-------+-------+
             |t|    _pad[0..6] (7B)  |           comm[0..15] (16B)           |
 64 .. 103   |y+---------------------+---------------+-----------------------+  (1+7+16+16 = 40B)
             |p|     parent_comm[0..15] (16B)        |
             +-+-------------------------------------+-----------------------+
104 .. 359   |                                                               |
             |                       path[0..255] (256B)                     |  (256B)
             |                                                               |
             +---------------------------------------------------------------+
Total = 360 bytes (360 % 8 == 0; 0 implicit internal padding bytes; 0 implicit tail padding bytes)
```

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Endianness | Explicit / Implicit Padding |
|---|---|---:|---:|---:|---|---|
| `ts_ns` | `ms_u64` | `0` (`0x00`) | 8 | 8 | Little-endian | None |
| `start_tick` | `ms_u64` | `8` (`0x08`) | 8 | 8 | Little-endian | None |
| `parent_start_tick` | `ms_u64` | `16` (`0x10`) | 8 | 8 | Little-endian | None |
| `open_arg4` | `ms_u64` | `24` (`0x18`) | 8 | 8 | Little-endian | None |
| `tgid` | `ms_u32` | `32` (`0x20`) | 4 | 4 | Little-endian | None |
| `tid` | `ms_u32` | `36` (`0x24`) | 4 | 4 | Little-endian | None |
| `ppid` | `ms_u32` | `40` (`0x28`) | 4 | 4 | Little-endian | None |
| `uid` | `ms_u32` | `44` (`0x2c`) | 4 | 4 | Little-endian | None |
| `gid` | `ms_u32` | `48` (`0x30`) | 4 | 4 | Little-endian | None |
| `syscall_nr` | `ms_u32` | `52` (`0x34`) | 4 | 4 | Little-endian | None |
| `open_dfd` | `ms_s32` | `56` (`0x38`) | 4 | 4 | Little-endian (2's comp) | None |
| `open_flags` | `ms_s32` | `60` (`0x3c`) | 4 | 4 | Little-endian (2's comp) | None |
| `type` | `ms_u8` | `64` (`0x40`) | 1 | 1 | Byte | Followed by explicit `_pad[7]` |
| `_pad` | `ms_u8[7]` | `65` (`0x41`) | 7 | 1 | Byte array | **Explicit 7-byte pad** aligning offset 72 to 8 B |
| `comm` | `char[16]` | `72` (`0x48`) | 16 | 1 | NUL-term ASCII | None |
| `parent_comm` | `char[16]` | `88` (`0x58`) | 16 | 1 | NUL-term ASCII | None |
| `path` | `char[256]` | `104` (`0x68`) | 256 | 1 | NUL-term UTF-8/ASCII | Ends at 360 (`360 % 8 == 0`, 0 tail pad) |

**Cache-Line Footprint (64-Byte `x86_64` L1d Cache Lines):**
- **Cache Line 0 (`0..63`):** Holds all 12 scalar metadata fields (`ts_ns` through `open_flags`). A single 64-byte L1d cache line fill loads every numeric identifier and timestamp for the event.
- **Cache Line 1 (`64..127`):** Holds `type`, `_pad[7]`, `comm[16]`, `parent_comm[16]`, and the first 24 bytes of `path` (`path[0..23]`). Notice that short paths (such as `"/bin/sh"` or `"/etc/shadow"`) reside completely inside Cache Line 1!
- **Cache Lines 2–5 (`128..359`):** Hold `path[24..255]`.

### 3.2 `struct ms_config` Complete Byte Map (8 Bytes, 4-Byte Aligned)

```text
Byte Offset:  0       1       2       3       4       5       6       7
             +-------------------------------+-------------------------------+
             |          enforce_lsm          |           self_tgid           |
             +-------------------------------+-------------------------------+
```

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Endianness | Explicit / Implicit Padding |
|---|---|---:|---:|---:|---|---|
| `enforce_lsm` | `ms_u32` | `0` (`0x00`) | 4 | 4 | Little-endian | None |
| `self_tgid` | `ms_u32` | `4` (`0x04`) | 4 | 4 | Little-endian | None (`8 % 4 == 0`, 0 tail pad) |

### 3.3 `struct ms_proc_key` Complete Byte Map (16 Bytes, 8-Byte Aligned)

```text
Byte Offset:  0   1   2   3   4   5   6   7   8   9  10  11  12  13  14  15
             +-------------------------------+---------------+---------------+
             |          start_tick           |     tgid      |     _pad      |
             +-------------------------------+---------------+---------------+
```

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Endianness | Explicit / Implicit Padding |
|---|---|---:|---:|---:|---|---|
| `start_tick` | `ms_u64` | `0` (`0x00`) | 8 | 8 | Little-endian | None |
| `tgid` | `ms_u32` | `8` (`0x08`) | 4 | 4 | Little-endian | None |
| `_pad` | `ms_u32` | `12` (`0x0c`) | 4 | 4 | Little-endian | **Explicit 4-byte tail pad** so `sizeof == 16` |

> **Why `_pad` at offset 12 is critical:** Because `start_tick` has 8-byte alignment, the struct's alignment requirement is 8 bytes. Without `_pad`, the compiler would still round `sizeof(struct ms_proc_key)` from 12 bytes up to 16 bytes by inserting 4 unnamed tail-padding bytes at offsets `12..15`. Under C11 §6.2.6.1p6, reading or copying a struct by value or initializing fields individually leaves unnamed padding bytes with indeterminate values. Making `_pad` explicit and zeroing the entire 16-byte struct via `memset(&key, 0, sizeof(key))` guarantees deterministic `uthash` hashes.

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Lines 1–22: Include Guards & Dual-Target Type Definitions
```c
1: #ifndef MINISENTINEL_COMMON_H
2: #define MINISENTINEL_COMMON_H
3: 
4: /*
5:  * Shared kernel/userspace ABI. Fields are ordered by descending alignment with
6:  * explicit padding so clang (-target bpf) and gcc produce identical layouts.
7:  * Composite uthash keys (struct ms_proc_key) must be memset-zeroed before use.
8:  */
9: 
10: #ifdef __BPF__
11: typedef __u64 ms_u64;
12: typedef __u32 ms_u32;
13: typedef __s32 ms_s32;
14: typedef __u8  ms_u8;
15: #else
16: #include <stddef.h>
17: #include <stdint.h>
18: typedef uint64_t ms_u64;
19: typedef uint32_t ms_u32;
20: typedef int32_t  ms_s32;
21: typedef uint8_t  ms_u8;
22: #endif
```
- **(a) Syntax & Mechanics:** Maps `ms_u64`, `ms_u32`, `ms_s32`, and `ms_u8` to the kernel BTF types (`__u64`, `__u32`, `__s32`, `__u8` from `bpf/vmlinux.h`) when `__BPF__` is defined, and to ISO C99 fixed-width types (`uint64_t`, `uint32_t`, `int32_t`, `uint8_t` from `<stdint.h>`) in userspace.
- **(b) Runtime State:** Pure compile-time type aliases; zero runtime storage. On `x86_64` Linux, `__u64` is `unsigned long long` (8 bytes) while `uint64_t` is `unsigned long` (8 bytes). Using `uint64_t` in userspace allows `<inttypes.h>` format specifiers (`PRIu64` = `"lu"`) to pass `-Wformat -Werror` cleanly under `gcc`.
- **(c) Engineering Rationale:** Avoids header collisions between `vmlinux.h` and glibc while preserving identical bit widths and alignments.

### Lines 24–32: Offset Macro, Buffer Sizes, Syscall Numbers & Canary Constant
```c
24: #define MS_OFFSETOF(type, member) __builtin_offsetof(type, member)
25: 
26: #define MS_COMM_LEN        16
27: #define MS_PATH_LEN        256
28: #define MS_RINGBUF_SIZE    (1U << 20)
29: #define MS_NR_OPENAT       257
30: #define MS_NR_OPENAT2      437
31: #define MS_LSM_CANARY_PATH "/tmp/minisentinel_test/lsm_blocked_file"
32: #define MS_LSM_CANARY_LEN  39
```
- **(a) Syntax & Mechanics:**
  - `MS_OFFSETOF` wraps `__builtin_offsetof`.
  - `MS_COMM_LEN` is `16`, matching `TASK_COMM_LEN` in Linux `v6.8` `include/linux/sched.h` (15 characters plus trailing `'\0'`).
  - `MS_PATH_LEN` is `256` bytes.
  - `MS_RINGBUF_SIZE` is `1,048,576` bytes (`1 MiB`), satisfying `kernel/bpf/ringbuf.c`'s requirement that ring-buffer `max_entries` be a power-of-two multiple of `PAGE_SIZE` (`4096`).
  - `MS_NR_OPENAT` (`257`) and `MS_NR_OPENAT2` (`437`) match the `x86_64` syscall table (`arch/x86/entry/syscalls/syscall_64.tbl`).
  - `MS_LSM_CANARY_PATH` is a 39-character string literal (`MS_LSM_CANARY_LEN = 39`, occupying 40 bytes with NUL terminator).
- **(b) Runtime State:** Preprocessor constants substituted directly into map definitions and instruction immediates.
- **(c) Engineering Rationale:** Centralizes all protocol constants so BPF and userspace never diverge on buffer dimensions or syscall numbers.

### Lines 34–39: Event Type Discriminator Enum
```c
34: enum ms_event_type {
35:     MS_EVENT_EXEC     = 1,
36:     MS_EVENT_EXIT     = 2,
37:     MS_EVENT_OPENAT   = 3,
38:     MS_EVENT_LSM_DENY = 4,
39: };
```
- **(a) Syntax & Mechanics:** Defines integer constants `1..4` identifying the event kind. Note that in `struct ms_event` (line 54), the discriminator is stored in a fixed-width `ms_u8 type` field rather than `enum ms_event_type`, preventing any ambiguity over `sizeof(enum)`.
- **(b) Runtime State:** Stored at byte offset `64` (`e->type`) of every ring-buffer record; dispatched via `switch (ev->type)` in `src/rules.c:309`.
- **(c) Engineering Rationale:** Starting enum values at `1` ensures an accidentally zeroed record (`type == 0`) is never misinterpreted as a valid `EXEC` event.

### Lines 41–78: `struct ms_event` Definition & Compile-Time Layout Proofs
```c
41: struct ms_event {
42:     ms_u64 ts_ns;
43:     ms_u64 start_tick;
44:     ms_u64 parent_start_tick;
45:     ms_u64 open_arg4; /* openat: mode; openat2: open_how size (x86_64 r10) */
46:     ms_u32 tgid;
47:     ms_u32 tid;
48:     ms_u32 ppid;
49:     ms_u32 uid;
50:     ms_u32 gid;
51:     ms_u32 syscall_nr;
52:     ms_s32 open_dfd;
53:     ms_s32 open_flags;
54:     ms_u8  type;
55:     ms_u8  _pad[7];
56:     char   comm[MS_COMM_LEN];
57:     char   parent_comm[MS_COMM_LEN];
58:     char   path[MS_PATH_LEN];
59: };
60: 
61: _Static_assert(sizeof(struct ms_event) == 360, "ms_event size");
62: _Static_assert(MS_OFFSETOF(struct ms_event, ts_ns) == 0, "ts_ns");
63: _Static_assert(MS_OFFSETOF(struct ms_event, start_tick) == 8, "start_tick");
64: _Static_assert(MS_OFFSETOF(struct ms_event, parent_start_tick) == 16, "parent_start_tick");
65: _Static_assert(MS_OFFSETOF(struct ms_event, open_arg4) == 24, "open_arg4");
66: _Static_assert(MS_OFFSETOF(struct ms_event, tgid) == 32, "tgid");
67: _Static_assert(MS_OFFSETOF(struct ms_event, tid) == 36, "tid");
68: _Static_assert(MS_OFFSETOF(struct ms_event, ppid) == 40, "ppid");
69: _Static_assert(MS_OFFSETOF(struct ms_event, uid) == 44, "uid");
70: _Static_assert(MS_OFFSETOF(struct ms_event, gid) == 48, "gid");
71: _Static_assert(MS_OFFSETOF(struct ms_event, syscall_nr) == 52, "syscall_nr");
72: _Static_assert(MS_OFFSETOF(struct ms_event, open_dfd) == 56, "open_dfd");
73: _Static_assert(MS_OFFSETOF(struct ms_event, open_flags) == 60, "open_flags");
74: _Static_assert(MS_OFFSETOF(struct ms_event, type) == 64, "type");
75: _Static_assert(MS_OFFSETOF(struct ms_event, _pad) == 65, "_pad");
76: _Static_assert(MS_OFFSETOF(struct ms_event, comm) == 72, "comm");
77: _Static_assert(MS_OFFSETOF(struct ms_event, parent_comm) == 88, "parent_comm");
78: _Static_assert(MS_OFFSETOF(struct ms_event, path) == 104, "path");
```
- **(a) Syntax & Mechanics:** Declares the 360-byte wire record and immediately follows it with 18 `_Static_assert` statements checking `sizeof(struct ms_event) == 360` and the exact byte offset of every single member (`0` through `104`).
- **(b) Runtime State:** When `bpf_ringbuf_reserve(&events, sizeof(*e), 0)` runs in the kernel (`kernel/bpf/ringbuf.c:__bpf_ringbuf_reserve()`), the kernel allocates an 8-byte ring-buffer record header (`struct bpf_ringbuf_hdr`, aligned to 8 bytes) followed by 360 bytes of payload (`368` bytes total per slot). Because `360` is divisible by 8, the next ring-buffer record header immediately follows without wasted ring-buffer alignment slack.
- **(c) Engineering Rationale:** Any future edit that inserts or reorders a field without updating the layout fails compilation immediately in both `clang` and `gcc`.

### Lines 80–98: `struct ms_config` & `struct ms_proc_key` Definitions and Assertions
```c
80: struct ms_config {
81:     ms_u32 enforce_lsm;
82:     ms_u32 self_tgid;
83: };
84: 
85: _Static_assert(sizeof(struct ms_config) == 8, "ms_config size");
86: _Static_assert(MS_OFFSETOF(struct ms_config, enforce_lsm) == 0, "enforce_lsm");
87: _Static_assert(MS_OFFSETOF(struct ms_config, self_tgid) == 4, "self_tgid");
88: 
89: struct ms_proc_key {
90:     ms_u64 start_tick;
91:     ms_u32 tgid;
92:     ms_u32 _pad;
93: };
94: 
95: _Static_assert(sizeof(struct ms_proc_key) == 16, "ms_proc_key size");
96: _Static_assert(MS_OFFSETOF(struct ms_proc_key, start_tick) == 0, "key.start_tick");
97: _Static_assert(MS_OFFSETOF(struct ms_proc_key, tgid) == 8, "key.tgid");
98: _Static_assert(MS_OFFSETOF(struct ms_proc_key, _pad) == 12, "key._pad");
```
- **(a) Syntax & Mechanics:**
  - `struct ms_config` (lines 80–83) defines the 8-byte value stored at index `0` of `cfg_map` (`BPF_MAP_TYPE_ARRAY`).
  - `struct ms_proc_key` (lines 89–93) defines the 16-byte composite key used by `uthash` in `src/proc_tree.c`.
- **(b) Runtime State:** `ms_config` resides in kernel array map memory and is populated once by `bpf_map_update_elem()` before probes attach (`src/main.c:250`). `ms_proc_key` resides at offset `0` of every heap-allocated `struct ms_proc_entry` in userspace and on the userspace stack during lookups.
- **(c) Engineering Rationale:** Locks down both the userspace->kernel configuration ABI and the composite hash-table key layout with compile-time assertions.

---

## 5. Concrete Execution Trace & Decoded Expected Output

Below is a concrete little-endian memory dump of the first 152 bytes (`0x00..0x97`) of a 360-byte `struct ms_event` written by `handle_sys_enter` during the live E2E test (`ms_open_probe` invoking `SYS_openat2` on `"/tmp/minisentinel_test/secret/dummy_cred"`):

```text
Offset(Hex)  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  Decoded Fields
---------------------------------------------------------------------------------------------------------
0x00000000   be b0 46 66 2b 0d 00 00  00 d4 c3 65 2b 0d 00 00  ts_ns=14477482199698 | start_tick=14477481948160
0x00000010   80 9a 21 5d 2b 0d 00 00  18 00 00 00 00 00 00 00  parent_start_tick=... | open_arg4=24 (0x18)
0x00000020   46 0c 00 00 46 0c 00 00  0c 0c 00 00 00 00 00 00  tgid=3142 | tid=3142 | ppid=3084 | uid=0
0x00000030   00 00 00 00 b5 01 00 00  9c ff ff ff 00 00 00 00  gid=0 | syscall_nr=437 | open_dfd=-100 | flags=0
0x00000040   03 00 00 00 00 00 00 00  6d 73 5f 6f 70 65 6e 5f  type=3(OPENAT) | _pad[7]=0 | comm="ms_open_"
0x00000050   70 72 6f 62 65 00 00 00  62 61 73 68 00 00 00 00  "probe\0\0\0" | parent_comm="bash\0\0\0\0"
0x00000060   00 00 00 00 00 00 00 00  2f 74 6d 70 2f 6d 69 6e  "\0\0\0\0\0\0\0\0" | path="/tmp/min"
0x00000070   69 73 65 6e 74 69 6e 65  6c 5f 74 65 73 74 2f 73  "isentinel_test/s"
0x00000080   65 63 72 65 74 2f 64 75  6d 6d 79 5f 63 72 65 64  "ecret/dummy_cred"
0x00000090   00 ...                                            "\0"
```

Field-by-field decoding from raw bytes:
- `0x00..0x07` (`be b0 46 66 2b 0d 00 00`): Little-endian `uint64_t` = `0x00000d2b6646b0be` = `14,477,482,199,698` ns since boot.
- `0x18..0x1f` (`18 00 00 00 00 00 00 00`): `open_arg4 = 24` (`sizeof(struct open_how)` read from `r10` via `PT_REGS_PARM4_CORE_SYSCALL`).
- `0x20..0x23` (`46 0c 00 00`): `tgid = 0x00000c46 = 3142`.
- `0x34..0x37` (`b5 01 00 00`): `syscall_nr = 0x000001b5 = 437` (`__NR_openat2`).
- `0x38..0x3b` (`9c ff ff ff`): Signed 32-bit two's-complement `0xffffff9c = -100` (`AT_FDCWD`).
- `0x40` (`03`): `type = MS_EVENT_OPENAT` (`3`).
- `0x41..0x47` (`00 00 00 00 00 00 00`): `_pad[0..6]` explicitly zeroed by `__builtin_memset(e, 0, 104)`.

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Error, Truncation (`PATH_TRUNCATED`), and `-EFAULT` Representation in the ABI
- **`[BUG FOUND at lines 41–59]` (Missing `path_truncated` / `read_err` Telemetry Fields in `struct ms_event`):**
  `struct ms_event` reserves 7 explicit padding bytes (`ms_u8 _pad[7];` at line 55) that are unconditionally zeroed, but defines no `flags` or `path_err` field to indicate when:
  1. `bpf_probe_read_user_str()` or `bpf_probe_read_kernel_str()` truncates a path whose length is `>= MS_PATH_LEN` (`256` bytes), or
  2. `bpf_probe_read_user_str()` fails with `-EFAULT` (`-14`) on an unmapped user page.
  Using just 1 of the 7 `_pad` bytes for an `ms_u8 flags` bitmask (`MS_EV_F_PATH_TRUNCATED = 1 << 0`, `MS_EV_F_PATH_FAULT = 1 << 1`) and 2 bytes for `ms_s16 path_ret` would preserve the exact 360-byte struct size while surfacing truncation and fault telemetry to userspace.

### 6.2 Struct Padding, `_Static_assert`, and Kernel/Userspace ABI Alignment
- Every field in `struct ms_event`, `struct ms_config`, and `struct ms_proc_key` is ordered by descending alignment (`8 -> 4 -> 1`), all padding bytes are explicit (`_pad[7]` and `_pad`), and all 25 `_Static_assert` checks verify exact `sizeof` and `offsetof` parity across both compilers.

### 6.3 Locked Roadmap Invariants Audit
- **`[BUG FOUND at lines 34–39]` (Missing `MS_EVENT_FORK` in `enum ms_event_type`):**
  ```c
  34: enum ms_event_type {
  35:     MS_EVENT_EXEC     = 1,
  36:     MS_EVENT_EXIT     = 2,
  37:     MS_EVENT_OPENAT   = 3,
  38:     MS_EVENT_LSM_DENY = 4,
  39: };
  ```
  The locked architecture invariants require a `sched_process_fork` hook to track intermediate forked processes before or without `execve()`. `enum ms_event_type` has no `MS_EVENT_FORK` variant.
- **`[BUG FOUND at lines 41–59]` (Missing `cpu_seq` and `cpu_id` in `struct ms_event` for `S_c = R_c + D_c` Loss Accounting):**
  The locked Loss Accounting invariant requires each ring-buffer event to carry the originating CPU ID and a per-CPU sequence number (`cpu_seq`, atomically incremented *before* `bpf_ringbuf_reserve`) so userspace can verify the exact conservation identity $\sum_c S_c = \sum_c R_c + \sum_c D_c$ and distinguish interior ring-buffer drops from trailing drops at shutdown. `struct ms_event` lacks both `cpu_seq` and `cpu_id`.
- **`[BUG FOUND at lines 41–59]` (Missing `old_pid` in `struct ms_event` for Non-Leader `execve` De-Threading):**
  When a non-leader thread (`pid != tgid`) calls `execve()`, the kernel's `de_thread()` function changes the calling task's `pid` to equal `tgid` before firing `trace_sched_process_exec(current, old_pid, bprm)`. Because `struct ms_event` has no `old_pid` field, `e->tgid` and `e->tid` are both equal to `tgid` at `sched_process_exec` time, and the pre-`de_thread()` `old_pid` cannot be transmitted to userspace.

### 6.4 eBPF Verifier Hygiene Impact of `include/common.h`
- `sizeof(struct ms_event)` is `360` bytes. If a developer ever allocates `struct ms_event ev;` on the eBPF stack instead of reserving it in the ring buffer via `bpf_ringbuf_reserve()`, it consumes `360 / 512 = 70.3%` of the total 512-byte eBPF stack budget, leaving only 152 bytes for register spills and helper frames.

---

## 7. Failure Modes, Verifier Landmines & Security Limits

1. **Path Truncation Evasion (`MS_PATH_LEN = 256` vs Linux `PATH_MAX = 4096`):** Linux allows pathnames up to `PATH_MAX = 4096` bytes (`include/uapi/linux/limits.h`). Because `path[MS_PATH_LEN]` is 256 bytes, `bpf_probe_read_user_str(e->path, 256, user_path)` reads at most 255 characters plus a trailing `'\0'`. While prefix matching (`strncmp(ev->path, pfx, len)`) in R4 still succeeds if the sensitive prefix is shorter than 255 bytes, an adversary creating deep directory traversal paths (`./././...` or long symlink chains) longer than 255 bytes will have the target filename suffix silently truncated off the end of `e->path`.
2. **`MS_COMM_LEN = 16` (`TASK_COMM_LEN`) Command Name Truncation:** Kernel `task_struct->comm` stores at most 15 ASCII characters plus `'\0'`. Any service or parent process name longer than 15 characters passed via `--service` or `--allow-parent` will never match `ev->comm` or `ev->parent_comm` unless truncated to 15 characters.
3. **Dirty Stack Padding in `struct ms_proc_key`:** If any future caller in `src/proc_tree.c` initializes a stack variable via `struct ms_proc_key k; k.start_tick = t; k.tgid = p;` without setting `k._pad = 0` or calling `memset(&k, 0, sizeof(k))`, the 4 bytes at offset `12..15` will contain stack garbage, causing `HASH_FIND` in `uthash` to compute a bogus bucket hash and miss existing process entries (and triggering an uninitialized-value error under `valgrind --track-origins=yes`).

---

## 8. Primary Sources & References

- **Specifications & Books:**
  - H.J. Lu, Michael Matz, Jan Hubicka, Andreas Jaeger, Mark Mitchell, *System V Application Binary Interface: AMD64 Architecture Processor Supplement* (Section 3.1.2: "Data Representation — Fundamental Types and Aggregates and Unions").
  - Remzi H. Arpaci-Dusseau and Andrea C. Arpaci-Dusseau, *Operating Systems: Three Easy Pieces* (*OSTEP*), Chapter 5: "Interlude: Process API" (PIDs, parent-child process lineage).
  - Robert Love, *Linux Kernel Development*, 3rd Edition (Addison-Wesley, 2010), Chapter 3: "Process Management" (`struct task_struct`, `tgid` vs `pid`, `real_parent`).
- **Man Pages:**
  - `openat(2)` and `openat2(2)` manual pages (`AT_FDCWD = -100`, `struct open_how` and `size` argument).
  - `proc_pid_stat(5)` manual page (`comm` 16-byte limit and `starttime`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `include/linux/sched.h`, macro `TASK_COMM_LEN` (`16`) and `struct task_struct` members `pid`, `tgid`, `real_parent`, `start_boottime`, `comm`.
  - `arch/x86/entry/syscalls/syscall_64.tbl`, entries `257` (`openat`) and `437` (`openat2`).
  - `kernel/bpf/ringbuf.c`, struct `bpf_ringbuf_hdr` and function `__bpf_ringbuf_reserve()` (8-byte header + 8-byte aligned record reservation).

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Verify Compiled DWARF/BTF Struct Layouts with `pahole`
```bash
pahole -C ms_event,ms_config,ms_proc_key build/minisentinel
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
struct ms_event {
	ms_u64                     ts_ns;                /*     0     8 */
	ms_u64                     start_tick;           /*     8     8 */
	ms_u64                     parent_start_tick;    /*    16     8 */
	ms_u64                     open_arg4;            /*    24     8 */
	ms_u32                     tgid;                 /*    32     4 */
	ms_u32                     tid;                  /*    36     4 */
	ms_u32                     ppid;                 /*    40     4 */
	ms_u32                     uid;                  /*    44     4 */
	ms_u32                     gid;                  /*    48     4 */
	ms_u32                     syscall_nr;           /*    52     4 */
	ms_s32                     open_dfd;             /*    56     4 */
	ms_s32                     open_flags;           /*    60     4 */
	/* --- cacheline 1 boundary (64 bytes) --- */
	ms_u8                      type;                 /*    64     1 */
	ms_u8                      _pad[7];              /*    65     7 */
	char                       comm[16];             /*    72    16 */
	char                       parent_comm[16];      /*    88    16 */
	char                       path[256];            /*   104   256 */

	/* size: 360, cachelines: 6, members: 17 */
	/* last cacheline: 40 bytes */
};
struct ms_config {
	ms_u32                     enforce_lsm;          /*     0     4 */
	ms_u32                     self_tgid;            /*     4     4 */

	/* size: 8, cachelines: 1, members: 2 */
	/* last cacheline: 8 bytes */
};
struct ms_proc_key {
	ms_u64                     start_tick;           /*     0     8 */
	ms_u32                     tgid;                 /*     8     4 */
	ms_u32                     _pad;                 /*    12     4 */

	/* size: 16, cachelines: 1, members: 3 */
	/* last cacheline: 16 bytes */
};
```

### Command 2: Cross-Check BPF Object BTF Struct Offsets in `build/minisentinel.bpf.o`
```bash
bpftool btf dump file build/minisentinel.bpf.o | grep -A 20 "STRUCT 'ms_event'"
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
[19] STRUCT 'ms_event' size=360 vlen=17
	'ts_ns' type_id=14 bits_offset=0
	'start_tick' type_id=14 bits_offset=64
	'parent_start_tick' type_id=14 bits_offset=128
	'open_arg4' type_id=14 bits_offset=192
	'tgid' type_id=9 bits_offset=256
	'tid' type_id=9 bits_offset=288
	'ppid' type_id=9 bits_offset=320
	'uid' type_id=9 bits_offset=352
	'gid' type_id=9 bits_offset=384
	'syscall_nr' type_id=9 bits_offset=416
	'open_dfd' type_id=22 bits_offset=448
	'open_flags' type_id=22 bits_offset=480
	'type' type_id=24 bits_offset=512
	'_pad' type_id=26 bits_offset=520
	'comm' type_id=29 bits_offset=576
	'parent_comm' type_id=29 bits_offset=704
	'path' type_id=32 bits_offset=832
```

### Command 3: Verify `x86_64` Syscall Numbers in Kernel Headers
```bash
grep -E "__NR_openat2?\b" /usr/include/x86_64-linux-gnu/asm/unistd_64.h
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
#define __NR_openat 257
#define __NR_openat2 437
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** In `kernel/bpf/ringbuf.c`, trace `__bpf_ringbuf_reserve()` and `bpf_ringbuf_commit()` to explain how `BPF_RINGBUF_BUSY_BIT` and `BPF_RINGBUF_DISCARD_BIT` are encoded inside the two 32-bit words (`len` and `pg_off`) of `struct bpf_ringbuf_hdr`, and explain what happens to subsequent committed records in the ring buffer if one CPU takes a long NMI or softirq delay between `bpf_ringbuf_reserve()` and `bpf_ringbuf_submit()`.
2. **[ABI / Memory-Layout / Verifier Register Trap]:** Suppose a developer defines a shared struct containing an `__u64` field at an unaligned 4-byte offset using `__attribute__((packed))`. Explain how the Linux `v6.8` eBPF verifier (`check_mem_access()` in `kernel/bpf/verifier.c`) validates unaligned pointer accesses on a map value pointer vs a `PTR_TO_BTF_ID` pointer, and why `BPF_MAP_TYPE_RINGBUF` guarantees 8-byte alignment for the payload pointer returned by `bpf_ringbuf_reserve()`.
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** Why is `task->start_boottime` (monotonic time including suspend, initialized in `kernel/fork.c:copy_process()` via `ktime_get_boottime_ns()`) strictly required over `task->start_time` (`ktime_get_ns()`) when matching against `/proc/[pid]/stat` field 22 (`starttime` in `fs/proc/array.c:do_task_stat()`), and under what exact `CLONE_THREAD` or `de_thread()` scenario can two distinct kernel `task_struct` allocations share an identical `(tgid, start_boottime)` pair?
4. **[Adversarial Evasion / Bypass Mechanic]:** On an `x86_64` kernel compiled with `CONFIG_IA32_EMULATION=y`, an attacker can invoke 32-bit compatibility-mode system calls via `int $0x80` or a 32-bit code segment selector (`__USER32_CS`), where the 32-bit syscall number for `open` is `5` and `openat` is `295` (while `257` is `remap_file_pages` in `syscall_32.tbl`). Trace how `handle_sys_enter` in `bpf/minisentinel.bpf.c` behaves when an unprivileged 64-bit process executes a far jump into 32-bit compatibility mode to open `/etc/shadow`.

---

# MiniSentinel Deep-Dive — Chapter 03: `bpf/minisentinel.bpf.c` (and `bpf/vmlinux.h`)

## 1. The Systems / Kernel Problem This File Solves

`bpf/minisentinel.bpf.c` is the Ring 0 sensor plane of MiniSentinel. Running inside the Linux `v6.8` kernel's non-sleepable eBPF execution context, it must capture process creation/execution (`sched_process_exec`), process termination (`sched_process_exit`), pre-DAC file-open reconnaissance (`sys_enter` for `openat` and `openat2`), and optional post-DAC canary enforcement (`lsm/file_open`) while satisfying five unforgiving kernel constraints:

1. **The 512-Byte eBPF Stack Ceiling (`MAX_BPF_STACK = 512`):** Unlike standard kernel threads (which have 16 KiB stacks on `x86_64`), an eBPF program is restricted by `kernel/bpf/verifier.c` to a maximum stack frame of 512 bytes. Because `sizeof(struct ms_event) == 360` and `MS_PATH_LEN == 256`, allocating an event or a path scratch buffer on the stack would either overflow the stack outright or leave insufficient room for register spills. `bpf/minisentinel.bpf.c` solves this by reserving `struct ms_event` directly in the ring buffer (`bpf_ringbuf_reserve()`) and storing the `bpf_d_path()` buffer in a per-CPU array map (`path_scratch`).
2. **Static Verification by `kernel/bpf/verifier.c`:** Every pointer dereference in an eBPF program must be statically proven safe before the kernel JIT-compiles the bytecode into native `x86_64` machine code. Every map lookup (`bpf_map_lookup_elem()`) and ring-buffer allocation (`bpf_ringbuf_reserve()`) returns a nullable pointer (`PTR_MAYBE_NULL`) that must be checked against `NULL` before offset arithmetic, and every reserved ring-buffer slot must reach exactly one terminal `bpf_ringbuf_submit()` or `bpf_ringbuf_discard()` call across all control-flow paths.
3. **Ubuntu 24.04 `kernel.perf_event_paranoid = 4` Compatibility:** Traditional tracepoint programs (`SEC("tp/...")`) attach via the `perf_event_open()` syscall, which Ubuntu's custom `perf_event_paranoid = 4` lockdown rejects unless the caller holds `CAP_SYS_ADMIN`. By using BTF-typed raw tracepoints (`SEC("tp_btf/...")`), which attach via `BPF_RAW_TRACEPOINT_OPEN` (`kernel/bpf/syscall.c:bpf_raw_tracepoint_open()`), observability probes load and attach with only `CAP_BPF` and `CAP_PERFMON`.
4. **`x86_64` System Call Register Remapping (`%r10` vs `%rcx`):** On `x86_64`, the hardware `syscall` instruction clobbers `%rcx` with the user-space return `%rip`. The Linux kernel syscall ABI therefore passes the 4th system call argument (`mode` in `openat`, `size` in `openat2`) in `%r10` (`regs->r10`), whereas the System V userspace function-call ABI uses `%rcx` (`regs->cx`). Reading raw `PT_REGS_PARM4(regs)` reads `%rcx` (garbage user `%rip`); `bpf/minisentinel.bpf.c` uses `PT_REGS_PARM1..4_CORE_SYSCALL(regs)` to read `regs->r10` accurately.
5. **Pre-DAC vs. Post-DAC Hook Ordering:** When an unprivileged process probes `/etc/shadow` or a locked file, the kernel's Discretionary Access Control (DAC) check (`fs/namei.c:may_open()`) rejects the call with `-EACCES` before any post-DAC hook runs. Attaching to `sys_enter` captures the attempt *before* VFS path walk and DAC permission checks, while `lsm/file_open` (`security_file_open()`) executes *after* path resolution has populated `struct file->f_path` so `bpf_d_path()` can resolve the canonical mounted path.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 Sibling File `bpf/vmlinux.h` & CO-RE Relocation Mechanics
- **`bpf/vmlinux.h` (Line 2):** Generated from `/sys/kernel/btf/vmlinux`, this 139,343-line header wraps every kernel type definition in `#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)`. That attribute tells Clang to record a `.BTF.ext` CO-RE relocation entry for every struct member offset read via `BPF_CORE_READ`.
- **`BPF_CORE_READ(src, a, ...)` and `BPF_CORE_READ_STR_INTO(dst, src, a, ...)` (Lines 64–76, 95, 111):** Defined in `/usr/include/bpf/bpf_core_read.h`. For direct BTF pointers or chained pointers (such as `BPF_CORE_READ(parent, tgid)`), these macros emit `bpf_probe_read_kernel()` calls using CO-RE relocated field offsets so `libbpf` can patch the exact byte offset of `tgid`, `pid`, `start_boottime`, `real_parent`, `comm`, and `bprm->filename` for the running kernel at load time.

### 2.2 ELF Section Macros, Attributes & Atomic Builtins
- **`SEC("...")` (Lines 9, 16, 23, 30, 42, 81, 103, 121, 162):** Expands to `__attribute__((section("..."), used))`, placing a global variable or function into a dedicated ELF section in `build/minisentinel.bpf.o` and preventing the compiler from stripping it as dead code.
- **`char LICENSE[] SEC("license") = "Dual BSD/GPL";` (Line 9):** The kernel verifier (`kernel/bpf/verifier.c:check_helper_call()`) refuses to load any eBPF program that calls `gpl_only` helpers (`bpf_probe_read_kernel_str`, `bpf_d_path`, `bpf_get_current_task_btf`) or attaches to `tp_btf` / `lsm` hooks unless the ELF `"license"` section satisfies `license_is_gpl_compatible()` in `include/linux/license.h`.
- **`static __always_inline` (Line 44):** Expands to `static inline __attribute__((always_inline))`, forcing Clang to inline `reserve_event()` directly into each caller so no BPF-to-BPF subprogram call frame is created.
- **`__sync_fetch_and_add(cnt, 1)` (Line 54):** GCC/Clang atomic intrinsic that compiles to the 64-bit eBPF atomic add instruction (`*(u64 *)(rX + 0) += rY`, opcode `0xdb` = `BPF_STX | BPF_ATOMIC | BPF_DW` with `BPF_ADD`), which the `x86_64` BPF JIT lowers to `lock addq %rY, 0(%rX)`.
- **`__builtin_memset(dst, c, len)` & `__builtin_memcpy(dst, src, len)` (Lines 58, 192):** Compiler intrinsics that Clang expands inline into a sequence of 64-bit (`*(u64 *)`) and 8-bit (`*(u8 *)`) register-to-memory store instructions when `len` is a small compile-time constant (`104` bytes at line 58; `40` bytes at line 192).
- **`#pragma unroll` (Line 184):** Instructs Clang to completely unroll the 40-iteration canary comparison loop (`i = 0 .. 39`) into straight-line branch instructions so the verifier does not have to track loop back-edges.

### 2.3 The `BPF_PROG` Macro & `PT_REGS_PARM*_CORE_SYSCALL`
- **`BPF_PROG(name, args...)` (Lines 82, 104, 122, 163):** A `tp_btf` or `lsm` eBPF program receives a single pointer in register `R1`: `unsigned long long *ctx`, pointing to an array of 64-bit arguments on the kernel stack (`ctx[0]` = arg 1, `ctx[1]` = arg 2, `ctx[2]` = arg 3). `BPF_PROG` (defined in `/usr/include/bpf/bpf_tracing.h`) emits a wrapper function with signature `int name(unsigned long long *ctx)` that casts `ctx[0]`, `ctx[1]`, `ctx[2]` to the declared typed parameters and invokes a `static __always_inline` inner function `____name(unsigned long long *ctx, ...)`. Because `ctx` is passed to `____name`, lines 88, 108, 129, and 171 include `(void)ctx;` to satisfy `-Wunused-parameter -Werror`.
- **`PT_REGS_PARM1..4_CORE_SYSCALL(regs)` (Lines 139, 148–150):** Defined in `/usr/include/bpf/bpf_tracing.h` when `-D__TARGET_ARCH_x86` is set:
  - `PT_REGS_PARM1_CORE_SYSCALL(regs)` -> `BPF_CORE_READ(regs, di)` (`%rdi`)
  - `PT_REGS_PARM2_CORE_SYSCALL(regs)` -> `BPF_CORE_READ(regs, si)` (`%rsi`)
  - `PT_REGS_PARM3_CORE_SYSCALL(regs)` -> `BPF_CORE_READ(regs, dx)` (`%rdx`)
  - `PT_REGS_PARM4_CORE_SYSCALL(regs)` -> `BPF_CORE_READ(regs, r10)` (`%r10`, whereas `PT_REGS_PARM4_CORE` reads `regs->cx`!).

### 2.4 Kernel eBPF Helpers Used (`include/uapi/linux/bpf.h`)
- `bpf_ringbuf_reserve(&events, size, 0)` (helper `#131`): Atomically reserves `size` bytes in `events`. Returns a `PTR_TO_MEM | MEM_RINGBUF | PTR_MAYBE_NULL` in `R0`.
- `bpf_ringbuf_submit(e, 0)` (helper `#132`) / `bpf_ringbuf_discard(e, 0)` (helper `#133`): Clears `BPF_RINGBUF_BUSY_BIT` (and sets `BPF_RINGBUF_DISCARD_BIT` on discard) in the 8-byte record header and wakes `epoll` waiters.
- `bpf_map_lookup_elem(map, &key)` (helper `#1`): Returns a pointer to the map element for `key` (or `NULL`). For `BPF_MAP_TYPE_ARRAY` and `BPF_MAP_TYPE_PERCPU_ARRAY`, returns the element for index `0` on the current CPU.
- `bpf_ktime_get_ns()` (helper `#5`): Returns monotonic nanoseconds elapsed since boot (excluding system suspend), backed by `ktime_get_mono_fast_ns()`.
- `bpf_get_current_uid_gid()` (helper `#15`): Returns `(gid << 32) | uid` from `current_cred()` in `R0`.
- `bpf_get_current_pid_tgid()` (helper `#14`): Returns `((u64)current->tgid << 32) | (u32)current->pid` in `R0`.
- `bpf_get_current_task_btf()` (helper `#158`): Returns a trusted `PTR_TO_BTF_ID` pointing to `current` (`struct task_struct *`).
- `bpf_probe_read_kernel_str(dst, sz, unsafe_ptr)` (helper `#115`): Copies a NUL-terminated string of up to `sz` bytes from kernel address space with page-fault handler protection (`copy_from_kernel_nofault_str()`), returning the copied length including `'\0'` (`1..sz`) or a negative errno (`-EFAULT = -14`).
- `bpf_probe_read_user_str(dst, sz, unsafe_ptr)` (helper `#114`): Copies a NUL-terminated string of up to `sz` bytes from user address space with pagefault disabled (`strncpy_from_user_nofault()`), returning `1..sz` (including `'\0'`) or a negative errno (`-EFAULT = -14`).
- `bpf_d_path(path, buf, sz)` (helper `#147`): Resolves a kernel `struct path *` (`{ vfsmount, dentry }`) into a NUL-terminated mount-relative filesystem path inside `buf`, returning the length including `'\0'` or a negative errno. Restricted by `kernel/trace/bpf_trace.c:btf_allowlist_d_path` to specific BTF hooks including `security_file_open` (`lsm/file_open`).

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

### 3.1 BPF Maps & Local Struct Layout Table

| Map / Struct Symbol | Lines | BPF Map Type | Key Size | Value Type & Size | `max_entries` | Observed Kernel `memlock` | Purpose |
|---|---|---|---|---|---:|---:|---|
| `events` | 13–16 | `BPF_MAP_TYPE_RINGBUF` | `0 B` | Variable (`360 B` `struct ms_event` records) | `1,048,576` (1 MiB) | `1,065,368 B` | Lock-free MPSC kernel->user telemetry ring |
| `drop_cnt` | 18–23 | `BPF_MAP_TYPE_PERCPU_ARRAY` | `4 B` (`__u32`) | `8 B` (`__u64` per CPU) | `1` | `408 B` | Per-CPU counter incremented when `bpf_ringbuf_reserve()` returns `NULL` |
| `cfg_map` | 25–30 | `BPF_MAP_TYPE_ARRAY` | `4 B` (`__u32`) | `8 B` (`struct ms_config`) | `1` | `392 B` | Holds `enforce_lsm` and `self_tgid` at index `0` |
| `struct path_scratch_buf` | 33–35 | C struct | N/A | `char buf[256]` (`offset 0..255`, `sizeof == 256`, align `1`) | N/A | N/A | Map value wrapper for 256 B path buffer |
| `path_scratch` | 37–42 | `BPF_MAP_TYPE_PERCPU_ARRAY` | `4 B` (`__u32`) | `256 B` (`struct path_scratch_buf` per CPU) | `1` | `904 B` | Off-stack scratch buffer for `bpf_d_path()` in `lsm/file_open` |

### 3.2 `BPF_MAP_TYPE_RINGBUF` Internal Record Header & Reservation-Order Delivery

In Linux `v6.8` `kernel/bpf/ringbuf.c`, every call to `bpf_ringbuf_reserve(&events, 360, 0)` atomically advances `rb->prod_pos` by `368` bytes (`8 B header + 360 B payload`) and returns a pointer to offset `+8` (`Payload`):

```text
  Ring Buffer Data Page (Double-mapped in virtual memory for seamless wrap-around):
  +-----------------------+-----------------------+-----------------------------------------------+
  | Offset +0 (4 Bytes)   | Offset +4 (4 Bytes)   | Offset +8 .. +367 (360 Bytes)                 |
  | u32 len               | u32 pg_off            | struct ms_event e                             |
  +-----------------------+-----------------------+-----------------------------------------------+
  | Bit 31: BUSY_BIT (1)  | Page offset to        | Written in-place by reserve_event() and hook: |
  | Bit 30: DISCARD_BIT   | struct bpf_ringbuf    |   [0..103]:  zeroed + scalars + comm/pcomm    |
  | Bits 0..29: 360       |                       |   [104..359]: path[]                          |
  +-----------------------+-----------------------+-----------------------------------------------+

  State Transitions of u32 len (Offset +0):
   1. During bpf_ringbuf_reserve():  len = 360 | (1U << 31)  [BPF_RINGBUF_BUSY_BIT set; consumer stops here]
   2. On bpf_ringbuf_submit(e, 0):   smp_store_release(&hdr->len, 360)  [BUSY_BIT cleared; consumer reads record]
   3. On bpf_ringbuf_discard(e, 0):  smp_store_release(&hdr->len, 360 | (1U << 30)) [DISCARD_BIT set; consumer skips]
```

> **Critical Ordering Invariant:** Because `prod_pos` is incremented during `bpf_ringbuf_reserve()` (line 46) while `e->ts_ns = bpf_ktime_get_ns()` is sampled *after* reservation (line 59), two CPUs racing through `reserve_event()` can reserve slots in order $(\text{CPU}_0, \text{CPU}_1)$ but sample `bpf_ktime_get_ns()` in order $(\text{CPU}_1, \text{CPU}_0)$, or commit in reverse order. Consumers receive records strictly in **reservation order**, and cross-CPU timestamps are **not strictly monotonic**.

### 3.3 eBPF 512-Byte Stack Budget Across All 4 Programs

```text
  R10 (Frame Pointer: Top of 512-Byte eBPF Stack)
  +-------------------------------------------------------------------+  R10 + 0
  | __u32 zero = 0;                 (4 bytes at R10 - 4)              |
  | Callee-saved register spills    (R6, R7, R8, R9: 32 bytes)        |
  +-------------------------------------------------------------------+  R10 - 36
  |                                                                   |
  |                 476 Bytes of Unused Stack Headroom                |
  |     (Because struct ms_event [360 B] lives in ringbuf memory      |
  |      and path_scratch_buf [256 B] lives in per-CPU array memory!) |
  |                                                                   |
  +-------------------------------------------------------------------+  R10 - 512 (Hard Verifier Limit)
```

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Lines 1–11: SPDX Header, Kernel/Libbpf Includes, License & Error Constant
```c
1: // SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
2: #include "vmlinux.h"
3: #include <bpf/bpf_core_read.h>
4: #include <bpf/bpf_helpers.h>
5: #include <bpf/bpf_tracing.h>
6: 
7: #include "common.h"
8: 
9: char LICENSE[] SEC("license") = "Dual BSD/GPL";
10: 
11: #define MS_EACCES 13
```
- **(a) Syntax & Mechanics:** Includes `bpf/vmlinux.h` first (defining all kernel types), followed by libbpf's CO-RE (`bpf_core_read.h`), helper prototypes (`bpf_helpers.h`), and register/program macros (`bpf_tracing.h`), then `include/common.h`. Emits `"Dual BSD/GPL\0"` into `SEC("license")` and defines `MS_EACCES` (`13`, standard Linux `EACCES`).
- **(b) Runtime State:** `LICENSE` occupies 13 bytes in the ELF `license` section, read by `libbpf` and passed in `union bpf_attr.license` during `BPF_PROG_LOAD`.
- **(c) Engineering Rationale:** Avoids including `<errno.h>` from userspace glibc in a `-target bpf` compilation unit while providing the `-EACCES` return code for `lsm/file_open`.

### Lines 13–42: BTF-Defined Map Declarations (`events`, `drop_cnt`, `cfg_map`, `path_scratch`)
```c
13: struct {
14:     __uint(type, BPF_MAP_TYPE_RINGBUF);
15:     __uint(max_entries, MS_RINGBUF_SIZE);
16: } events SEC(".maps");
17: 
18: struct {
19:     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
20:     __uint(max_entries, 1);
21:     __type(key, __u32);
22:     __type(value, __u64);
23: } drop_cnt SEC(".maps");
24: 
25: struct {
26:     __uint(type, BPF_MAP_TYPE_ARRAY);
27:     __uint(max_entries, 1);
28:     __type(key, __u32);
29:     __type(value, struct ms_config);
30: } cfg_map SEC(".maps");
31: 
32: /* Per-CPU buffer for bpf_d_path() so 256 B paths never sit on the 512 B BPF stack. */
33: struct path_scratch_buf {
34:     char buf[MS_PATH_LEN];
35: };
36: 
37: struct {
38:     __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
39:     __uint(max_entries, 1);
40:     __type(key, __u32);
41:     __type(value, struct path_scratch_buf);
42: } path_scratch SEC(".maps");
```
- **(a) Syntax & Mechanics:** Uses libbpf's BTF map macros (`__uint(name, val)` expands to `int (*name)[val]`, and `__type(name, t)` expands to `typeof(t) *name`) inside anonymous structs placed in `SEC(".maps")`.
- **(b) Runtime State:** When `minisentinel_bpf__load()` runs in userspace, `libbpf` inspects the `.BTF` type information for each symbol in `.maps` and invokes `sys_bpf(BPF_MAP_CREATE, ...)` four times, creating kernel map FDs and patching their pseudo-imm64 `BPF_PSEUDO_MAP_FD` instructions into the BPF programs before calling `BPF_PROG_LOAD`.
- **(c) Engineering Rationale:** Using `BPF_MAP_TYPE_PERCPU_ARRAY` for `drop_cnt` and `path_scratch` gives each logical CPU its own private instance at index `0` because eBPF programs run with migration disabled (`migrate_disable()`).

### Lines 44–78: `reserve_event()` — Ring-Buffer Allocation, Zeroing & Task Lineage Capture
```c
44: static __always_inline struct ms_event *reserve_event(__u8 type, struct task_struct *task)
45: {
46:     struct ms_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
47:     struct task_struct *parent;
48:     __u64 uid_gid;
49:     __u32 zero = 0;
50: 
51:     if (!e) {
52:         __u64 *cnt = bpf_map_lookup_elem(&drop_cnt, &zero);
53:         if (cnt)
54:             __sync_fetch_and_add(cnt, 1);
55:         return NULL;
56:     }
57: 
58:     __builtin_memset(e, 0, MS_OFFSETOF(struct ms_event, path));
59:     e->ts_ns = bpf_ktime_get_ns();
60:     e->type = type;
61:     e->path[0] = '\0';
62: 
63:     uid_gid = bpf_get_current_uid_gid();
64:     e->tgid = BPF_CORE_READ(task, tgid);
65:     e->tid = BPF_CORE_READ(task, pid);
66:     e->uid = (__u32)uid_gid;
67:     e->gid = (__u32)(uid_gid >> 32);
68:     e->start_tick = BPF_CORE_READ(task, start_boottime);
69:     BPF_CORE_READ_STR_INTO(&e->comm, task, comm);
70: 
71:     parent = BPF_CORE_READ(task, real_parent);
72:     if (parent) {
73:         e->ppid = BPF_CORE_READ(parent, tgid);
74:         e->parent_start_tick = BPF_CORE_READ(parent, start_boottime);
75:         BPF_CORE_READ_STR_INTO(&e->parent_comm, parent, comm);
76:     }
77:     return e;
78: }
```
- **(a) Syntax & Mechanics:**
  - Line 46 calls `bpf_ringbuf_reserve(&events, 360, 0)`.
  - Lines 51–56 handle reservation failure (`!e`, when the 1 MiB ring buffer is full): looks up index `0` (`*(u32 *)(R10 - 4) = 0`) in `drop_cnt`, checks `if (cnt)` to satisfy the verifier's `PTR_TO_MAP_VALUE_OR_NULL` check, atomically increments `*cnt`, and returns `NULL`.
  - Line 58 zeroes the first `104` bytes of `*e` (`MS_OFFSETOF(struct ms_event, path)` = `104`), clearing all scalar fields, `_pad[7]`, `comm[16]`, and `parent_comm[16]`. Line 61 writes `'\0'` to `e->path[0]`.
  - Lines 63–76 populate task identity (`tgid`, `tid`, `uid`, `gid`, `start_boottime`, `comm`) and `real_parent` identity (`ppid`, `parent_start_tick`, `parent_comm`) via CO-RE reads.
- **(b) Runtime State (Registers & Verifier Tracking):**
  - On entry to `bpf_ringbuf_reserve`: `R1 = &events` (64-bit `ld_imm64` map pseudo-FD), `R2 = 360`, `R3 = 0`.
  - On return: `R0` holds `PTR_TO_MEM | MEM_RINGBUF | PTR_MAYBE_NULL` (size 360). After `if (!e)` branches away on `R0 == 0`, the verifier promotes the pointer (saved in callee-saved register `R6`) to a non-null `PTR_TO_MEM | MEM_RINGBUF` with valid offset range `[0, 359]` and assigns it a unique verifier reference ID (`ref_obj_id = N`) that *must* be released via `bpf_ringbuf_submit` or `bpf_ringbuf_discard` before program exit.
  - Stack usage: only 4 bytes (`__u32 zero = 0` at `R10 - 4`) plus temporary CO-RE read buffers reused at the same stack slot (`8` bytes).
- **(c) Engineering Rationale:** Centralizes ring-buffer allocation, header zeroing, drop counting, and parent/child lineage extraction into a single verifier-safe inlined helper.

### Lines 80–101: `handle_sched_process_exec` (`SEC("tp_btf/sched_process_exec")`)
```c
80: /* tp_btf attaches without perf_event_open(), working under perf_event_paranoid=4. */
81: SEC("tp_btf/sched_process_exec")
82: int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid,
83:              struct linux_binprm *bprm)
84: {
85:     struct ms_event *e;
86:     const char *filename;
87: 
88:     (void)ctx;
89:     (void)old_pid;
90: 
91:     e = reserve_event(MS_EVENT_EXEC, p);
92:     if (!e)
93:         return 0;
94: 
95:     filename = BPF_CORE_READ(bprm, filename);
96:     if (filename && bpf_probe_read_kernel_str(e->path, sizeof(e->path), filename) < 0)
97:         e->path[0] = '\0';
98: 
99:     bpf_ringbuf_submit(e, 0);
100:     return 0;
101: }
```
- **(a) Syntax & Mechanics:** Attaches to the kernel's `sched:sched_process_exec` tracepoint (`fs/exec.c:exec_binprm()`, which invokes `trace_sched_process_exec(current, old_pid, bprm)`). Reserves an `MS_EVENT_EXEC` record, reads the kernel pointer `bprm->filename` via `BPF_CORE_READ`, copies the NUL-terminated path from kernel memory into `e->path` via `bpf_probe_read_kernel_str()`, and commits the record via `bpf_ringbuf_submit(e, 0)`.
- **(b) Runtime State:** At the moment `trace_sched_process_exec` fires in `fs/exec.c:exec_binprm()`, `begin_new_exec()` has already completed: `current->comm` has been updated to the new binary basename (`__set_task_comm()`), credentials have been installed (`commit_creds()`), and `de_thread()` has morphed `current` into the thread-group leader (`p->pid == p->tgid`). `bprm->filename` points to a kernel-space `struct filename` string buffer allocated in `do_execveat_common()`, so `bpf_probe_read_kernel_str()` reads from pinned kernel slab memory (never page-faulting on user memory).
- **(c) Engineering Rationale:** Captures post-`begin_new_exec()` process identity and executable path for R1, R2, and R3.

### Lines 103–118: `handle_sched_process_exit` (`SEC("tp_btf/sched_process_exit")`)
```c
103: SEC("tp_btf/sched_process_exit")
104: int BPF_PROG(handle_sched_process_exit, struct task_struct *p)
105: {
106:     struct ms_event *e;
107: 
108:     (void)ctx;
109: 
110:     /* Ignore worker thread exits; only reap when thread-group leader exits. */
111:     if (BPF_CORE_READ(p, tgid) != BPF_CORE_READ(p, pid))
112:         return 0;
113: 
114:     e = reserve_event(MS_EVENT_EXIT, p);
115:     if (e)
116:         bpf_ringbuf_submit(e, 0);
117:     return 0;
118: }
```
- **(a) Syntax & Mechanics:** Attaches to `sched:sched_process_exit` (`kernel/exit.c:do_exit()`). Compares `p->tgid` against `p->pid`; if they differ, returns `0` immediately without reserving a ring-buffer slot. Otherwise reserves and submits an `MS_EVENT_EXIT` record.
- **(b) Runtime State:** `ctx[0]` (`p`) is a trusted `PTR_TO_BTF_ID` (`struct task_struct *`). Under `tp_btf`, `BPF_CORE_READ(p, tgid)` and `BPF_CORE_READ(p, pid)` are emitted by `bpf_probe_read_kernel` (or direct BTF load).
- **(c) Engineering Rationale:** Intended to avoid flooding the ring buffer and prematurely deleting a process entry when short-lived pthreads exit *(see Section 6.3 `[BUG FOUND at lines 103–118]` for the edge case where the leader thread exits before worker threads)*.

### Lines 120–159: `handle_sys_enter` (`SEC("tp_btf/sys_enter")`)
```c
120: /* Pre-DAC openat/openat2 telemetry; PT_REGS_PARM*_CORE_SYSCALL reads x86_64 r10 for arg4. */
121: SEC("tp_btf/sys_enter")
122: int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
123: {
124:     const struct ms_config *cfg;
125:     const char *user_path;
126:     struct ms_event *e;
127:     __u32 zero = 0, tgid;
128: 
129:     (void)ctx;
130: 
131:     if (id != MS_NR_OPENAT && id != MS_NR_OPENAT2)
132:         return 0;
133: 
134:     tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
135:     cfg = bpf_map_lookup_elem(&cfg_map, &zero);
136:     if (cfg && cfg->self_tgid == tgid)
137:         return 0;
138: 
139:     user_path = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
140:     if (!user_path)
141:         return 0;
142: 
143:     e = reserve_event(MS_EVENT_OPENAT, (struct task_struct *)bpf_get_current_task_btf());
144:     if (!e)
145:         return 0;
146: 
147:     e->syscall_nr = (__u32)id;
148:     e->open_dfd = (__s32)PT_REGS_PARM1_CORE_SYSCALL(regs);
149:     e->open_flags = (id == MS_NR_OPENAT) ? (__s32)PT_REGS_PARM3_CORE_SYSCALL(regs) : 0;
150:     e->open_arg4 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);
151: 
152:     if (bpf_probe_read_user_str(e->path, sizeof(e->path), user_path) <= 0) {
153:         bpf_ringbuf_discard(e, 0);
154:         return 0;
155:     }
156: 
157:     bpf_ringbuf_submit(e, 0);
158:     return 0;
159: }
```
- **(a) Syntax & Mechanics:**
  - Lines 131–132 filter the syscall number `id` (`ctx[1]`) against `MS_NR_OPENAT` (`257`) and `MS_NR_OPENAT2` (`437`), exiting immediately on all other syscalls.
  - Lines 134–137 exclude the MiniSentinel daemon's own TGID via `cfg_map[0].self_tgid`.
  - Lines 139–141 extract `arg2` (`const char __user *filename` from `regs->si`) via `PT_REGS_PARM2_CORE_SYSCALL(regs)` and return `0` if `NULL`.
  - Lines 143–150 reserve an `MS_EVENT_OPENAT` event, populate task lineage via `bpf_get_current_task_btf()`, and read `dfd` (`regs->di`), `flags` (`regs->dx` for `openat`, `0` for `openat2`), and `arg4` (`regs->r10`: `mode` for `openat`, `size` for `openat2`).
  - Lines 152–158 read the userspace filename string into `e->path` via `bpf_probe_read_user_str()`. If the read fails (`<= 0`), line 153 releases the verifier reference via `bpf_ringbuf_discard(e, 0)` and returns `0`; otherwise line 157 commits via `bpf_ringbuf_submit(e, 0)`.
- **(b) Runtime State:** Note how verifier reference tracking works on lines 143–158: once `e` is non-NULL at line 145, the verifier holds an unreleased reference `ref_obj_id` on `e`. There are two exit branches after line 145: line 154 (preceded by `bpf_ringbuf_discard(e, 0)` at line 153) and line 158 (preceded by `bpf_ringbuf_submit(e, 0)` at line 157). Because both branches release `e`, `check_reference_leak()` in `kernel/bpf/verifier.c` succeeds.
- **(c) Engineering Rationale:** Captures pre-DAC file-open telemetry with accurate `x86_64` `r10` argument extraction.

### Lines 161–196: `handle_file_open` (`SEC("lsm/file_open")`)
```c
161: /* Fail-open post-DAC enforcer (Linux 6.8 bpf_d_path); blocks only MS_LSM_CANARY_PATH. */
162: SEC("lsm/file_open")
163: int BPF_PROG(handle_file_open, struct file *file)
164: {
165:     static const char canary[MS_LSM_CANARY_LEN + 1] = MS_LSM_CANARY_PATH;
166:     const struct ms_config *cfg;
167:     struct path_scratch_buf *scratch;
168:     struct ms_event *e;
169:     __u32 zero = 0;
170: 
171:     (void)ctx;
172: 
173:     cfg = bpf_map_lookup_elem(&cfg_map, &zero);
174:     if (!cfg || !cfg->enforce_lsm)
175:         return 0;
176: 
177:     scratch = bpf_map_lookup_elem(&path_scratch, &zero);
178:     if (!scratch)
179:         return 0;
180: 
181:     if (bpf_d_path(&file->f_path, scratch->buf, sizeof(scratch->buf)) != (MS_LSM_CANARY_LEN + 1))
182:         return 0;
183: 
184: #pragma unroll
185:     for (int i = 0; i <= MS_LSM_CANARY_LEN; i++) {
186:         if (scratch->buf[i] != canary[i])
187:             return 0;
188:     }
189: 
190:     e = reserve_event(MS_EVENT_LSM_DENY, (struct task_struct *)bpf_get_current_task_btf());
191:     if (e) {
192:         __builtin_memcpy(e->path, canary, MS_LSM_CANARY_LEN + 1);
193:         bpf_ringbuf_submit(e, 0);
194:     }
195:     return -MS_EACCES;
196: }
```
- **(a) Syntax & Mechanics:**
  - `canary` (line 165) is placed in the BPF ELF `.rodata` section (`40` bytes: `"/tmp/minisentinel_test/lsm_blocked_file\0"`).
  - Lines 173–175 check `cfg_map[0].enforce_lsm`; if `0` or NULL, returns `0` (allow).
  - Lines 177–179 look up the current CPU's 256-byte scratch buffer in `path_scratch[0]`.
  - Line 181 calls `bpf_d_path(&file->f_path, scratch->buf, 256)`. Because `&file->f_path` is a pointer offset into the trusted BTF argument `struct file *file` (`ctx[0]`), the verifier computes its BTF type ID as `struct path *` and allows `bpf_d_path()`. If the returned length (which includes the trailing `'\0'`) is not exactly `40` (`MS_LSM_CANARY_LEN + 1`), line 182 immediately returns `0` (allow).
  - Lines 184–188 unroll a 40-byte comparison (`i = 0 .. 39`, including the trailing `'\0'` at index `39`) between `scratch->buf[i]` and `canary[i]`. Any mismatch returns `0` (allow).
  - Lines 190–195 emit an `MS_EVENT_LSM_DENY` telemetry event and return `-13` (`-EACCES`), causing `security_file_open()` in `fs/open.c:do_dentry_open()` to abort the open with `EACCES`.
- **(b) Runtime State:** Stack usage is only 4 bytes (`__u32 zero = 0`). The 256-byte buffer resides in `path_scratch` per-CPU map memory.
- **(c) Engineering Rationale:** Implements Linux-6.8-compatible post-DAC path resolution without Linux 6.10's `bpf_path_d_path()` kfunc and fails open on every path except the canary.

---

## 5. Concrete Execution Trace & Decoded Expected Output

Tracing `ms_mid_worker` (PID `3123`, spawned by `ms_test_svc` PID `3122`) calling `execv("/bin/sh", ["/bin/sh", "-c", "true", NULL])` into `handle_sched_process_exec`:

1. **Kernel Entry (`fs/exec.c`):** `sys_execve` -> `do_execveat_common` -> `bprm_execve` -> `exec_binprm` calls `trace_sched_process_exec(current, old_pid=3124, bprm)`.
2. **BPF Invocation:** Kernel invokes `handle_sched_process_exec` with `R1 = ctx` where:
   - `ctx[0]` (`p`) = `0xffff888104a2c000` (`current`, `tgid = 3124`, `pid = 3124`, `comm = "sh"`, `start_boottime = 14477473510000`)
   - `ctx[1]` (`old_pid`) = `3124`
   - `ctx[2]` (`bprm`) = `0xffff888102198400` (`bprm->filename = "/bin/sh"`)
3. **`reserve_event(MS_EVENT_EXEC, p)` (Lines 46–77):**
   - `bpf_ringbuf_reserve(&events, 360, 0)` atomically adds `368` to `events.prod_pos`, sets `hdr->len = 360 | 0x80000000`, and returns `R0 = 0xffffc90000401008` (saved in `R6`).
   - `__builtin_memset(e, 0, 104)` executes thirteen 64-bit zero stores `*(u64 *)(R6 + 0..96) = 0`.
   - `e->ts_ns = bpf_ktime_get_ns()` writes `14477473758986` to `*(u64 *)(R6 + 0)`.
   - `e->type = 1` (`MS_EVENT_EXEC`) writes `1` to `*(u8 *)(R6 + 64)`.
   - `BPF_CORE_READ` copies `tgid = 3124`, `tid = 3124`, `start_tick = 14477473510000`, `comm = "sh"`, and from `p->real_parent` copies `ppid = 3123`, `parent_start_tick = 14477472100000`, `parent_comm = "ms_mid_worker"`.
4. **Filename Copy & Commit (Lines 95–100):**
   - `BPF_CORE_READ(bprm, filename)` loads kernel pointer `0xffff888101882020`.
   - `bpf_probe_read_kernel_str(R6 + 104, 256, 0xffff888101882020)` writes `"/bin/sh\0"` (`8` bytes) at `e->path` and returns `R0 = 8`.
   - `bpf_ringbuf_submit(R6, 0)` performs `smp_store_release(&hdr->len, 360)` and wakes the userspace epoll consumer.

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Error, Truncation (`PATH_TRUNCATED`), and `-EFAULT` Handling on `bpf_probe_read_user_str()`
- **`[BUG FOUND at lines 152–155]` (`handle_sys_enter` Silently Discards `OPENAT` Events on `-EFAULT` and Drops Truncation Status):**
  ```c
  152:     if (bpf_probe_read_user_str(e->path, sizeof(e->path), user_path) <= 0) {
  153:         bpf_ringbuf_discard(e, 0);
  154:         return 0;
  155:     }
  ```
  There are two distinct bugs here:
  1. **Silent Event Drop on Demand-Paged `-EFAULT`:** `tp_btf/sys_enter` executes at the very start of `do_syscall_64()`, *before* the kernel's `do_sys_openat2()` calls `getname_flags()` to fault in the userspace filename page. Because `bpf_probe_read_user_str()` runs in non-sleepable context (`pagefault_disable()`), if the userspace `filename` pointer sits on a freshly mapped or swapped-out page (such as an untouched `.rodata` page on a binary's first syscall, or an `mmap(..., MAP_POPULATE)`-omitted page), `bpf_probe_read_user_str()` fails with `-EFAULT` (`-14`), whereas the kernel's subsequent `getname_flags()` faults the page in and completes the `openat()`! By calling `bpf_ringbuf_discard(e, 0)` on `<= 0`, `handle_sys_enter` silently drops the entire `OPENAT` event instead of submitting the event with `e->path[0] = '\0'` and an error flag.
  2. **Unflagged Truncation (`PATH_TRUNCATED`):** When a userspace path is `>= 256` bytes long, `bpf_probe_read_user_str(e->path, 256, user_path)` truncates the string to 255 characters plus `'\0'` and returns `256` (`sizeof(e->path)`). No truncation bit is recorded in the event (same issue in `handle_sched_process_exec` at lines 96–97 on `bpf_probe_read_kernel_str()`).

### 6.2 Struct Padding, `_Static_assert`, and Kernel/Userspace ABI Alignment
- `reserve_event()` (line 58) explicitly zeroes all 104 bytes preceding `e->path` (`__builtin_memset(e, 0, MS_OFFSETOF(struct ms_event, path))`), guaranteeing that `e->_pad[0..6]` and all trailing bytes in `e->comm` and `e->parent_comm` contain zeroes even when a recycled ring-buffer slot previously held nonzero payload bytes.

### 6.3 Locked Roadmap Invariants Audit
- **`[BUG FOUND at lines 1–196]` (Missing `sched_process_fork` Hook):**
  The locked architecture invariants require four hooks: `sched_process_fork`, `sched_process_exec`, `sched_process_exit`, and `syscalls:sys_enter_openat`. `bpf/minisentinel.bpf.c` does not implement `sched_process_fork`. Consequently, if a tracked service (such as `nginx`) calls `fork()` to create a child worker (which receives a new `tgid` and new `start_boottime`), and that child worker calls `fork()` again before the grandchild executes `/bin/sh`, the intermediate child (which never called `execve()`) is absent from `proc_tree`, breaking multi-hop ancestor resolution in R1 whenever an intermediate process only forks without execing.
- **`[BUG FOUND at lines 18–30, 46–56]` (Missing Per-CPU `cpu_seq` Pre-Reserve Atomic Counter; Broken `S_c = R_c + D_c` Identity):**
  The locked Loss Accounting invariant requires a per-CPU sequence counter `cpu_seq` atomically incremented *before* calling `bpf_ringbuf_reserve()`, paired with per-CPU `drops`, so that on each CPU $c$, total attempted events $S_c$ equals received events $R_c$ plus dropped events $D_c$ ($\sum_c S_c = \sum_c R_c + \sum_c D_c$), allowing userspace to separate interior drops from trailing unconsumed events at exit. `bpf/minisentinel.bpf.c` only has `drop_cnt` (lines 18–23) and no `cpu_seq` map or event sequence number.
- **`[BUG FOUND at lines 25–30, 135–137]` (Runtime `cfg_map` Lookup Instead of `.rodata` `monitor_tgid` Self-Exclusion):**
  ```c
  135:     cfg = bpf_map_lookup_elem(&cfg_map, &zero);
  136:     if (cfg && cfg->self_tgid == tgid)
  137:         return 0;
  ```
  Instead of declaring `const volatile __u32 monitor_tgid = 0;` in `.rodata` (which userspace sets via `skel->rodata->monitor_tgid = getpid()` prior to `minisentinel_bpf__load()` so the verifier and JIT inline the 32-bit immediate directly into a single `jne` instruction), `handle_sys_enter` performs a helper call `bpf_map_lookup_elem(&cfg_map, &zero)` on every `openat`/`openat2` and does not apply self-exclusion in `handle_sched_process_exec` or `handle_sched_process_exit`.
- **`[BUG FOUND at lines 81–101]` (`handle_sched_process_exec` Discards `old_pid` on Non-Leader `execve` De-Threading):**
  ```c
  82: int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid,
  83:              struct linux_binprm *bprm)
  ...
  89:     (void)old_pid;
  ```
  In Linux `v6.8` `fs/exec.c:begin_new_exec()` -> `de_thread()`, when a non-leader thread (where `current->pid != current->tgid`) calls `execve()`, the kernel kills all sibling threads in the thread group, steals the thread-group leader's PID (`current->pid = current->tgid`), and copies the old leader's `start_boottime` into `current->start_boottime`. The kernel passes the calling thread's original `old_pid` as the second argument of `trace_sched_process_exec(current, old_pid, bprm)`. Line 89 explicitly discards `old_pid`.
- **`[BUG FOUND at lines 103–118]` (`handle_sched_process_exit` Checks `tgid != pid` Instead of `p->signal->live == 0`):**
  ```c
  110:     /* Ignore worker thread exits; only reap when thread-group leader exits. */
  111:     if (BPF_CORE_READ(p, tgid) != BPF_CORE_READ(p, pid))
  112:         return 0;
  ```
  In Linux `v6.8` `kernel/exit.c:do_exit()`, `trace_sched_process_exit(tsk)` fires for every exiting task. Checking `p->tgid == p->pid` does **not** mean the process (thread group) is dead! If the initial thread (`pid == tgid`) calls `pthread_exit()` (which invokes `SYS_exit`, not `SYS_exit_group`) while worker threads (`pid != tgid`) remain alive, line 111 sees `tgid == pid` and emits `MS_EVENT_EXIT`, causing userspace to delete the process from `proc_tree` while the process is still running! Conversely, when the last surviving worker thread (`pid != tgid`) later exits, line 111 ignores it. The kernel determines whether the exiting task is the last live thread in the thread group via `group_dead = atomic_dec_and_test(&tsk->signal->live)` right before `trace_sched_process_exit(tsk)` in `kernel/exit.c:do_exit()`, so the BPF hook must check `BPF_CORE_READ(p, signal, live.counter) == 0`.
- **`[BUG FOUND at lines 121–133]` (Hook Mismatch: Attaches to Unfiltered `tp_btf/sys_enter` Instead of `tp/syscalls/sys_enter_openat`):**
  ```c
  121: SEC("tp_btf/sys_enter")
  122: int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
  ```
  The locked hook invariant specifies `syscalls:sys_enter_openat`. Attaching to `tp_btf/sys_enter` attaches to the global `raw_syscalls:sys_enter` tracepoint (`arch/x86/entry/common.c` / `include/trace/events/syscalls.h`), causing the kernel to enter the BPF trampoline on **every single system call** (`read`, `write`, `futex`, `epoll_wait`, `ioctl`, `clock_gettime`) across every CPU on the machine just to execute `if (id != 257 && id != 437) return 0;`.
- **`[BUG FOUND at lines 162–196]` (Extra Hook `SEC("lsm/file_open")` Outside the 4 Locked Hooks):**
  Lines 162–196 define `SEC("lsm/file_open") int BPF_PROG(handle_file_open, struct file *file)`, which is outside the locked 4-hook observability set (`sched_process_fork`, `sched_process_exec`, `sched_process_exit`, `syscalls:sys_enter_openat`).

### 6.4 eBPF Verifier Hygiene Audit
- All map lookups (`drop_cnt` at line 52, `cfg_map` at lines 135 and 173, `path_scratch` at line 177) and all `bpf_ringbuf_reserve()` calls (line 46, checked at lines 51, 92, 115, 144, 191) are explicitly NULL-checked before dereferencing.
- Every non-NULL `bpf_ringbuf_reserve()` pointer is guaranteed to reach either `bpf_ringbuf_submit()` (lines 99, 116, 157, 193) or `bpf_ringbuf_discard()` (line 153).
- Stack usage in all four programs is well below the 512-byte limit (under 40 bytes per program).

---

## 7. Failure Modes, Verifier Landmines & Security Limits

1. **Adversarial Demand-Paged `-EFAULT` Evasion on `sys_enter`:** Because `handle_sys_enter` silently discards events when `bpf_probe_read_user_str()` returns `-EFAULT` (`<= 0` at line 152), an attacker can deliberately pass a `filename` pointer located inside a freshly `mmap()`-ed anonymous or file-backed page that has not been touched in userspace (or call `madvise(page, 4096, MADV_DONTNEED)` right before `openat(AT_FDCWD, page, O_RDONLY)`!). At `sys_enter`, the PTE is not present, so non-sleepable `bpf_probe_read_user_str()` returns `-EFAULT` and MiniSentinel discards the event; microseconds later, the kernel's `getname_flags()` faults the page in and opens the sensitive file with zero alert!
2. **Relative Path, `dirfd`, Symlink & TOCTOU Blind Spots in `sys_enter`:**
   - **Relative Paths & `dirfd`:** `handle_sys_enter` reads the raw userspace string pointer (`user_path`) before VFS resolution. If an attacker runs `chdir("/etc"); openat(AT_FDCWD, "shadow", O_RDONLY)` or `int dfd = open("/etc", O_PATH); openat(dfd, "shadow", O_RDONLY)`, `e->path` is `"shadow"`, which does **not** match the R4 prefix `"/etc/shadow"`.
   - **Symlinks:** If an attacker creates `ln -s /etc/shadow /tmp/harmless` and opens `"/tmp/harmless"`, `e->path` at `sys_enter` is `"/tmp/harmless"`, bypassing prefix matching.
   - **TOCTOU (Time-of-Check to Time-of-Use):** Because `user_path` resides in writable userspace memory, a second thread sharing the same `mm_struct` (`CLONE_VM`) can overwrite the characters at `user_path` in the nanosecond window between `bpf_probe_read_user_str()` in `sys_enter` and `getname_flags()` in `do_sys_openat2()`.
3. **Ring-Buffer Saturation Under Event Storms:** If userspace is paused or starved of CPU while a process executes a high-rate `openat` loop (`> 2,849` events per 1 MiB ring buffer fill before userspace drains `cons_pos`), `bpf_ringbuf_reserve()` returns `NULL` and events are dropped (counted in `drop_cnt`).

---

## 8. Primary Sources & References

- **Books:**
  - Liz Rice, *Learning eBPF* (O'Reilly, 2023), Chapter 6: "The eBPF Verifier" (pointer tracking, reference tracking, bounded loops) and Chapter 7: "eBPF Program and Attachment Types" (`tp_btf`, `lsm`).
  - Robert Love, *Linux Kernel Development*, 3rd Edition (Addison-Wesley, 2010), Chapter 3: "Process Management" (`fork`, `execve`, `do_exit`, thread groups) and Chapter 5: "System Calls".
  - Michael Kerrisk, *The Linux Programming Interface* (No Starch Press, 2010), Chapter 24: "Process Creation", Chapter 27: "Program Execution", Chapter 28: "Process Creation and Program Execution in More Detail".
- **Man Pages:**
  - `bpf-helpers(7)` manual page (`bpf_ringbuf_reserve`, `bpf_probe_read_user_str`, `bpf_d_path`, `bpf_get_current_task_btf`).
  - `syscall(2)` manual page ("Architecture calling conventions" table detailing `x86-64` registers `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `fs/exec.c`, functions `exec_binprm()` (calls `trace_sched_process_exec(current, old_pid, bprm)`), `begin_new_exec()`, and `de_thread()` (non-leader thread `execve` leader takeover).
  - `kernel/exit.c`, function `do_exit()` (computes `group_dead = atomic_dec_and_test(&tsk->signal->live)` and calls `trace_sched_process_exit(tsk)`).
  - `kernel/fork.c`, function `kernel_clone()` (calls `trace_sched_process_fork(current, p)`).
  - `fs/open.c`, functions `do_sys_openat2()` and `do_filp_open()`.
  - `kernel/bpf/ringbuf.c`, functions `__bpf_ringbuf_reserve()`, `bpf_ringbuf_commit()`.
  - `kernel/bpf/verifier.c`, functions `bpf_check()`, `check_helper_call()`, `check_reference_leak()`.
  - `kernel/trace/bpf_trace.c`, function `bpf_d_path()` and set `btf_allowlist_d_path`.

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Disassemble Compiled eBPF Bytecode and Source Annotations (`llvm-objdump`)
```bash
llvm-objdump -d -S --no-show-raw-insn build/minisentinel.bpf.o | head -n 45
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
build/minisentinel.bpf.o:	file format elf64-bpf

Disassembly of section tp_btf/sched_process_exec:

0000000000000000 <handle_sched_process_exec>:
; int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid,
       0:	r6 = r1
       1:	r7 = *(u64 *)(r6 + 0x0)
       2:	*(u32 *)(r10 - 0x4) = 0
;     struct ms_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
       3:	r1 = 0x0 ll
       5:	r2 = 0x168
       6:	r3 = 0x0
       7:	call 0x83
       8:	r8 = r0
;     if (!e) {
       9:	if r8 != 0x0 goto +0x9 <LBB0_3>
```

### Command 2: Inspect Tracepoint Format of `syscalls:sys_enter_openat` vs `sched:sched_process_exec`
```bash
sudo cat /sys/kernel/tracing/events/syscalls/sys_enter_openat/format
sudo cat /sys/kernel/tracing/events/sched/sched_process_exec/format
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
name: sys_enter_openat
ID: 710
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:int __syscall_nr;	offset:8;	size:4;	signed:1;
	field:int dfd;	offset:16;	size:8;	signed:0;
	field:const char * filename;	offset:24;	size:8;	signed:0;
	field:int flags;	offset:32;	size:8;	signed:0;
	field:umode_t mode;	offset:40;	size:8;	signed:0;

name: sched_process_exec
ID: 317
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:unsigned char common_flags;	offset:2;	size:1;	signed:0;
	field:unsigned char common_preempt_count;	offset:3;	size:1;	signed:0;
	field:int common_pid;	offset:4;	size:4;	signed:1;

	field:__data_loc char[] filename;	offset:8;	size:4;	signed:0;
	field:pid_t pid;	offset:12;	size:4;	signed:1;
	field:pid_t old_pid;	offset:16;	size:4;	signed:1;
```

### Command 3: Dump Verifier-Translated (`xlated`) Bytecode of Live Loaded Program
```bash
sudo ./build/minisentinel --quiet --duration 3 &
sleep 0.5
sudo bpftool prog dump xlated name handle_sched_process_exit
wait
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
int handle_sched_process_exit(unsigned long long * ctx):
; int BPF_PROG(handle_sched_process_exit, struct task_struct *p)
   0: (79) r6 = *(u64 *)(r1 +0)
   1: (b4) w1 = 0
   2: (63) *(u32 *)(r10 -4) = r1
; if (BPF_CORE_READ(p, tgid) != BPF_CORE_READ(p, pid))
   3: (bf) r1 = r10
   4: (07) r1 += -8
   5: (b7) r2 = 4
   6: (bf) r3 = r6
   7: (07) r3 += 1404
   8: (85) call bpf_probe_read_kernel#-115056
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** Trace `de_thread()` in `fs/exec.c` and `exchange_tids()` / `release_task()` when a non-leader thread $T_2$ (`pid = 5001, tgid = 5000`) calls `execve()` while the original leader thread $T_1$ (`pid = 5000, tgid = 5000`) is still alive: does `trace_sched_process_exit()` fire for $T_1$ when `de_thread()` reaps $T_1$ via `release_task(leader)`, and what exact value does `tsk->signal->live` hold at each stage of `de_thread()`?
2. **[ABI / Memory-Layout / Verifier Register Trap]:** In `tp_btf/sched_process_exec`, `struct task_struct *p` is passed by the verifier as a trusted `PTR_TO_BTF_ID`. Compare the machine instructions emitted when reading `p->tgid` via `p->tgid` (direct BTF pointer dereference lowered to an inline `*(u32 *)(r6 + offset)` load with an exception-table entry installed by `arch/x86/net/bpf_jit_comp.c`) versus `BPF_CORE_READ(p, tgid)` (which calls `bpf_probe_read_kernel()`), and explain why `p->real_parent->tgid` behaves differently under the verifier when `real_parent` is marked `__rcu`.
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** On a kernel with `CONFIG_PREEMPT_DYNAMIC=y` (`PREEMPT_VOLUNTARY` or `PREEMPT_FULL`), `tp_btf` programs execute under `migrate_disable()` and `rcu_read_lock_trace()`, NOT `preempt_disable()` (unless a spinlock or NMI context is held). If task $A$ running `handle_sys_enter` on CPU 0 is preempted by a higher-priority real-time task $B$ on CPU 0 right after `bpf_map_lookup_elem(&drop_cnt, &zero)` (or `bpf_map_lookup_elem(&path_scratch, &zero)` in `handle_file_open`), what happens if task $B$ also triggers the same eBPF program on CPU 0 and accesses the same per-CPU array slot?
4. **[Adversarial Evasion / Bypass Mechanic]:** An attacker wants to execute `/bin/sh` from a compromised `nginx` worker without triggering R1 (`check_r1_service_to_shell`) in `bpf/minisentinel.bpf.c`. Trace what `e->ppid`, `e->parent_start_tick`, and `e->parent_comm` contain at `trace_sched_process_exec` time if the `nginx` worker uses the double-fork idiom (`nginx` forks child $C_1$; $C_1$ forks grandchild $C_2$ and immediately calls `_exit(0)` so $C_2$ is reparented to `systemd`/subreaper PID 1 *before* $C_2$ calls `execve("/bin/sh")`) when `sched_process_fork` is not hooked.

---

# MiniSentinel Deep-Dive — Chapter 04: `src/proc_tree.h` & `src/proc_tree.c`

## 1. The Systems / Kernel Problem This Module Solves

Linux process IDs (`pid_t`, bounded by `/proc/sys/kernel/pid_max`, defaulting to `32,768` on small systems and `4,194,304` on 64-bit Ubuntu 24.04) are **reusable integers**, not globally unique object identifiers. On a busy container host or fork-heavy server, a process with `tgid = 4120` can terminate and have its PID reassigned to an unrelated process within seconds—or milliseconds under PID-namespace churn.

Because MiniSentinel's R1 detection rule must reconstruct multi-hop process ancestry chains (`nginx -> worker -> sh -> bash`) asynchronously in Ring 3 after kernel events traverse the lock-free `BPF_MAP_TYPE_RINGBUF`, the userspace process table (`src/proc_tree.h` and `src/proc_tree.c`) must solve four foundational systems problems:

1. **PID-Reuse Disambiguation via Composite Keys (`(tgid, start_tick)`):** Indexing a userspace table solely by `tgid` breaks the moment PID `P` exits and is reused while delayed events from the previous incarnation of `P` are still draining from the ring buffer. Pairing `tgid` with a monotonic process creation timestamp (`start_tick`, 16-byte `struct ms_proc_key`) disambiguates distinct process incarnations that share the same PID.
2. **Deterministic Hash Key Representation in C (`uthash` Padding Hazard):** Intrusive hash libraries such as `uthash` compute bucket hashes (`HASH_JEN`) and check key equality (`memcmp`) over a raw byte span `[keyptr, keyptr + keylen)`. Any uninitialized stack padding inside a composite struct key produces nondeterministic hashes, lookup misses, and Valgrind `Conditional jump or move depends on uninitialised value(s)` failures.
3. **Cold-Start Visibility Across Already-Running Processes (`/proc` Bootstrap):** When `minisentinel` attaches its eBPF probes to a live Linux host, long-lived daemons (`systemd`, `sshd`, `nginx`, `cron`) are already running and will never emit an initial `fork` or `exec` event. The process table must seed its initial state from `/proc/<pid>/stat` so that a shell spawned by a pre-existing service can still be traced up to its service ancestor.
4. **Bounded-Depth Lineage Traversal & Leak-Free Teardown:** Walking parent pointers (`ppid`, `parent_start_tick`) in userspace must guard against corrupted or cyclic parent graphs (`MS_MAX_ANCESTOR_DEPTH = 64`), and daemon shutdown (`SIGINT`/`SIGTERM`) must free every heap-allocated hash node and `uthash` internal bucket array cleanly so Valgrind reports `0 bytes in 0 blocks` leaked.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 Intrusive Hash Tables & `uthash` v2.3.0 Internals (`/usr/include/uthash.h`)
Unlike C++ `std::unordered_map` (which allocates separate wrapper nodes holding a copy of your key and value), `uthash` is a **header-only, intrusive hash table** implemented purely via C preprocessor macros:
- **Intrusive Handle (`UT_hash_handle hh`):** Every user struct (`struct ms_proc_entry`) embeds a 56-byte `UT_hash_handle` member directly inside the struct body. There is no separate linked-list node allocation per entry—only one `calloc(1, sizeof(struct ms_proc_entry))` per process, plus `uthash`'s internal `UT_hash_table` and bucket array (`UT_hash_bucket *buckets`), which `uthash` allocates lazily on the first `HASH_ADD` and frees automatically when the last element is removed via `HASH_DEL`.
- **Dual-List Structure Inside `UT_hash_handle`:**
  1. **Application-order doubly linked list (`prev`, `next`):** Links all elements in insertion order, starting at `tree->head`. `HASH_ITER(hh, tree->head, cur, tmp)` traverses this list via `cur->hh.next` while saving `tmp` before deletion so `HASH_DEL` + `free(cur)` never dereferences freed memory.
  2. **Per-bucket collision chain (`hh_prev`, `hh_next`):** Links all elements hashing to the same bucket index `bkt = hashv & (num_bkts - 1U)`.
- **Jenkins One-at-a-Time / Lookup3 Hash (`HASH_JEN`):** In `/usr/include/uthash.h` (Ubuntu 24.04 `uthash 2.3.0`), `HASH_FUNCTION` defaults to `HASH_JEN(keyptr, keylen, hashv)`, which hashes all `keylen` raw bytes (`16` bytes for `struct ms_proc_key`) in 12-byte chunks plus tail bytes, then compares candidate bucket entries using `memcmp(hh->key, keyptr, keylen) == 0`.
- **Table Expansion & Memory Ownership:** `uthash` starts with `HASH_INITIAL_NUM_BUCKETS = 32` buckets and doubles the bucket array whenever a single bucket's chain reaches `10 * (ideal_chain_maxlen)` during `HASH_ADD`. Crucially, if an internal `uthash_malloc()` fails during `HASH_ADD` or bucket expansion, the default `uthash_fatal("out of memory")` macro invokes `exit(-1)` immediately unless overridden via `HASH_NONFATAL_OOM`.

### 2.2 Linux `/proc/<pid>/stat` Format & `comm` Parsing Rules (`proc_pid_stat(5)`)
When userspace opens `/proc/<pid>/stat`, the Linux `v6.8` kernel's `fs/proc/array.c:do_task_stat()` formats 52 space-separated fields into a single line:
```text
Field 1  (pid)       : %d   — Thread-group ID (PID)
Field 2  (comm)      : (%s) — Task command name enclosed in literal '(' and ')'
Field 3  (state)     : %c   — Single-char run state ('R', 'S', 'D', 'Z', 'T', 'I')
Field 4  (ppid)      : %d   — Current parent PID (task_ppid_nr_ns(task))
...
Field 22 (starttime) : %llu — Process start time since boot in clock ticks (USER_HZ)
```
**Why naive `sscanf(buf, "%d (%[^)]) %c %d", ...)` fails:** In Linux, `task->comm` is up to 15 arbitrary bytes (excluding `'\0'`). Kernel threads such as `(kworker/0:1-events)` or userspace programs invoking `prctl(PR_SET_NAME, "a (b) c")` place spaces and literal `')'` characters *inside* `comm`. Because fields 3 through 52 contain only ASCII state letters (`R`, `S`, `D`, `Z`, `t`, `W`, `X`, `I`), digits, minus signs, and spaces—never a `')'` character—the **last** `')'` in the line (`strrchr(buf, ')')`) unambiguously terminates field 2, and the **first** `'('` (`strchr(buf, '(')`) unambiguously begins field 2.

### 2.3 Kernel `start_boottime` Nanoseconds vs. `USER_HZ` Clock Ticks (`sysconf(_SC_CLK_TCK)`)
In Linux `v6.8`:
- `kernel/fork.c:copy_process()` initializes `p->start_boottime = ktime_get_boottime_ns()`, storing a 64-bit nanosecond count since system boot (including time spent in suspend).
- `fs/proc/array.c:do_task_stat()` emits field 22 (`starttime`) by calling `nsec_to_clock_t(task->start_boottime)` (`kernel/time/time.c`), which divides by `NSEC_PER_SEC / USER_HZ`. On `x86_64` Linux, `USER_HZ` is permanently `100` (queried portably in userspace via `sysconf(_SC_CLK_TCK)`, which returns `100` on Ubuntu 24.04), so `NSEC_PER_SEC / USER_HZ = 10,000,000` ns per tick (`10 ms`).
- Because integer division truncates toward zero, reconciling an eBPF event's `start_boottime` (nanoseconds) with `/proc/<pid>/stat` field 22 (ticks) requires converting every BPF nanosecond timestamp to ticks via identical integer truncating division:
  $$\text{start\_tick} = \left\lfloor \frac{\text{start\_boottime\_ns}}{10^9 / \text{CLK\_TCK}} \right\rfloor = \text{start\_boottime\_ns} \mathbin{/} 10{,}000{,}000\text{ULL}$$
  (or `(__uint128_t)start_ns * (uint64_t)clk_tck / 1000000000ULL` when `1000000000ULL % clk_tck != 0`, avoiding 64-bit overflow of `start_ns * 100` after `5.84` years of uptime).

### 2.4 C Standard Library Primitives Used in `src/proc_tree.c`
- **`memset(ptr, 0, n)` (`<string.h>`):** Writes byte `0x00` to every address in `[ptr, ptr + n)`, including explicit and implicit struct padding bytes.
- **`calloc(1, sizeof(*entry))` (`<stdlib.h>`):** Allocates `120` zero-initialized bytes on the glibc `ptmalloc2` heap (rounded to a `128`-byte chunk including the `8`-byte chunk header on `x86_64`).
- **`snprintf(dst, sz, "%s", src)` (`<stdio.h>`):** Copies at most `sz - 1` characters from `src` and always writes a trailing `'\0'` (provided `sz > 0`).
- **`opendir("/proc")` / `readdir(dir)` / `closedir(dir)` (`<dirent.h>`):** Opens a directory file descriptor via `openat(AT_FDCWD, "/proc", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY)`, streams directory entries via `getdents64(2)`, and releases both the `DIR` heap buffer and kernel FD on `closedir()`.
- **`strtoul(str, &end, 10)` (`<stdlib.h>`):** Parses a base-10 unsigned long integer and stores a pointer to the first non-digit character in `end`. Checking `*end == '\0'` rejects non-numeric `/proc` entries (`self`, `thread-self`, `net`, `sys`, `stat`).

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

### 3.1 `struct ms_proc_entry` Complete Byte Map (120 Bytes, 8-Byte Aligned)

Verified directly against DWARF debug info in `build/minisentinel` (`gdb -batch -ex "ptype /o struct ms_proc_entry"`):

```text
Byte Offset   0                   1                   2                   3
(Decimal)     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +---------------+-------+-------+-------+-------+---------------+
  0 ..  31   | key.start_tk  |k.tgid |k._pad | ppid  | HOLE  | parent_st_tk  |  (32 B)
             +---------------+-------+-------+-------+-------+---------------+
 32 ..  63   |        comm[0..15] (16 B)     |     parent_comm[0..15] (16 B) |  (32 B)
             +===============================+===============================+  <-- 64 B L1d Cache Line Boundary
 64 ..  95   |    hh.tbl     |    hh.prev    |    hh.next    |  hh.hh_prev   |  (32 B)
             +---------------+---------------+---------------+---------------+
 96 .. 119   |  hh.hh_next   |    hh.key     |klen|hsh|                         (24 B)
             +---------------+---------------+----+---+
Total = 120 bytes (120 % 8 == 0; 4-byte explicit _pad at 12..15; 4-byte IMPLICIT hole at 20..23)
```

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Notes / Padding |
|---|---|---:|---:|---:|---|
| `key.start_tick` | `ms_u64` | `0` (`0x00`) | 8 | 8 | First 8 bytes of 16-byte hash key |
| `key.tgid` | `ms_u32` | `8` (`0x08`) | 4 | 4 | Bytes 8..11 of hash key |
| `key._pad` | `ms_u32` | `12` (`0x0c`) | 4 | 4 | Explicit 4-byte tail pad inside `ms_proc_key` |
| `ppid` | `uint32_t` | `16` (`0x10`) | 4 | 4 | Immediate parent TGID |
| *(implicit hole)* | *(compiler pad)* | `20` (`0x14`) | 4 | — | **4-byte unnamed hole** inserted before 8-byte `parent_start_tick` |
| `parent_start_tick` | `uint64_t` | `24` (`0x18`) | 8 | 8 | Parent creation tick/ns |
| `comm` | `char[16]` | `32` (`0x20`) | 16 | 1 | Process `comm` (NUL-terminated) |
| `parent_comm` | `char[16]` | `48` (`0x30`) | 16 | 1 | Parent `comm` (NUL-terminated) |
| `hh.tbl` | `struct UT_hash_table *` | `64` (`0x40`) | 8 | 8 | Pointer to shared `UT_hash_table` metadata |
| `hh.prev` | `void *` | `72` (`0x48`) | 8 | 8 | Previous `ms_proc_entry` in app insertion order |
| `hh.next` | `void *` | `80` (`0x50`) | 8 | 8 | Next `ms_proc_entry` in app insertion order |
| `hh.hh_prev` | `struct UT_hash_handle *` | `88` (`0x58`) | 8 | 8 | Previous `hh` in same hash bucket chain |
| `hh.hh_next` | `struct UT_hash_handle *` | `96` (`0x60`) | 8 | 8 | Next `hh` in same hash bucket chain |
| `hh.key` | `const void *` | `104` (`0x68`) | 8 | 8 | Points to `&entry->key` (offset `0` of this node) |
| `hh.keylen` | `unsigned int` | `112` (`0x70`) | 4 | 4 | Constant `16` (`sizeof(entry->key)`) |
| `hh.hashv` | `unsigned int` | `116` (`0x74`) | 4 | 4 | Cached 32-bit `HASH_JEN` output |

**Cache-Line Partitioning (`64`-Byte `x86_64` L1d Lines):**
- **Cache Line 0 (`0..63`):** Contains 100% of the domain payload (`key`, `ppid`, `parent_start_tick`, `comm`, `parent_comm`). Once `HASH_FIND` returns `entry`, R1 ancestry walks read `comm`, `parent_comm`, `ppid`, and `parent_start_tick` from a single cache line.
- **Cache Line 1 (`64..119`):** Contains the entire 56-byte `UT_hash_handle hh` metadata structure. During bucket chain probing, `uthash` reads `hh.hashv`, `hh.keylen`, `hh.key`, and `hh.hh_next` from Cache Line 1 and only touches Cache Line 0 (`hh.key` at offset `0`) when `hashv` and `keylen` already match.

### 3.2 `struct ms_proc_tree` Complete Byte Map (16 Bytes, 8-Byte Aligned)

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Purpose |
|---|---|---:|---:|---:|---|
| `head` | `struct ms_proc_entry *` | `0` (`0x00`) | 8 | 8 | `uthash` table head pointer (`NULL` when empty) |
| `count` | `size_t` | `8` (`0x08`) | 8 | 8 | Maintained entry count (parallels `HASH_COUNT(head)`) |

### 3.3 Runtime Heap Pointer Graph (`uthash` Bucket Table + App Order List)

```text
  struct ms_proc_tree (16 B)
  +-------------------+--------+
  | head              | count  |
  +--------+----------+--------+
           |
           v
  +-----------------------------+         +-----------------------------+
  | Entry A (120 B heap chunk)  |  next   | Entry B (120 B heap chunk)  |
  | [0..15]  key={0, 100, 0}    +-------->| [0..15]  key={T1, 200, 0}   +---> NULL
  | [16..63] ppid=1, comm=nginx |<--------+ [16..63] ppid=100, comm=sh  |
  | [64..119] UT_hash_handle hh |  prev   | [64..119] UT_hash_handle hh |
  +----+-------------------+----+         +----+-------------------+----+
       | hh.tbl            ^                   | hh.tbl            ^
       v                   | bkt[hA].hh_head   |                   | bkt[hB].hh_head
  +------------------------+-------------------+-------------------+----+
  | UT_hash_table (allocated lazily on 1st HASH_ADD; freed on last DEL) |
  |   buckets ──> [ bucket 0 ][ ... ][ bucket hA ][ ... ][ bucket hB ]  |
  |   num_buckets = 32 (power of 2, doubles on bucket chain overflow)   |
  |   num_items   = 2                                                   |
  +---------------------------------------------------------------------+
```

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Part A: `src/proc_tree.h` (Lines 1–48)

#### `src/proc_tree.h` Lines 1–11: Include Guards, Headers & Traversal Depth Constant
```c
1: #ifndef MINISENTINEL_PROC_TREE_H
2: #define MINISENTINEL_PROC_TREE_H
3:
4: #include <stdbool.h>
5: #include <stddef.h>
6: #include <stdint.h>
7: #include <uthash.h>
8:
9: #include "common.h"
10:
11: #define MS_MAX_ANCESTOR_DEPTH 64
```
- **(a) Syntax & Mechanics:** Standard header guard (`MINISENTINEL_PROC_TREE_H`). Includes `<stdbool.h>` (`bool`), `<stddef.h>` (`size_t`), `<stdint.h>` (`uint32_t`, `uint64_t`), `<uthash.h>` (`UT_hash_handle` and `HASH_*` macros), and `"common.h"` (`struct ms_proc_key`, `MS_COMM_LEN`). Defines `MS_MAX_ANCESTOR_DEPTH` as `64`, which bounds parent-chain iteration in `src/rules.c:225`.
- **(b) Runtime State:** Pure compile-time declarations; zero static data emitted.
- **(c) Engineering Rationale:** Including `<uthash.h>` in the header exposes `sizeof(UT_hash_handle)` (`56` bytes) to callers so `struct ms_proc_entry` and `struct ms_proc_tree` can be inspected cleanly by `src/rules.c` and `tests/test_replay.c`.

#### `src/proc_tree.h` Lines 13–25: `struct ms_proc_entry` and `struct ms_proc_tree`
```c
13: struct ms_proc_entry {
14:     struct ms_proc_key key;
15:     uint32_t           ppid;
16:     uint64_t           parent_start_tick;
17:     char               comm[MS_COMM_LEN];
18:     char               parent_comm[MS_COMM_LEN];
19:     UT_hash_handle     hh;
20: };
21:
22: struct ms_proc_tree {
23:     struct ms_proc_entry *head;
24:     size_t                count;
25: };
```
- **(a) Syntax & Mechanics:** Declares the 120-byte hash node (`ms_proc_entry`) and the 16-byte table container (`ms_proc_tree`). Naming the `UT_hash_handle` member `hh` enables `uthash`'s convenience macros (`HASH_DEL(tree->head, cur)`) alongside the explicit-handle macros (`HASH_FIND(hh, ...)`, `HASH_ADD(hh, ...)`, `HASH_ITER(hh, ...)`).
- **(b) Runtime State:** Each live entry occupies one 120-byte heap allocation (`calloc`) plus a pointer entry in `UT_hash_bucket`. `ms_proc_tree` resides in `main()`'s stack frame or test harness stack frame (16 bytes).
- **(c) Engineering Rationale:** Placing `struct ms_proc_key key` at offset `0` aligns the hash key on an 8-byte boundary directly at the node base address. Note that placing `uint32_t ppid` (offset `16`) before `uint64_t parent_start_tick` (offset `24`) introduces an implicit 4-byte compiler hole at offsets `20..23` (audited in Section 6.2).

#### `src/proc_tree.h` Lines 27–48: Public API Prototypes & Inline Size Accessor
```c
27: void ms_proc_tree_init(struct ms_proc_tree *tree);
28: void ms_proc_tree_destroy(struct ms_proc_tree *tree);
29:
30: int ms_proc_tree_upsert(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick,
31:                         uint32_t ppid, uint64_t parent_start_tick,
32:                         const char *comm, const char *parent_comm);
33:
34: const struct ms_proc_entry *ms_proc_tree_find(const struct ms_proc_tree *tree,
35:                                               uint32_t tgid, uint64_t start_tick);
36:
37: const struct ms_proc_entry *ms_proc_tree_find_parent(const struct ms_proc_tree *tree,
38:                                                      uint32_t ppid, uint64_t parent_start_tick);
39:
40: bool ms_proc_tree_remove(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick);
41: size_t ms_proc_tree_seed_from_proc(struct ms_proc_tree *tree);
42:
43: static inline size_t ms_proc_tree_size(const struct ms_proc_tree *tree)
44: {
45:     return tree ? tree->count : 0;
46: }
47:
48: #endif /* MINISENTINEL_PROC_TREE_H */
```
- **(a) Syntax & Mechanics:** Declares the 7 external-linkage operations implemented in `src/proc_tree.c` plus the `static inline` null-safe size getter `ms_proc_tree_size()`. Both `find` functions return `const struct ms_proc_entry *` so callers cannot mutate `key` or `hh` in place (which would corrupt `uthash`'s bucket links).
- **(b) Runtime State:** `ms_proc_tree_size()` compiles under `-O2` to a single `test %rdi, %rdi; mov 8(%rdi), %rax` sequence with zero function-call overhead.
- **(c) Engineering Rationale:** Separating read-only `const struct ms_proc_entry *` lookups from mutating `upsert`/`remove`/`destroy` calls prevents external modules from modifying indexed key fields without rehashing.

---

### Part B: `src/proc_tree.c` (Lines 1–167)

#### `src/proc_tree.c` Lines 1–14: Includes & `init_proc_key()`
```c
1: #include "proc_tree.h"
2:
3: #include <dirent.h>
4: #include <stdio.h>
5: #include <stdlib.h>
6: #include <string.h>
7:
8: static void init_proc_key(struct ms_proc_key *key, uint32_t tgid, uint64_t start_tick)
9: {
10:     /* Zero padding bytes so uthash never hashes or compares uninitialized stack data. */
11:     memset(key, 0, sizeof(*key));
12:     key->start_tick = start_tick;
13:     key->tgid = tgid;
14: }
```
- **(a) Syntax & Mechanics:** Includes the module header first (proving `proc_tree.h` is self-contained without relying on prior includes), followed by POSIX `<dirent.h>` and ISO C `<stdio.h>`, `<stdlib.h>`, `<string.h>`. `init_proc_key()` clears all `16` bytes of `*key` via `memset(key, 0, sizeof(*key))`, then writes `start_tick` (bytes `0..7`) and `tgid` (bytes `8..11`), leaving `_pad` (bytes `12..15`) deterministically equal to `0x00000000`.
- **(b) Runtime State:** On `x86_64` with `-O2`, GCC collapses lines 11–13 into zero-cost register/stack stores: `movq %rdx, (%rdi)` (`start_tick`), `movl %esi, 8(%rdi)` (`tgid`), and `movl $0, 12(%rdi)` (`_pad`), writing all 16 bytes with zero indeterminate bits.
- **(c) Engineering Rationale:** Enforces the composite-key zero-padding invariant at one single internal constructor so no lookup or insertion path can accidentally forget to zero `key._pad`.

#### `src/proc_tree.c` Lines 16–32: `ms_proc_tree_init()` & `ms_proc_tree_destroy()`
```c
16: void ms_proc_tree_init(struct ms_proc_tree *tree)
17: {
18:     tree->head = NULL;
19:     tree->count = 0;
20: }
21:
22: void ms_proc_tree_destroy(struct ms_proc_tree *tree)
23: {
24:     struct ms_proc_entry *cur, *tmp;
25:
26:     HASH_ITER(hh, tree->head, cur, tmp) {
27:         HASH_DEL(tree->head, cur);
28:         free(cur);
29:     }
30:     tree->head = NULL;
31:     tree->count = 0;
32: }
```
- **(a) Syntax & Mechanics:**
  - `ms_proc_tree_init()` initializes `tree->head` to `NULL` (the mandatory empty-table sentinel required by `uthash`) and sets `tree->count = 0`.
  - `ms_proc_tree_destroy()` iterates every node in application order using `HASH_ITER(hh, tree->head, cur, tmp)`, unlinks `cur` via `HASH_DEL(tree->head, cur)`, and releases the 120-byte `calloc` allocation via `free(cur)`. When the final node is deleted, `HASH_DEL` internally frees `UT_hash_table->buckets` and `UT_hash_table` itself and sets `tree->head = NULL`. Lines 30–31 redundantly reset `tree->head` and `tree->count` so the struct is safe for immediate reuse.
- **(b) Runtime State:** Neither function checks `if (!tree) return;` before dereferencing `tree->head` (flagged in Section 6.1). When `tree` is non-NULL and already empty (`tree->head == NULL`), `HASH_ITER` terminates immediately with zero iterations.
- **(c) Engineering Rationale:** `HASH_ITER` pre-fetches `tmp = cur->hh.next` before executing the loop body, avoiding use-after-free when `free(cur)` runs inside the loop.

#### `src/proc_tree.c` Lines 34–60: `ms_proc_tree_upsert()`
```c
34: int ms_proc_tree_upsert(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick,
35:                         uint32_t ppid, uint64_t parent_start_tick,
36:                         const char *comm, const char *parent_comm)
37: {
38:     struct ms_proc_key key;
39:     struct ms_proc_entry *entry = NULL;
40:
41:     if (!tree || tgid == 0)
42:         return -1;
43:
44:     init_proc_key(&key, tgid, start_tick);
45:     HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
46:     if (!entry) {
47:         entry = calloc(1, sizeof(*entry));
48:         if (!entry)
49:             return -1;
50:         entry->key = key;
51:         HASH_ADD(hh, tree->head, key, sizeof(entry->key), entry);
52:         tree->count++;
53:     }
54:
55:     entry->ppid = ppid;
56:     entry->parent_start_tick = parent_start_tick;
57:     snprintf(entry->comm, sizeof(entry->comm), "%s", comm ? comm : "");
58:     snprintf(entry->parent_comm, sizeof(entry->parent_comm), "%s", parent_comm ? parent_comm : "");
59:     return 0;
60: }
```
- **(a) Syntax & Mechanics:**
  - Lines 41–42 reject `NULL` `tree` or invalid `tgid == 0` (kernel swapper/idle task `PID 0` is never tracked as a userspace process) by returning `-1`.
  - Lines 44–45 construct a zero-padded 16-byte stack `key` and run `HASH_FIND(hh, tree->head, &key, 16, entry)`.
  - Lines 46–53: on cache miss (`!entry`), allocates `120` zeroed bytes via `calloc(1, sizeof(*entry))` (returning `-1` on OOM), copies all 16 bytes of `key` (including explicit zeroed `_pad`) into `entry->key`, registers the node in `uthash` via `HASH_ADD(hh, tree->head, key, 16, entry)`, and increments `tree->count`.
  - Lines 55–58: unconditionally writes `ppid`, `parent_start_tick`, `comm`, and `parent_comm`—both on initial insertion and when updating an existing `(tgid, start_tick)` entry (for example, when a process calls `execve()` a second time).
- **(b) Runtime State:**
  - Stack frame holds `key` (16 bytes, all 16 bytes initialized before `HASH_FIND`) and `entry` (8 bytes).
  - Heap allocation uses `calloc`, which also zeroes the 4-byte implicit hole at offsets `20..23` and the 56-byte `hh` before `HASH_ADD` initializes `hh`.
  - Notice an architectural defect on lines 55–58: if an entry already existed with an original creator parent (before reparenting), calling `ms_proc_tree_upsert()` on `execve` overwrites `ppid`, `parent_start_tick`, and `parent_comm` unconditionally (audited in Section 6.3).
  - Notice a second defect when a process was seeded at startup as `(tgid, 0)` and later calls `execve()` with real `start_tick != 0`: `HASH_FIND` for `(tgid, start_tick)` misses, so `ms_proc_tree_upsert()` inserts a **second** node while leaving `(tgid, 0)` orphaned in the table (audited in Section 6.3).
- **(c) Engineering Rationale:** Idempotent upsert semantics handle repeated `execve()` transitions of the same process (`tgid`, `start_tick`) in-place without duplicating hash keys (`uthash` does not forbid duplicate keys on raw `HASH_ADD`, so probing with `HASH_FIND` before `HASH_ADD` is mandatory).

#### `src/proc_tree.c` Lines 62–74: `ms_proc_tree_find()`
```c
62: const struct ms_proc_entry *ms_proc_tree_find(const struct ms_proc_tree *tree,
63:                                               uint32_t tgid, uint64_t start_tick)
64: {
65:     struct ms_proc_key key;
66:     struct ms_proc_entry *entry = NULL;
67:
68:     if (!tree || tgid == 0)
69:         return NULL;
70:
71:     init_proc_key(&key, tgid, start_tick);
72:     HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
73:     return entry;
74: }
```
- **(a) Syntax & Mechanics:** Exact-match $O(1)$ average-case lookup by `(tgid, start_tick)`. Validates `tree != NULL` and `tgid != 0`, constructs zero-padded `key`, runs `HASH_FIND`, and returns the `const` pointer to the live heap node (or `NULL` on miss).
- **(b) Runtime State:** Does not modify `tree` (note that `uthash`'s `HASH_FIND` only reads `tree->head` and bucket pointers). The returned pointer remains valid only until a subsequent `ms_proc_tree_remove()` or `ms_proc_tree_destroy()` frees that entry.
- **(c) Engineering Rationale:** Provides exact composite-key lookup for both internal callers (`ms_proc_tree_find_parent`) and external unit tests.

#### `src/proc_tree.c` Lines 76–85: `ms_proc_tree_find_parent()`
```c
76: const struct ms_proc_entry *ms_proc_tree_find_parent(const struct ms_proc_tree *tree,
77:                                                      uint32_t ppid, uint64_t parent_start_tick)
78: {
79:     const struct ms_proc_entry *entry = ms_proc_tree_find(tree, ppid, parent_start_tick);
80:
81:     /* Fall back to tick-0 entries seeded from /proc before BPF probes attached. */
82:     if (!entry && parent_start_tick != 0)
83:         entry = ms_proc_tree_find(tree, ppid, 0);
84:     return entry;
85: }
```
- **(a) Syntax & Mechanics:** First performs an exact lookup for `(ppid, parent_start_tick)`. If that misses and `parent_start_tick != 0`, executes a second hash lookup for `(ppid, 0)`.
- **(b) Runtime State:** Performs up to two `HASH_JEN` computations and two bucket probes per ancestry hop during R1 and R2 evaluation.
- **(c) Engineering Rationale:** Exists solely as a workaround because `ms_proc_tree_seed_from_proc()` inserts every pre-existing process with `start_tick = 0` rather than parsing `/proc/<pid>/stat` field 22 and converting BPF `start_boottime` nanoseconds via `sysconf(_SC_CLK_TCK)`. As audited in Section 6.3, this fallback undermines PID-reuse protection whenever a stale `(ppid, 0)` entry remains in the table.

#### `src/proc_tree.c` Lines 87–108: `ms_proc_tree_remove()`
```c
87: bool ms_proc_tree_remove(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick)
88: {
89:     struct ms_proc_key key;
90:     struct ms_proc_entry *entry = NULL;
91:
92:     if (!tree || tgid == 0)
93:         return false;
94:
95:     init_proc_key(&key, tgid, start_tick);
96:     HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
97:     if (!entry && start_tick != 0) {
98:         init_proc_key(&key, tgid, 0);
99:         HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
100:     }
101:     if (!entry)
102:         return false;
103:
104:     HASH_DEL(tree->head, entry);
105:     free(entry);
106:     tree->count--;
107:     return true;
108: }
```
- **(a) Syntax & Mechanics:** Searches for `(tgid, start_tick)`. Only if that exact lookup fails and `start_tick != 0`, probes `(tgid, 0)`. If an entry is found, immediately unlinks it via `HASH_DEL`, frees the 120-byte heap block via `free(entry)`, decrements `tree->count`, and returns `true`; otherwise returns `false`.
- **(b) Runtime State:**
  - **Immediate hard deletion:** The node's memory is immediately returned to `ptmalloc2` the instant `MS_EVENT_EXIT` is processed—leaving zero grace period for late or cross-CPU out-of-order child `MS_EVENT_EXEC` events that still reference this parent!
  - **Asymmetric tick-0 leak:** If `(tgid, 0)` was seeded at startup and the same process later ran `execve()` (inserting `(tgid, start_ns)`), then on exit line 96 finds `(tgid, start_ns)`, skips lines 97–100, and deletes only `(tgid, start_ns)`—permanently leaking `(tgid, 0)` in `tree`!
- **(c) Engineering Rationale:** Intended to keep memory bounded as short-lived processes exit, while trying to reap pre-existing `/proc`-seeded processes whose exit events carry real `start_boottime` timestamps.

#### `src/proc_tree.c` Lines 110–140: `parse_proc_stat()`
```c
110: static bool parse_proc_stat(const char *path, char *comm, size_t comm_sz, uint32_t *ppid)
111: {
112:     FILE *fp = fopen(path, "r");
113:     char buf[1024], *lparen, *rparen, state = 0;
114:     long ppid_val = 0;
115:     bool ok;
116:
117:     if (!fp)
118:         return false;
119:     ok = fgets(buf, sizeof(buf), fp) != NULL;
120:     fclose(fp);
121:     if (!ok)
122:         return false;
123:
124:     /* Match last ')' since comm can contain spaces or parentheses. */
125:     lparen = strchr(buf, '(');
126:     rparen = strrchr(buf, ')');
127:     if (!lparen || !rparen || rparen <= lparen)
128:         return false;
129:
130:     size_t len = (size_t)(rparen - (lparen + 1));
131:     if (len >= comm_sz)
132:         len = comm_sz - 1;
133:     memcpy(comm, lparen + 1, len);
134:     comm[len] = '\0';
135:
136:     if (sscanf(rparen + 1, " %c %ld", &state, &ppid_val) != 2)
137:         return false;
138:     *ppid = (ppid_val > 0) ? (uint32_t)ppid_val : 0;
139:     return true;
140: }
```
- **(a) Syntax & Mechanics:**
  - Lines 112–122: Opens `/proc/<pid>/stat` read-only (`fopen(path, "r")`), reads up to `1023` bytes or the first `'\n'` into stack buffer `buf[1024]` via `fgets()`, and immediately closes `fp` (`fclose(fp)`) before any parsing branch so no file descriptor can ever leak on parse failure.
  - Lines 125–128: Locates the first `'('` via `strchr(buf, '(')` and the last `')'` via `strrchr(buf, ')')`. Rejects malformed lines where either delimiter is missing or `rparen <= lparen`.
  - Lines 130–134: Computes the raw `comm` byte length `rparen - (lparen + 1)`, clamps `len` to `comm_sz - 1` (`15` bytes when called with `char comm[16]`), copies the bytes via `memcpy()`, and appends `'\0'`.
  - Lines 136–139: Parses field 3 (`state`) and field 4 (`ppid_val`) starting immediately after `rparen` (`rparen + 1`). Converts positive `ppid_val` to `uint32_t` (`0` otherwise, e.g., PID 1 whose `ppid` is `0`) and returns `true`.
- **(b) Runtime State:**
  - Stack frame allocates `1024` bytes for `buf` plus scalars (`~1072` bytes total).
  - File descriptor lifetime is strictly bounded to lines 112–120 (a single `openat` + `read` + `close` sequence per PID), guaranteeing zero FD leaks under `valgrind --track-fds=yes`.
  - **Critical omission at line 136:** `sscanf()` stops after field 4 (`ppid_val`) and never skips fields 5..21 or reads field 22 (`starttime`)!
  - **Subtle `fgets()` trap at line 119:** If a process injects a literal `'\n'` into its own `task->comm` (`prctl(PR_SET_NAME, "foo\nbar")`), `fgets()` stops at the newline inside `comm`, leaving `rparen == NULL` and dropping the process from `/proc` seeding.
- **(c) Engineering Rationale:** Using `strrchr(buf, ')')` prevents `sscanf` desynchronization on kernel worker threads (`kworker/u8:1`) and processes with spaces or `)` in `comm`. Closing `fp` immediately after `fgets()` ensures error paths cannot leak file descriptors.

#### `src/proc_tree.c` Lines 142–167: `ms_proc_tree_seed_from_proc()`
```c
142: size_t ms_proc_tree_seed_from_proc(struct ms_proc_tree *tree)
143: {
144:     DIR *dir = tree ? opendir("/proc") : NULL;
145:     struct dirent *ent;
146:     size_t seeded = 0;
147:
148:     if (!dir)
149:         return 0;
150:
151:     while ((ent = readdir(dir)) != NULL) {
152:         char *end = NULL, stat_path[128], comm[MS_COMM_LEN];
153:         unsigned long pid = strtoul(ent->d_name, &end, 10);
154:         uint32_t ppid = 0;
155:
156:         if (!ent->d_name[0] || *end != '\0' || pid == 0 || pid > UINT32_MAX)
157:             continue;
158:
159:         snprintf(stat_path, sizeof(stat_path), "/proc/%lu/stat", pid);
160:         if (parse_proc_stat(stat_path, comm, sizeof(comm), &ppid) &&
161:             ms_proc_tree_upsert(tree, (uint32_t)pid, 0, ppid, 0, comm, "") == 0)
162:             seeded++;
163:     }
164:
165:     closedir(dir);
166:     return seeded;
167: }
```
- **(a) Syntax & Mechanics:**
  - Line 144 opens `/proc` only if `tree != NULL`; returns `0` if `tree == NULL` or `opendir("/proc")` fails.
  - Lines 151–163 iterate every directory entry in `/proc`. `strtoul(ent->d_name, &end, 10)` parses numeric PID directories; line 156 filters out empty names, non-numeric entries (`*end != '\0'`, such as `"self"`, `"cpuinfo"`, `"."`, `".."`), `pid == 0`, and values exceeding `UINT32_MAX`.
  - Lines 159–162 build `"/proc/%lu/stat"` inside `stat_path[128]` (maximum output length is `22` bytes including NUL for `UINT32_MAX`), invoke `parse_proc_stat()`, and insert `(pid, start_tick=0, ppid, parent_start_tick=0, comm, parent_comm="")` into `tree`. Processes that exit between `readdir()` and `fopen()` simply cause `parse_proc_stat()` to return `false` (`ENOENT`), which is silently skipped without aborting the scan.
  - Line 165 closes the `/proc` directory handle and returns the count of seeded processes.
- **(b) Runtime State:** On a fresh Ubuntu 24.04 VM with ~180 running processes, this performs 1 `opendir`, ~200 `readdir` iterations, ~180 `openat/read/close` cycles, and ~180 `calloc(1, 120)` allocations (`~21.6 KiB` of process entries + `uthash` bucket array). Every seeded entry has `key.start_tick == 0`, `parent_start_tick == 0`, and `parent_comm[0] == '\0'`.
- **(c) Engineering Rationale:** Gives the detection engine pre-attach process lineage visibility without failing on transient short-lived processes that disappear mid-scan.

---

## 5. Concrete Execution Trace & Decoded Expected Output

### Trace 1: `/proc` Seed -> Service-to-Shell Ancestry Walk -> Stale Tick-0 Leak Demonstration

Consider a live Ubuntu 6.8 host where `nginx` (`PID 1200`, `ppid = 1`, true `starttime = 4200` ticks = `42,000,000,000` ns) is already running before `minisentinel` starts.

1. **Startup Seeding (`ms_proc_tree_seed_from_proc(&tree)`):**
   - `parse_proc_stat("/proc/1200/stat", ...)` reads:
     ```text
     1200 (nginx) S 1 1200 1200 0 -1 4194624 ... 4200 ...
     ```
   - `lparen` points to byte 5 (`'('`), `rparen` points to byte 11 (`')'`), `len = 5`, `comm = "nginx"`, `state = 'S'`, `ppid = 1`. Field 22 (`4200`) is **ignored**.
   - `ms_proc_tree_upsert(&tree, 1200, 0, 1, 0, "nginx", "")` allocates `Entry_1` (120 B):
     ```text
     Entry_1 @ 0x55a00100:
       key = { start_tick = 0x0000000000000000, tgid = 1200, _pad = 0x00000000 }
       ppid = 1, parent_start_tick = 0, comm = "nginx", parent_comm = ""
     ```
   - `tree.count == 1` (ignoring other host processes).

2. **`nginx` (`PID 1200`) forks worker (`PID 1250`, `start_boottime = 98,500,000,123` ns), which runs `execve("/usr/bin/python3")`:**
   - `MS_EVENT_EXEC` arrives with `tgid = 1250`, `start_tick = 98500000123`, `ppid = 1200`, `parent_start_tick = 42000000000`, `comm = "python3"`, `parent_comm = "nginx"`.
   - `ms_proc_tree_upsert(&tree, 1250, 98500000123, 1200, 42000000000, "python3", "nginx")` allocates `Entry_2`:
     ```text
     Entry_2 @ 0x55a00190:
       key = { start_tick = 98500000123, tgid = 1250, _pad = 0 }
       ppid = 1200, parent_start_tick = 42000000000, comm = "python3", parent_comm = "nginx"
     ```
   - `tree.count == 2`.

3. **Worker (`PID 1250`) forks shell (`PID 1251`, `start_boottime = 98,550,000,456` ns), which runs `execve("/bin/sh")`:**
   - `ms_proc_tree_upsert()` inserts `Entry_3` `(1251, 98550000456)` with `ppid = 1250, parent_start_tick = 98500000123`.
   - R1 calls `ms_proc_tree_find_parent(&tree, 1250, 98500000123)`: exact hit on `Entry_2` (`comm = "python3"`, `parent_comm = "nginx"`).
   - If `Entry_2->parent_comm` were empty (for example, if `PID 1250` had also been seeded from `/proc`), the next hop calls `ms_proc_tree_find_parent(&tree, 1200, 42000000000)`:
     - Exact lookup `(1200, 42000000000)` -> **MISS** (units don't even match ticks!).
     - Fallback lookup `(1200, 0)` -> **HIT** on `Entry_1` (`comm = "nginx"`).

4. **Demonstrating the Seeded-Process `execve` Stale-Entry Leak:**
   - Now suppose seeded `PID 1200` (`Entry_1` at key `(1200, 0)`) itself calls `execve("/usr/sbin/nginx")` (graceful binary reload via `SIGUSR2` / `execve`), producing `MS_EVENT_EXEC` with `tgid = 1200, start_tick = 42000000000`.
   - `ms_proc_tree_upsert()` probes `(1200, 42000000000)` -> **MISS** -> allocates `Entry_4` `(1200, 42000000000)`! Now `tree` contains **both** `(1200, 0)` and `(1200, 42000000000)` (`tree.count` increased by `+1`).
   - Later, `PID 1200` exits cleanly: `MS_EVENT_EXIT` arrives with `tgid = 1200, start_tick = 42000000000`.
   - `ms_proc_tree_remove(&tree, 1200, 42000000000)` hits `Entry_4` on line 96, deletes and frees `Entry_4`, and returns `true` **without entering lines 97–100**.
   - **Result:** `Entry_1` `(1200, 0)` (`comm = "nginx"`) **remains permanently leaked in `tree`** and will falsely attribute future PID-1200 recycled parents (that never ran `execve`) to `"nginx"` via `ms_proc_tree_find_parent()`'s tick-0 fallback!

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Error, Parsing, Truncation & API Null-Safety Audit

- **`[BUG FOUND at src/proc_tree.c:110–140, 159–162]` (`parse_proc_stat()` Never Parses Field 22 `starttime` and Breaks on Embedded Newlines in `comm`):**
  ```c
  119:     ok = fgets(buf, sizeof(buf), fp) != NULL;
  ...
  136:     if (sscanf(rparen + 1, " %c %ld", &state, &ppid_val) != 2)
  137:         return false;
  ...
  160:         if (parse_proc_stat(stat_path, comm, sizeof(comm), &ppid) &&
  161:             ms_proc_tree_upsert(tree, (uint32_t)pid, 0, ppid, 0, comm, "") == 0)
  ```
  1. **Missing Field 22 (`starttime`):** While lines 125–128 properly handle spaces and `')'` characters inside `comm` using `strchr(buf, '(')` and `strrchr(buf, ')')`, line 136 stops at field 4 (`ppid_val`) and discards fields 5 through 22 entirely. Every `/proc`-seeded entry is inserted with hardcoded `start_tick = 0`, `parent_start_tick = 0`, and `parent_comm = ""`.
  2. **Embedded `'\n'` in `comm` defeats `fgets()`:** Linux permits literal newline bytes (`0x0a`) inside `task->comm` via `prctl(PR_SET_NAME)` or writing to `/proc/self/comm`. Because `fgets()` stops reading at the first `'\n'`, a process with a newline in `comm` truncates `buf` *before* the closing `')'`, causing `strrchr(buf, ')')` to return `NULL` and silently omitting that process from the bootstrap table. Reading `/proc/<pid>/stat` with `fread(buf, 1, sizeof(buf) - 1, fp)` eliminates this failure mode.
  3. **Defensive `comm_sz == 0` underflow (line 131–132):** If `comm_sz == 0`, `len >= comm_sz` is true and `len = comm_sz - 1` underflows to `SIZE_MAX`, causing an out-of-bounds `memcpy` (not reachable through the current single internal caller passing `sizeof(comm) == 16`, but an unsafe internal invariant).

- **`[BUG FOUND at src/proc_tree.c:16–32]` (Inconsistent `NULL` Pointer Handling in `ms_proc_tree_init()` and `ms_proc_tree_destroy()`):**
  ```c
  16: void ms_proc_tree_init(struct ms_proc_tree *tree)
  17: {
  18:     tree->head = NULL;
  19:     tree->count = 0;
  20: }
  21:
  22: void ms_proc_tree_destroy(struct ms_proc_tree *tree)
  23: {
  24:     struct ms_proc_entry *cur, *tmp;
  25:
  26:     HASH_ITER(hh, tree->head, cur, tmp) {
  ```
  `ms_proc_tree_upsert()`, `ms_proc_tree_find()`, `ms_proc_tree_remove()`, `ms_proc_tree_seed_from_proc()`, and `ms_proc_tree_size()` all guard against `tree == NULL`, whereas `ms_proc_tree_init()` and `ms_proc_tree_destroy()` dereference `tree` unconditionally and segfault if passed `NULL`.

- **Directory Entry Parsing Hygiene (`src/proc_tree.c:153–157`):**
  `strtoul(ent->d_name, &end, 10)` accepts leading whitespace (`" 12"`) and leading signs (`"+12"`), and `errno` is not cleared before calling `strtoul()`. Although kernel-generated `/proc` numeric entries contain only ASCII digits and `ULONG_MAX > UINT32_MAX` catches `ERANGE` on 64-bit `x86_64`, verifying `ent->d_name[0] >= '1' && ent->d_name[0] <= '9'` and resetting `errno = 0` is strictly safer.

### 6.2 `uthash` Composite Key Padding Safety & Struct Alignment Audit

- **Composite Key Padding Hygiene — PASS (with one struct-layout observation):**
  - `init_proc_key()` (`src/proc_tree.c:8–14`) calls `memset(key, 0, sizeof(*key))` before setting `key->start_tick` and `key->tgid`, guaranteeing all 16 bytes (including `key->_pad` at offsets `12..15`) are deterministically zeroed before every `HASH_FIND` (`lines 45, 72, 96, 99`) and `HASH_ADD` (`line 51`).
  - `ms_proc_tree_upsert()` allocates new entries with `calloc(1, sizeof(*entry))` (`line 47`) and assigns `entry->key = key;` (`line 50`). Because `_pad` is a named `ms_u32` member in `struct ms_proc_key`, C11 struct assignment copies `_pad = 0` cleanly into `entry->key._pad`, and `calloc` zeroes the entire 120-byte struct.
- **Implicit Alignment Hole in `struct ms_proc_entry` (`src/proc_tree.h:13–20`):**
  - Placing `uint32_t ppid` (`offset 16`) before `uint64_t parent_start_tick` (`offset 24`) introduces an unnamed 4-byte compiler hole at offsets `20..23`. While `ms_proc_entry` is never hashed as a whole and is allocated via `calloc`, ordering fields in descending alignment (`key`, `parent_start_tick`, `ppid`, `comm`, `parent_comm`, `hh`) would align with the project's explicit-padding discipline (though total `sizeof(struct ms_proc_entry)` stays `120` bytes because `UT_hash_handle hh` requires 8-byte alignment at offset `64`).

### 6.3 Locked Roadmap Invariants & Process Lifecycle Audit

- **`[BUG FOUND at src/proc_tree.c:34–85, 110–167]` (Missing `sysconf(_SC_CLK_TCK)` Nanosecond-to-Tick Conversion & `/proc` Bootstrap Unit Mismatch):**
  - `src/proc_tree.c` never includes `<unistd.h>` and never queries `sysconf(_SC_CLK_TCK)`.
  - `bpf/minisentinel.bpf.c` populates `ev->start_tick` and `ev->parent_start_tick` with raw **nanoseconds** (`task->start_boottime`), whereas Linux `/proc/<pid>/stat` field 22 (`starttime`) reports **clock ticks** (`nsec_to_clock_t(start_boottime) = start_boottime / (10^9 / CLK_TCK)`).
  - Instead of converting BPF nanosecond timestamps into `USER_HZ` clock ticks via integer truncating division (`start_ns / (1000000000ULL / clk_tck)` for `1000000000ULL % clk_tck == 0`, or `(__uint128_t)start_ns * clk_tck / 1000000000ULL`) and parsing field 22 in `parse_proc_stat()` (plus a second pass to link each seeded entry's `parent_start_tick` and `parent_comm` from its seeded parent), the code hardcodes `start_tick = 0` for all `/proc`-seeded entries and relies on the broken tick-0 fallback.

- **`[BUG FOUND at src/proc_tree.c:34–60, 76–108]` (Tick-0 Fallback Causes Permanent Stale-Entry Leak on Seeded `execve()` AND PID-Reuse False Attribution):**
  ```c
  82:     if (!entry && parent_start_tick != 0)
  83:         entry = ms_proc_tree_find(tree, ppid, 0);
  ...
  96:     HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
  97:     if (!entry && start_tick != 0) {
  98:         init_proc_key(&key, tgid, 0);
  99:         HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
  100:     }
  ```
  1. **Permanent Stale-Entry Leak:** When any pre-existing seeded process `(P, 0)` calls `execve()`, `ms_proc_tree_upsert()` inserts a duplicate node `(P, T_ns)` without deleting `(P, 0)`. When `P` later exits, `ms_proc_tree_remove(tree, P, T_ns)` hits `(P, T_ns)` on line 96 and never deletes `(P, 0)`, leaking `(P, 0)` in `tree` forever.
  2. **PID-Reuse Collision:** If that leaked `(P, 0)` entry belonged to a tracked service (`nginx`), and PID `P` is later recycled by a non-service process that forks a shell without calling `execve()` itself, `ms_proc_tree_find_parent(tree, P, T_new)` misses `(P, T_new)` and falls back to `(P, 0)`, falsely attributing the shell to `nginx`!

- **`[BUG FOUND at src/proc_tree.h:13–20 & src/proc_tree.c:34–60]` (Conflates Creator Parent vs. Current Parent on Reparenting & Lacks Non-Leader `execve` `old_pid` Identity Preservation):**
  ```c
  55:     entry->ppid = ppid;
  56:     entry->parent_start_tick = parent_start_tick;
  57:     snprintf(entry->comm, sizeof(entry->comm), "%s", comm ? comm : "");
  58:     snprintf(entry->parent_comm, sizeof(entry->parent_comm), "%s", parent_comm ? parent_comm : "");
  ```
  1. **Creator vs. Current Parent Erasure:** `struct ms_proc_entry` has only one parent slot (`ppid`, `parent_start_tick`, `parent_comm`), which `ms_proc_tree_upsert()` unconditionally overwrites on every `MS_EVENT_EXEC`. Under orphan reparenting (e.g., `nginx` -> child $C_1$ -> grandchild $C_2$; $C_1$ calls `_exit(0)` so kernel reparents $C_2$ to `systemd`/subreaper PID 1 before $C_2$ calls `execve("/bin/sh")`), even if `sched_process_fork` had captured $C_2$'s original creator ($C_1$), `execve` overwrites the parent with `systemd` (`ppid = 1`), destroying the audit trail. A sound table stores immutable `creator_ppid / creator_start_tick` (recorded at fork) alongside mutable `current_ppid / current_parent_start_tick`.
  2. **No Non-Leader `execve` (`old_pid` / `de_thread()`) Reconciliation:** When a worker thread (`pid = old_pid != tgid`) invokes `execve()`, Linux `fs/exec.c:de_thread()` morphs the worker into the thread-group leader (`pid = tgid`, adopting the old leader's `start_boottime`). `proc_tree` exposes no `old_pid` migration path or `fork` handler to reconcile thread-group identity across `de_thread()`.

- **`[BUG FOUND at src/proc_tree.h:13–20, 40 & src/proc_tree.c:87–108]` (Immediate Hard Deletion on `EXIT` Instead of Last-Thread Exit Marking + Delayed TTL Garbage Collection):**
  ```c
  104:     HASH_DEL(tree->head, entry);
  105:     free(entry);
  106:     tree->count--;
  ```
  1. **Breaks Ancestry Chains Under Fast-Exit & Cross-CPU Ringbuf Reordering:** If intermediate parent $C_1$ spawns child $C_2$ and exits immediately—or if CPU 0 reserves `EXIT(C_1)` in the ring buffer nanoseconds before CPU 1 reserves `EXEC(C_2)`—`ms_proc_tree_remove()` immediately destroys $C_1$. When `EXEC(C_2)` arrives moments later, `ms_proc_tree_find_parent()` returns `NULL` and R1 misses the ancestry chain. Correct design marks an entry `exited = true` with `exit_ts_ns = ev->ts_ns` upon last-thread exit (`signal->live == 0`) and reaps exited entries lazily only after a grace TTL (for example, `30–60` seconds) expires.
  2. **Unbounded Leak on Dropped `EXIT` Events:** Because `proc_tree` has neither TTL eviction nor a maximum-entry cap, every process whose `MS_EVENT_EXIT` event is dropped when the 1 MiB ring buffer overflows remains allocated in `tree` until daemon termination.
  3. **Raw Pointer Lifetime Hazard:** `ms_proc_tree_find()` and `ms_proc_tree_find_parent()` return raw pointers to heap nodes (`const struct ms_proc_entry *`). While safe under the current single-threaded event loop (where `rules.c` does not call `ms_proc_tree_remove()` during traversal), any future caching of a returned pointer across an `EXIT` event or TTL sweep triggers an immediate use-after-free.

### 6.4 Memory-Safety Tooling & Allocator Hygiene Audit

- **Valgrind & ASan Cleanliness:** Under synthetic replay (`make test-valgrind`), every `calloc` node is reachable via `tree->head` and freed by `ms_proc_tree_destroy()`, and `init_proc_key()` prevents uninitialized-padding reads.
- **`uthash` Fatal OOM Termination:** `src/proc_tree.c` does not define `#define HASH_NONFATAL_OOM 1` before including `<uthash.h>`. Consequently, although line 48 handles `calloc()` returning `NULL` cleanly by returning `-1`, an out-of-memory failure inside `HASH_ADD()`'s bucket-table allocation (`uthash_malloc`) aborts the entire daemon via `exit(-1)` without running clean BPF link teardown.

---

## 7. Failure Modes, Memory/Concurrency Landmines & Security Limits

1. **Double-Fork Orphan Reparenting Evades R1:** Because `proc_tree` neither tracks `sched_process_fork` nor distinguishes creator parent from current `real_parent`, a compromised `nginx` worker that double-forks (`nginx -> C1 -> C2`, `C1` exits immediately before `C2` calls `execve("/bin/sh")`) arrives with `ppid = 1`, `parent_comm = "systemd"`. `ms_proc_tree_upsert()` records `systemd` as the parent, defeating both R1 and R2.
2. **Fast-Parent-Exit Race Evades Multi-Hop R1:** Even without double-forking, if `nginx` spawns `helper` which spawns `/bin/sh` and `helper` calls `_exit(0)` before `/bin/sh` finishes `exec_binprm()` (or on another CPU whose `EXIT` reserves a ringbuf slot first), `ms_proc_tree_remove()` hard-deletes `helper` before `/bin/sh`'s `MS_EVENT_EXEC` is evaluated, severing the chain to `nginx`.
3. **Silent `/proc` Seeding Evasion via Embedded Newline in `comm`:** A pre-existing malicious process that executes `prctl(PR_SET_NAME, "svc\nhelper")` before `minisentinel` starts causes `fgets()` in `parse_proc_stat()` to stop at `'\n'`, so `strrchr(buf, ')')` fails and the process is absent from the seeded `proc_tree`.
4. **Long-Running Daemon Memory Exhaustion Under Ring-Buffer Drops:** Under sustained ring-buffer saturation (`drop_cnt > 0`), dropped `MS_EVENT_EXIT` records leave dead `struct ms_proc_entry` nodes (`120` bytes + glibc chunk overhead + `uthash` bucket expansion) pinned in RAM forever because there is no periodic TTL sweep or `/proc/<pid>` liveness reconciliation.
5. **Startup TOCTOU Between `ms_proc_tree_seed_from_proc()` and Probe Attachment:** If `ms_proc_tree_seed_from_proc()` runs *before* eBPF probes are attached, processes forked in the window between the `/proc` scan and `bpf_link` attachment are missed; if it runs *after* probes are attached, `/proc` seeding overwrites real `start_tick`? Actually no—because seeded entries have `start_tick = 0` while BPF entries have `start_tick = start_boottime`, running seeding *after* attach inserts **duplicate** `(pid, 0)` entries alongside live `(pid, start_ns)` entries! Only unifying both sides onto `(tgid, start_tick_in_USER_HZ)` allows idempotent post-attach seeding!

---

## 8. Primary Sources & References

- **Books:**
  - Michael Kerrisk, *The Linux Programming Interface* (No Starch Press, 2010), Chapter 26: "Monitoring Child Processes" (orphan reparenting, `PR_SET_CHILD_SUBREAPER`) and Chapter 12: "System and Process Information" (`/proc/<pid>/stat` semantics).
  - Robert Love, *Linux Kernel Development*, 3rd Edition (Addison-Wesley, 2010), Chapter 3: "Process Management" (`task_struct`, `real_parent` vs `parent`, `tgid` vs `pid`).
  - ISO/IEC 9899:2011 (C11 Standard), Section 6.2.6.1p6 (indeterminate value of struct padding bytes upon value copy or partial initialization).
- **Man Pages:**
  - `proc_pid_stat(5)` manual page (exact specification of fields 1–52, `comm` parenthesization, and field 22 `starttime` expressed in clock ticks).
  - `sysconf(3)` manual page (`_SC_CLK_TCK` — clock ticks per second).
  - `prctl(2)` manual page (`PR_SET_NAME` — 16-byte `comm` including arbitrary non-NUL bytes; `PR_SET_CHILD_SUBREAPER`).
  - `uthash` User Guide (`https://troydhanson.github.io/uthash/userguide.html`, section "Structure keys" detailing mandatory `memset` zeroing of struct key padding and `HASH_NONFATAL_OOM`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `fs/proc/array.c`, function `do_task_stat()` (formatting of `(comm)` via `proc_task_name()` and field 22 via `nsec_to_clock_t(task->start_boottime)`).
  - `kernel/time/time.c`, function `nsec_to_clock_t()` (truncating division by `NSEC_PER_SEC / USER_HZ`).
  - `kernel/fork.c`, function `copy_process()` (`p->start_boottime = ktime_get_boottime_ns()`).
  - `kernel/exit.c`, functions `forget_original_parent()` and `find_new_reaper()` (orphan reparenting to subreaper or child reaper PID 1).

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Verify Compiled DWARF Offsets & Implicit Padding of `ms_proc_entry` and `ms_proc_tree`
```bash
gdb -batch \
  -ex "ptype /o struct ms_proc_entry" \
  -ex "ptype /o struct ms_proc_tree" \
  -ex "ptype /o UT_hash_handle" \
  build/minisentinel
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
/* offset      |    size */  type = struct ms_proc_entry {
/*      0      |      16 */    struct ms_proc_key {
/*      0      |       8 */        ms_u64 start_tick;
/*      8      |       4 */        ms_u32 tgid;
/*     12      |       4 */        ms_u32 _pad;

                                   /* total size (bytes):   16 */
                               } key;
/*     16      |       4 */    uint32_t ppid;
/* XXX  4-byte hole      */
/*     24      |       8 */    uint64_t parent_start_tick;
/*     32      |      16 */    char comm[16];
/*     48      |      16 */    char parent_comm[16];
/*     64      |      56 */    UT_hash_handle hh;

                               /* total size (bytes):  120 */
                             }
/* offset      |    size */  type = struct ms_proc_tree {
/*      0      |       8 */    struct ms_proc_entry *head;
/*      8      |       8 */    size_t count;

                               /* total size (bytes):   16 */
                             }
type = struct UT_hash_handle {
/*      0      |       8 */    struct UT_hash_table *tbl;
/*      8      |       8 */    void *prev;
/*     16      |       8 */    void *next;
/*     24      |       8 */    struct UT_hash_handle *hh_prev;
/*     32      |       8 */    struct UT_hash_handle *hh_next;
/*     40      |       8 */    const void *key;
/*     48      |       4 */    unsigned int keylen;
/*     52      |       4 */    unsigned int hashv;

                               /* total size (bytes):   56 */
                             }
```

### Command 2: Verify `CLK_TCK` and Inspect Field 2 (`comm`), Field 4 (`ppid`), and Field 22 (`starttime`) of `/proc/self/stat`
```bash
getconf CLK_TCK
cat /proc/self/stat
python3 -c '
import os
s = open("/proc/self/stat").read()
lp, rp = s.find("("), s.rfind(")")
fields = s[rp+2:].split()
clk = os.sysconf("SC_CLK_TCK")
print(f"comm={s[lp+1:rp]!r} state={fields[0]} ppid={fields[1]} starttime_ticks={fields[19]} clk_tck={clk} approx_boottime_ns={int(fields[19])*(10**9//clk)}")
'
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
100
4812 (cat) R 4790 4812 4790 34816 4812 4194304 ... 1448123 ...
comm='python3' state=R ppid=4790 starttime_ticks=1448125 clk_tck=100 approx_boottime_ns=14481250000000
```

### Command 3: Inspect GCC `-O2` Assembly of `init_proc_key()` / `ms_proc_tree_find()` to Confirm Zero-Padding Store
```bash
objdump -d -S --disassemble=ms_proc_tree_find build/minisentinel | head -n 35
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
0000000000005340 <ms_proc_tree_find>:
    5340:	endbr64
    5344:	test   %rdi,%rdi
    5347:	je     53c0 <ms_proc_tree_find+0x80>
    5349:	test   %esi,%esi
    534b:	je     53c0 <ms_proc_tree_find+0x80>
    ...
    5358:	mov    %rdx,(%rsp)          # key.start_tick (bytes 0..7)
    535c:	mov    %esi,0x8(%rsp)       # key.tgid       (bytes 8..11)
    5360:	movl   $0x0,0xc(%rsp)       # key._pad = 0   (bytes 12..15)
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** In `fs/proc/array.c:do_task_stat()`, trace how `proc_task_name()` escapes characters inside `task->comm` vs. how raw bytes are emitted into `/proc/<pid>/stat`: does `do_task_stat()` call `seq_escape()` on `'\n'` inside `comm`, or can a userspace process calling `prctl(PR_SET_NAME, "a\nb")` actually produce a literal multi-line `/proc/<pid>/stat` file? Verify by tracing `proc_task_name()` in `fs/proc/array.c`.
2. **[ABI / Memory-Layout / Compiler & Allocator Trap]:** Suppose `struct ms_proc_key` were defined *without* the explicit `ms_u32 _pad;` member (leaving 4 unnamed tail-padding bytes at offsets `12..15`), and `init_proc_key()` called `memset(&key, 0, sizeof(key))` followed by `entry->key = key;` on line 50 of `src/proc_tree.c`. Under ISO C11 §6.2.6.1p6 and GCC 13 `-O2` scalar replacement of aggregates (SRA), explain whether the compiler is legally permitted to omit copying bytes `12..15` during `entry->key = key;` and leave indeterminate bytes in `entry->key` if `entry` had been allocated via `malloc()` instead of `calloc()`.
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** Suppose `ms_proc_tree_seed_from_proc()` is upgraded to parse field 22 (`starttime`) and eBPF events are converted via `start_ns / (1000000000ULL / clk_tck)`. Trace `kernel/fork.c:copy_process()` and `kernel/time/timekeeping.c` to determine whether a process forked on CPU 0 with `start_boottime = 10,000,009,999` ns can ever disagree by `±1` tick between `fs/proc/array.c:do_task_stat()` and `BPF_CORE_READ(task, start_boottime) / 10000000ULL`, including across a system suspend/resume cycle (`CLOCK_BOOTTIME` jump) and inside a PID namespace (`ns->pid_ns_for_children`) or time namespace (`timens_offsets.boottime`).
4. **[Adversarial Evasion / Bypass Mechanic]:** An attacker running inside a compromised `nginx` worker wants to poison or evade `src/proc_tree.c` without triggering `MS_EVENT_EXEC` for an intermediate helper. Construct an exact syscall sequence using `fork()`, `prctl(PR_SET_CHILD_SUBREAPER)`, or `pid_max` wrap-around that causes either (a) a stale `(tgid, 0)` seeded entry to misattribute an unrelated process, or (b) `ms_proc_tree_find_parent()` to terminate early with `NULL` before reaching `nginx` during R1 ancestry traversal.

---

# MiniSentinel Deep-Dive — Chapter 05: `src/rules.h` & `src/rules.c`

## 1. The Systems / Kernel Problem This Module Solves

Capturing raw telemetry (`EXEC`, `EXIT`, `OPENAT`, `LSM_DENY`) from Linux `v6.8` in `bpf/minisentinel.bpf.c` only solves half the host intrusion detection problem. Turning a continuous stream of 360-byte `struct ms_event` ring-buffer records into low-noise, actionable security alerts in Ring 3 requires solving five distinct systems engineering challenges inside `src/rules.h` and `src/rules.c`:

1. **Stateful Multi-Rule Correlation Over a Single-Pass Event Stream:** Every incoming `MS_EVENT_EXEC` must synchronously update the userspace process tree (`ms_proc_tree_upsert`), evaluate multi-hop ancestry lineage (`R1`), evaluate immediate shell-creator allowlists (`R2`), and maintain per-UID sliding time windows (`R3`) without blocking the `ring_buffer__poll()` consumer loop long enough to saturate the 1 MiB kernel ring buffer.
2. **Non-Monotonic Cross-CPU Event Timestamps:** Because `BPF_MAP_TYPE_RINGBUF` commits slots in `bpf_ringbuf_reserve()` order while `e->ts_ns = bpf_ktime_get_ns()` is sampled after reservation across multiple CPUs, consecutive events delivered to `ms_rules_handle_event()` can arrive with `ev->ts_ns < prev_ev->ts_ns`. Sliding-window rate limiters (`R3`) must therefore guard against unsigned 64-bit subtraction underflow, retrograde cutoff computation, and out-of-order queue insertion.
3. **Bounded Memory Under Burst Spawns & Multi-UID Churn:** Tracking timestamps per UID in a sliding window (`struct ms_uid_window`) requires an $O(1)$ amortized ring buffer / circular deque that evicts expired timestamps, suppresses duplicate alert floods during an active burst (cooldown), and frees idle UID hash entries so long-running daemons never leak memory.
4. **Safe Structured Output Over Untrusted Kernel/User Strings:** Process `comm` names and `openat()` pathnames are attacker-controlled byte arrays—Linux VFS allows quotes, backslashes, control characters (`0x01..0x1f`), newlines (`0x0a`), and arbitrary non-UTF-8 bytes (`0x80..0xff`) inside filenames and `task->comm`. Formatting JSON or text alerts without proper escaping, truncation tracking, and bounds checks risks malformed JSON, log forging, or out-of-bounds reads.
5. **Offline Deterministic Replay Without Kernel Dependencies:** By decoupling `ms_rule_engine` entirely from `libbpf` and kernel file descriptors (accepting `const struct ms_event *` and emitting structured `struct ms_alert` callbacks plus optional `FILE *out` output), the entire detection engine can be stress-tested offline under Valgrind (`make test-valgrind`) with zero kernel privileges.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 Locked Detection Ruleset (R1–R4) Semantics
MiniSentinel's baseline detection logic evaluates four behavioral security rules plus one optional LSM enforcement alert path:
- **R1 (`MS_RULE_R1_SVC_SHELL` — Service-to-Shell Ancestry Chain):** Fires on `MS_EVENT_EXEC` when the executed binary is a shell (`path_basename(ev->path)` or `ev->comm` matches `cfg.shells`) and either the immediate parent (`ev->parent_comm`) or any ancestor reachable through `ms_proc_tree_find_parent()` (up to `MS_MAX_ANCESTOR_DEPTH = 64` hops) matches `cfg.services` (`nginx`, `sshd`, `cron`, `apache2`, `httpd`, `ms_test_svc`, or CLI-added services).
- **R2 (`MS_RULE_R2_UNALLOWED` — Non-Allowlisted Shell Creator):** Fires on `MS_EVENT_EXEC` when a shell is spawned by an immediate parent not present in `cfg.allow_parents` (`login`, `systemd`, `tmux`, `screen`, `bash`, `sh`, `dash`, `zsh`, `sudo`, `su`, `make`, `init`, or CLI-added parents). **Locked specification invariant:** R2 must **exclude R1** so that a service-to-shell chain emits a single R1 alert rather than duplicate R1 + R2 alerts for the same `execve` event (audited in Section 6.1).
- **R3 (`MS_RULE_R3_SPAWN_RATE` — Sliding-Window Spawn Rate):** Fires on `MS_EVENT_EXEC` when a single UID exceeds `rate_limit_n` (default `20`, triggering at count `21`) executions within `rate_window_sec` seconds (default `5` s = `5,000,000,000` ns), with cooldown suppression preventing repeated alerts on every subsequent event during the same burst window.
- **R4 (`MS_RULE_R4_SENS_OPEN` — Sensitive-Prefix `openat`/`openat2` Observation):** Fires on `MS_EVENT_OPENAT` when the pre-DAC pathname captured at `sys_enter` starts with any prefix in `cfg.sensitive_prefixes` (`/etc/shadow`, `/etc/sudoers`, `/root/.ssh`, `/tmp/minisentinel_test/secret/`, or CLI-added prefixes).
- **LSM Enforcement Alert (`MS_RULE_LSM_ENFORCE`):** Fires on `MS_EVENT_LSM_DENY` when the optional `lsm/file_open` BPF hook denies access to `MS_LSM_CANARY_PATH` with `-EACCES`.

### 2.2 C Language & Library Primitives Used in `src/rules.h` & `src/rules.c`
- **Function Pointer Callback (`typedef void (*ms_alert_cb_t)(const struct ms_alert *alert, void *ctx);`):** Stores a pair of an 8-byte code pointer (`alert_cb`) and an opaque 8-byte closure pointer (`alert_ctx`) inside `struct ms_rule_config`. Every alert invokes `alert_cb(&a, alert_ctx)` before checking `quiet` or `out`, allowing unit tests to inspect exact `struct ms_alert` fields in memory without parsing stdout.
- **`__attribute__((format(printf, 5, 6)))` (`src/rules.c:137`):** GCC/Clang attribute instructing the compiler to validate `emit_alert()`'s 5th parameter (`const char *fmt`) against variadic arguments starting at parameter 6 (`...`) at compile time under `-Wformat -Werror`, catching mismatched `%u`/`%zu`/`%" PRIu64 "` format specifiers before runtime.
- **`<stdarg.h>` (`va_list`, `va_start`, `vsnprintf`, `va_end`):** Standard variadic forwarding mechanism allowing `emit_alert()` to format arbitrary rule-specific detail strings directly into `a.detail[384]`.
- **`<inttypes.h>` (`PRIu64`, `PRIu32`):** Portable `printf` format macros expanding on `x86_64` LP64 Linux to `"lu"` (`uint64_t` = `unsigned long`) and `"u"` (`uint32_t` = `unsigned int`).
- **Circular Array Deque (`head`, `count`, `cap` in `struct ms_uid_window`):** Stores active `uint64_t` timestamps in a contiguous heap array `uint64_t *ts` of length `cap` (power-of-two growth: `32 -> 64 -> 128 -> ...`). The oldest element sits at `ts[head]`; the next insertion slot sits at `(head + count) % cap`; advancing `head = (head + 1) % cap` and decrementing `count` pops the oldest element in $O(1)$ time with zero array shifting.
- **`uthash` Integer-Key Macros (`HASH_FIND_INT`, `HASH_ADD_INT`):** Defined in `/usr/include/uthash.h:496–499` as wrappers around `HASH_FIND(hh, head, findint, sizeof(int), out)` and `HASH_ADD(hh, head, intfield, sizeof(int), add)`. Because `sizeof(int) == 4 == sizeof(uint32_t)` on `x86_64` Linux, they hash the 4 bytes of `uid` directly with `HASH_JEN`.
- **RFC 8259 JSON String Escaping:** Under RFC 8259 §7 and §8.1, valid JSON strings must escape `"` (`\"`), `\` (`\\`), and all Unicode control characters `U+0000` through `U+001F` (`\u00XX`), **and** the entire JSON document must be valid UTF-8 (meaning raw non-UTF-8 bytes in `0x80..0xff` are illegal in RFC 8259 JSON).

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

All struct offsets, hole sizes, and total byte footprints below are verified directly against DWARF metadata in `build/minisentinel` (`gdb -batch -ex "ptype /o ..."`).

### 3.1 `struct ms_alert` Complete Byte Map (704 Bytes, 8-Byte Aligned, 11 Cache Lines)

```text
Byte Offset   0                   1                   2                   3
(Decimal)     0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
             +-------+-------+---------------+-------+-------+-------+-------+
  0 ..  31   | rule  | HOLE  |     ts_ns     | tgid  | ppid  |  uid  |sys_nr |  (32 B)
             +-------+-------+---------------+-------+-------+-------+-------+
 32 ..  63   |        comm[0..15] (16 B)     |     parent_comm[0..15] (16 B) |  (32 B)
             +===============================+===============================+  <-- Cache Line 1 (64 B)
 64 .. 319   |                        path[0..255] (256 B)                   |  (4 Cache Lines)
             +===============================================================+  <-- Cache Line 5 (320 B)
320 .. 703   |                       detail[0..383] (384 B)                  |  (6 Cache Lines)
             +===============================================================+
Total = 704 bytes (704 / 64 = 11 exact cache lines; 4-byte IMPLICIT hole at offsets 4..7)
```

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Notes / Padding |
|---|---|---:|---:|---:|---|
| `rule` | `enum ms_rule_id` | `0` (`0x00`) | 4 | 4 | Underlying 4-byte integer enum (`1..5`) |
| *(implicit hole)* | *(compiler pad)* | `4` (`0x04`) | 4 | — | **4-byte unnamed hole** aligning `ts_ns` to 8 B |
| `ts_ns` | `uint64_t` | `8` (`0x08`) | 8 | 8 | Event monotonic timestamp copied from `ev->ts_ns` |
| `tgid` | `uint32_t` | `16` (`0x10`) | 4 | 4 | Process TGID (`ev->tgid`) |
| `ppid` | `uint32_t` | `20` (`0x14`) | 4 | 4 | Parent TGID (`ev->ppid`) |
| `uid` | `uint32_t` | `24` (`0x18`) | 4 | 4 | Process real UID (`ev->uid`) |
| `syscall_nr` | `uint32_t` | `28` (`0x1c`) | 4 | 4 | Syscall number (`ev->syscall_nr`); omitted from log output |
| `comm` | `char[16]` | `32` (`0x20`) | 16 | 1 | Process `comm` |
| `parent_comm` | `char[16]` | `48` (`0x30`) | 16 | 1 | Resolved parent `comm` |
| `path` | `char[256]` | `64` (`0x40`) | 256 | 1 | Binary path (`EXEC`) or target path (`OPENAT`/`LSM_DENY`) |
| `detail` | `char[384]` | `320` (`0x140`) | 384 | 1 | Formatted rule detail string |

### 3.2 `struct ms_rule_config` (11,336 Bytes) & `struct ms_rule_engine` (11,432 Bytes)

| Enclosing Struct | Field | C Type | `offsetof` | Size (B) | Alignment (B) | Notes / Padding |
|---|---|---|---:|---:|---:|---|
| `ms_rule_config` | `services` | `char[64][16]` | `0` | 1,024 | 1 | Up to 64 tracked service `comm` names |
| `ms_rule_config` | `num_services` | `size_t` | `1,024` | 8 | 8 | Active count (`0..64`) |
| `ms_rule_config` | `allow_parents` | `char[64][16]` | `1,032` | 1,024 | 1 | Up to 64 R2 allowlisted parent `comm` names |
| `ms_rule_config` | `num_allow_parents` | `size_t` | `2,056` | 8 | 8 | Active count (`0..64`) |
| `ms_rule_config` | `shells` | `char[64][16]` | `2,064` | 1,024 | 1 | Up to 64 shell basenames/`comm` names |
| `ms_rule_config` | `num_shells` | `size_t` | `3,088` | 8 | 8 | Active count (`0..64`) |
| `ms_rule_config` | `sensitive_prefixes` | `char[64][128]` | `3,096` | 8,192 | 1 | Up to 64 R4 sensitive path prefixes |
| `ms_rule_config` | `num_sensitive_prefixes` | `size_t` | `11,288` | 8 | 8 | Active count (`0..64`) |
| `ms_rule_config` | `rate_limit_n` | `uint32_t` | `11,296` | 4 | 4 | R3 threshold `N` (default `20`) |
| `ms_rule_config` | `rate_window_sec` | `uint32_t` | `11,300` | 4 | 4 | R3 window `T` in seconds (default `5`) |
| `ms_rule_config` | `json_output` | `bool` (`_Bool`) | `11,304` | 1 | 1 | `true` for JSONL, `false` for plain text |
| `ms_rule_config` | `quiet` | `bool` (`_Bool`) | `11,305` | 1 | 1 | Suppresses `FILE *out` output when `true` |
| `ms_rule_config` | *(implicit hole)* | *(compiler pad)* | `11,306` | 6 | — | **6-byte unnamed hole** aligning `FILE *out` to 8 B |
| `ms_rule_config` | `out` | `FILE *` | `11,312` | 8 | 8 | Output stream (default `stdout`) |
| `ms_rule_config` | `alert_cb` | `ms_alert_cb_t` | `11,320` | 8 | 8 | Optional in-memory alert callback |
| `ms_rule_config` | `alert_ctx` | `void *` | `11,328` | 8 | 8 | Opaque user context passed to `alert_cb` |
| **`ms_rule_engine`** | `cfg` | `struct ms_rule_config` | `0` | 11,336 | 8 | By-value copy of active rule configuration |
| **`ms_rule_engine`** | `tree` | `struct ms_proc_tree *` | `11,336` | 8 | 8 | Borrowed pointer to process lineage table |
| **`ms_rule_engine`** | `uid_windows` | `struct ms_uid_window *` | `11,344` | 8 | 8 | `uthash` head pointer for R3 per-UID windows |
| **`ms_rule_engine`** | `stats` | `struct ms_rule_stats` | `11,352` | 80 | 8 | 10 contiguous `uint64_t` counters (`0` holes; ends at `11,432`) |

### 3.3 `struct ms_uid_window` Complete Byte Map (104 Bytes, 8-Byte Aligned) & Circular Deque Diagram

| Field | C Type | `offsetof` | Size (B) | Alignment (B) | Notes / Padding |
|---|---|---:|---:|---:|---|
| `uid` | `uint32_t` | `0` (`0x00`) | 4 | 4 | `uthash` integer key (`HASH_FIND_INT` / `HASH_ADD_INT`) |
| *(implicit hole)* | *(compiler pad)* | `4` (`0x04`) | 4 | — | **4-byte unnamed hole** aligning `uint64_t *ts` to 8 B |
| `ts` | `uint64_t *` | `8` (`0x08`) | 8 | 8 | Heap-allocated circular array of `cap` `uint64_t` timestamps |
| `cap` | `size_t` | `16` (`0x10`) | 8 | 8 | Allocated slot count (`0`, then `32, 64, 128, ...`, never shrinks) |
| `head` | `size_t` | `24` (`0x18`) | 8 | 8 | Index of oldest active timestamp (`0 <= head < cap`) |
| `count` | `size_t` | `32` (`0x20`) | 8 | 8 | Number of active timestamps (`0 <= count <= cap`) |
| `last_alert_ns` | `uint64_t` | `40` (`0x28`) | 8 | 8 | Timestamp of most recent R3 alert for this UID (`0` = none) |
| `hh` | `UT_hash_handle` | `48` (`0x30`) | 56 | 8 | Intrusive `uthash` handle (bytes `48..103`) |

```text
  Circular Timestamp Deque inside struct ms_uid_window (example: cap = 8, head = 6, count = 4):

  Array index:   [0]        [1]        [2]     [3]     [4]     [5]        [6]        [7]
               +----------+----------+-------+-------+-------+-------+----------+----------+
  w->ts[]:     |  t_2     |  t_3     | free  | free  | free  | free  |  t_0     |  t_1     |
               +----------+----------+-------+-------+-------+-------+----------+----------+
                                        ^                                ^
                                        |                                |
                            tail = (head + count) % cap = 2           head = 6 (oldest)

  * prune_uid_window(w, cutoff_ns): while (count > 0 && ts[head] < cutoff_ns) advance head, count--
  * uid_window_push(w, ts_ns):      if (count == cap) realloc-linearize to 2*cap with head=0;
                                    write ts[(head + count++) % cap] = ts_ns
  * WARNING: Assumes ts_ns arrives monotonically non-decreasing (t_0 <= t_1 <= t_2 <= t_3)!
             If cross-CPU out-of-order t_3 < t_2 arrives, pruning stops at t_2 and traps t_3!
```

### 3.4 `ms_rules_handle_event()` Dispatch Flow

```text
  ms_rules_handle_event(eng, ev)
    |
    +-- eng->stats.events_total++
    |
    +-- [MS_EVENT_EXEC]:
    |     1. eng->stats.events_exec++
    |     2. if (eng->tree) ms_proc_tree_upsert(...)
    |     3. if (is_shell(basename(ev->path)) || is_shell(ev->comm)):
    |          a. check_r1_service_to_shell(eng, ev)  --> walks up to 64 hops in eng->tree
    |          b. check_r2_unallowed_shell(eng, ev)   --> [BUG: runs even if R1 already fired!]
    |     4. check_r3_spawn_rate(eng, ev)             --> periodic GC (&1023), prune, push, cooldown
    |
    +-- [MS_EVENT_EXIT]:
    |     1. eng->stats.events_exit++
    |     2. if (eng->tree) ms_proc_tree_remove(eng->tree, ev->tgid, ev->start_tick)
    |
    +-- [MS_EVENT_OPENAT]:
    |     1. eng->stats.events_openat++
    |     2. check_r4_sensitive_openat(eng, ev)       --> prefix strncmp loop
    |
    +-- [MS_EVENT_LSM_DENY]:
          1. eng->stats.events_lsm_deny++
          2. emit_alert(eng, MS_RULE_LSM_ENFORCE, ...)
```

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Part A: `src/rules.h` (Lines 1–99)

#### `src/rules.h` Lines 1–15: Include Guards, Headers & Sizing Constants
```c
1: #ifndef MINISENTINEL_RULES_H
2: #define MINISENTINEL_RULES_H
3:
4: #include <stdbool.h>
5: #include <stddef.h>
6: #include <stdint.h>
7: #include <stdio.h>
8: #include <uthash.h>
9:
10: #include "common.h"
11: #include "proc_tree.h"
12:
13: #define MS_MAX_LIST_ITEMS 64
14: #define MS_MAX_ITEM_LEN   128
15: #define MS_DETAIL_LEN     384
```
- **(a) Syntax & Mechanics:** Standard header guard (`MINISENTINEL_RULES_H`). Includes `<stdio.h>` for `FILE *`, `<uthash.h>` for `UT_hash_handle` inside `struct ms_uid_window`, `"common.h"` for `struct ms_event`/`MS_COMM_LEN`/`MS_PATH_LEN`, and `"proc_tree.h"` for `struct ms_proc_tree` and `MS_MAX_ANCESTOR_DEPTH`. Defines fixed compile-time list limits: up to `64` items per allowlist/service/shell/prefix array, `128` bytes per sensitive path prefix, and `384` bytes per formatted alert detail buffer.
- **(b) Runtime State:** Compile-time macros determining the static array extents embedded inside `struct ms_rule_config` (`11,336` B) and `struct ms_alert` (`704` B).
- **(c) Engineering Rationale:** Fixed-capacity embedded arrays inside `ms_rule_config` avoid dynamic string allocations during configuration setup so `ms_rule_config` can be copied by value (`eng->cfg = *cfg`) with zero heap ownership ambiguity.

#### `src/rules.h` Lines 17–38: `enum ms_rule_id`, `struct ms_alert` & `ms_alert_cb_t`
```c
17: enum ms_rule_id {
18:     MS_RULE_R1_SVC_SHELL  = 1,
19:     MS_RULE_R2_UNALLOWED  = 2,
20:     MS_RULE_R3_SPAWN_RATE = 3,
21:     MS_RULE_R4_SENS_OPEN  = 4,
22:     MS_RULE_LSM_ENFORCE   = 5,
23: };
24:
25: struct ms_alert {
26:     enum ms_rule_id rule;
27:     uint64_t        ts_ns;
28:     uint32_t        tgid;
29:     uint32_t        ppid;
30:     uint32_t        uid;
31:     uint32_t        syscall_nr;
32:     char            comm[MS_COMM_LEN];
33:     char            parent_comm[MS_COMM_LEN];
34:     char            path[MS_PATH_LEN];
35:     char            detail[MS_DETAIL_LEN];
36: };
37:
38: typedef void (*ms_alert_cb_t)(const struct ms_alert *alert, void *ctx);
```
- **(a) Syntax & Mechanics:** Enumerates the 5 rule identifiers (`1..5`), defines the 704-byte alert payload struct (`struct ms_alert`), and declares the callback function-pointer signature `ms_alert_cb_t`.
- **(b) Runtime State:** `struct ms_alert` is materialized transiently on the stack inside `emit_alert()` (`src/rules.c:142`) and passed as `const struct ms_alert *` to `alert_cb` (meaning any callback wishing to retain alerts beyond its return must copy the 704-byte struct). Note the 4-byte implicit padding hole between `rule` (offset `0`) and `ts_ns` (offset `8`), and the complete absence of `cpu_id` and `cpu_seq` evidence correlation fields (audited in Section 6.3).
- **(c) Engineering Rationale:** Starting `enum ms_rule_id` at `1` guarantees a zero-initialized `struct ms_alert` cannot masquerade as an R1 alert.

#### `src/rules.h` Lines 40–56: `struct ms_rule_config`
```c
40: struct ms_rule_config {
41:     char          services[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
42:     size_t        num_services;
43:     char          allow_parents[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
44:     size_t        num_allow_parents;
45:     char          shells[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
46:     size_t        num_shells;
47:     char          sensitive_prefixes[MS_MAX_LIST_ITEMS][MS_MAX_ITEM_LEN];
48:     size_t        num_sensitive_prefixes;
49:     uint32_t      rate_limit_n;
50:     uint32_t      rate_window_sec;
51:     bool          json_output;
52:     bool          quiet;
53:     FILE         *out;
54:     ms_alert_cb_t alert_cb;
55:     void         *alert_ctx;
56: };
```
- **(a) Syntax & Mechanics:** Aggregates all four rule policy lists, R3 rate-limit parameters (`rate_limit_n`, `rate_window_sec`), formatting/suppression flags (`json_output`, `quiet`), and output sinks (`out`, `alert_cb`, `alert_ctx`) into a single 11,336-byte configuration record.
- **(b) Runtime State:** Dominated by `sensitive_prefixes[64][128]` (`8,192` bytes) and the three `64 x 16` `comm` tables (`3,072` bytes). Because `ms_rule_engine` embeds `struct ms_rule_config cfg` directly by value, allocating a local `struct ms_rule_config` + `struct ms_rule_engine` on a single stack frame uses `22,768` bytes (`~22.2 KiB`) of stack space (safe on Linux's default `8 MiB` user thread stack, though heavy for constrained pthread stacks).
- **(c) Engineering Rationale:** Allows CLI parsing in `main.c` and test cases in `test_replay.c` to configure all rules declaratively before initializing `ms_rule_engine`.

#### `src/rules.h` Lines 58–86: `struct ms_uid_window`, `struct ms_rule_stats` & `struct ms_rule_engine`
```c
58: struct ms_uid_window {
59:     uint32_t       uid;
60:     uint64_t      *ts;
61:     size_t         cap;
62:     size_t         head;
63:     size_t         count;
64:     uint64_t       last_alert_ns;
65:     UT_hash_handle hh;
66: };
67:
68: struct ms_rule_stats {
69:     uint64_t events_total;
70:     uint64_t events_exec;
71:     uint64_t events_exit;
72:     uint64_t events_openat;
73:     uint64_t events_lsm_deny;
74:     uint64_t alerts_r1;
75:     uint64_t alerts_r2;
76:     uint64_t alerts_r3;
77:     uint64_t alerts_r4;
78:     uint64_t alerts_lsm;
79: };
80:
81: struct ms_rule_engine {
82:     struct ms_rule_config  cfg;
83:     struct ms_proc_tree   *tree;
84:     struct ms_uid_window  *uid_windows;
85:     struct ms_rule_stats   stats;
86: };
```
- **(a) Syntax & Mechanics:**
  - `struct ms_uid_window` (104 B) holds one UID's R3 circular timestamp deque, last alert timestamp, and intrusive `UT_hash_handle hh`.
  - `struct ms_rule_stats` (80 B) tracks 10 monotonic 64-bit event and alert counters.
  - `struct ms_rule_engine` (11,432 B) ties together configuration, borrowed `tree` pointer, owned `uid_windows` hash table, and runtime statistics.
- **(b) Runtime State:** Notice that `struct ms_rule_engine` has **no `uint64_t max_ts_ns` (high-water mark `t_hw`)** field to track the maximum timestamp observed across CPUs (audited in Section 6.3).
- **(c) Engineering Rationale:** Encapsulating all mutable state inside `struct ms_rule_engine` eliminates global mutable variables, making multiple independent engine instances possible in unit tests.

#### `src/rules.h` Lines 88–99: Public API Declarations
```c
88: void ms_rule_config_default(struct ms_rule_config *cfg);
89: bool ms_rule_config_add_service(struct ms_rule_config *cfg, const char *name);
90: bool ms_rule_config_add_allow_parent(struct ms_rule_config *cfg, const char *name);
91: bool ms_rule_config_add_sensitive_prefix(struct ms_rule_config *cfg, const char *prefix);
92:
93: void ms_rules_init(struct ms_rule_engine *eng, struct ms_proc_tree *tree,
94:                    const struct ms_rule_config *cfg);
95: void ms_rules_destroy(struct ms_rule_engine *eng);
96: void ms_rules_handle_event(struct ms_rule_engine *eng, const struct ms_event *ev);
97: const char *ms_rule_name(enum ms_rule_id id);
98:
99: #endif /* MINISENTINEL_RULES_H */
```
- **(a) Syntax & Mechanics:** Declares configuration builders (`default`, `add_service`, `add_allow_parent`, `add_sensitive_prefix`), engine lifecycle (`init`, `destroy`), event ingestion (`handle_event`), and rule ID stringification (`ms_rule_name`). Notice there is no `ms_rule_config_add_shell()` helper, leaving the shell set fixed unless callers mutate `cfg.shells` directly.
- **(b) Runtime State:** Compile-time external-linkage prototypes.
- **(c) Engineering Rationale:** Keeps the public boundary minimal: callers drive the entire engine by passing every ring-buffer event to `ms_rules_handle_event()`.

---

### Part B: `src/rules.c` (Lines 1–392)

#### `src/rules.c` Lines 1–15: Includes, Macros & `path_basename()`
```c
1: #include "rules.h"
2:
3: #include <inttypes.h>
4: #include <stdarg.h>
5: #include <stdlib.h>
6: #include <string.h>
7:
8: #define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
9: #define NS_PER_SEC    1000000000ULL
10:
11: static const char *path_basename(const char *path)
12: {
13:     const char *slash = path ? strrchr(path, '/') : NULL;
14:     return slash ? (slash + 1) : (path ? path : "");
15: }
```
- **(a) Syntax & Mechanics:** `ARRAY_SIZE(a)` computes the static element count of a C array at compile time. `NS_PER_SEC` defines `10^9` as an unsigned long long constant (`ULL`) to prevent 32-bit signed integer overflow in nanosecond arithmetic. `path_basename()` scans for the last `'/'` via `strrchr()`: if found, returns a pointer to the character immediately after `'/'`; if not found, returns `path` (or `""` if `path == NULL`).
- **(b) Runtime State:** Zero heap allocations and zero mutation of `path` (unlike POSIX `basename(3)`, which may modify its argument in place). If `path` ends with a trailing `'/'` (e.g., `"/bin/"`), `slash + 1` points to `'\0'` (`""`), which `has_comm()` safely rejects.
- **(c) Engineering Rationale:** Extracts `"sh"` from `"/usr/bin/sh"` in a single read-only scan without allocating temporary buffers or mutating `ev->path`.

#### `src/rules.c` Lines 17–38: `add_comm()` & `has_comm()`
```c
17: static bool add_comm(char list[][MS_COMM_LEN], size_t *count, const char *val)
18: {
19:     if (!val || !val[0] || *count >= MS_MAX_LIST_ITEMS)
20:         return false;
21:     for (size_t i = 0; i < *count; i++) {
22:         if (strcmp(list[i], val) == 0)
23:             return true;
24:     }
25:     snprintf(list[(*count)++], MS_COMM_LEN, "%s", val);
26:     return true;
27: }
28:
29: static bool has_comm(const char list[][MS_COMM_LEN], size_t count, const char *name)
30: {
31:     if (!name || !name[0])
32:         return false;
33:     for (size_t i = 0; i < count; i++) {
34:         if (strcmp(list[i], name) == 0)
35:             return true;
36:     }
37:     return false;
38: }
```
- **(a) Syntax & Mechanics:**
  - `add_comm()` rejects `NULL`, empty string `""`, or a full list (`*count >= 64`). It linearly deduplicates via `strcmp()`, then copies `val` into `list[*count]` via `snprintf(..., 16, "%s", val)` and increments `*count`.
  - `has_comm()` rejects `NULL` or `""` and performs a linear exact-match scan (`strcmp`) across `0..count-1`.
- **(b) Runtime State:** Each 2D array row is `16` bytes (`64` rows = `1 KiB`, fitting entirely inside L1d cache, making linear scans of `6–12` default entries take `< 30 ns`).
  - **Truncation & deduplication defect on lines 22 & 25:** If `strlen(val) >= MS_COMM_LEN` (`16`), `snprintf()` silently truncates `val` to `15` bytes without checking its return value, AND subsequent calls with the same overlong string compare `list[i]` (15 bytes) against `val` (untruncated) in line 22, failing deduplication and inserting duplicate entries (flagged in Section 6.1).
- **(c) Engineering Rationale:** Centralizes list insertion and membership lookup across `services`, `allow_parents`, and `shells`.

#### `src/rules.c` Lines 40–86: Configuration Defaults & Public List Builders
```c
40: void ms_rule_config_default(struct ms_rule_config *cfg)
41: {
42:     static const char *const svcs[] = { "nginx", "sshd", "cron", "apache2", "httpd", "ms_test_svc" };
43:     static const char *const allow[] = {
44:         "login", "systemd", "tmux", "screen", "bash", "sh", "dash", "zsh", "sudo", "su", "make", "init"
45:     };
46:     static const char *const shells[] = { "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh" };
47:     static const char *const prefixes[] = {
48:         "/etc/shadow", "/etc/sudoers", "/root/.ssh", "/tmp/minisentinel_test/secret/"
49:     };
50:
51:     memset(cfg, 0, sizeof(*cfg));
52:     for (size_t i = 0; i < ARRAY_SIZE(svcs); i++)
53:         add_comm(cfg->services, &cfg->num_services, svcs[i]);
54:     for (size_t i = 0; i < ARRAY_SIZE(allow); i++)
55:         add_comm(cfg->allow_parents, &cfg->num_allow_parents, allow[i]);
56:     for (size_t i = 0; i < ARRAY_SIZE(shells); i++)
57:         add_comm(cfg->shells, &cfg->num_shells, shells[i]);
58:     for (size_t i = 0; i < ARRAY_SIZE(prefixes); i++)
59:         ms_rule_config_add_sensitive_prefix(cfg, prefixes[i]);
60:
61:     cfg->rate_limit_n = 20;
62:     cfg->rate_window_sec = 5;
63:     cfg->out = stdout;
64: }
65:
66: bool ms_rule_config_add_service(struct ms_rule_config *cfg, const char *name)
67: {
68:     return add_comm(cfg->services, &cfg->num_services, name);
69: }
70:
71: bool ms_rule_config_add_allow_parent(struct ms_rule_config *cfg, const char *name)
72: {
73:     return add_comm(cfg->allow_parents, &cfg->num_allow_parents, name);
74: }
75:
76: bool ms_rule_config_add_sensitive_prefix(struct ms_rule_config *cfg, const char *prefix)
77: {
78:     if (!prefix || !prefix[0] || cfg->num_sensitive_prefixes >= MS_MAX_LIST_ITEMS)
79:         return false;
80:     for (size_t i = 0; i < cfg->num_sensitive_prefixes; i++) {
81:         if (strcmp(cfg->sensitive_prefixes[i], prefix) == 0)
82:             return true;
83:     }
84:     snprintf(cfg->sensitive_prefixes[cfg->num_sensitive_prefixes++], MS_MAX_ITEM_LEN, "%s", prefix);
85:     return true;
86: }
```
- **(a) Syntax & Mechanics:**
  - `ms_rule_config_default()` clears all `11,336` bytes of `*cfg` via `memset()` (zeroing the 6-byte alignment hole at offsets `11306..11311` as well), populates the 4 default tables (`6` services, `12` allowed parents, `8` shells, `4` sensitive prefixes), sets `rate_limit_n = 20`, `rate_window_sec = 5`, `out = stdout`, and leaves `json_output = false`, `quiet = false`, `alert_cb = NULL`, `alert_ctx = NULL`.
  - Lines 66–86 wrap list insertion for services, allowed parents, and sensitive prefixes (`MS_MAX_ITEM_LEN = 128`).
- **(b) Runtime State:** The four `static const char *const` pointer arrays live in `.rodata` (read-only ELF segment), while string data is copied into `*cfg`. Note that none of the four functions guard against `cfg == NULL`, and line 84 repeats `add_comm()`'s silent truncation + deduplication-bypass bug for prefixes `>= 128` bytes (flagged in Section 6.1).
- **(c) Engineering Rationale:** Including `ms_test_svc` and `/tmp/minisentinel_test/secret/` in the defaults allows safe non-destructive live verification without touching real `/etc/shadow` or production services.

#### `src/rules.c` Lines 88–121: `ms_rules_init()`, `ms_rules_destroy()` & `ms_rule_name()`
```c
88: void ms_rules_init(struct ms_rule_engine *eng, struct ms_proc_tree *tree,
89:                    const struct ms_rule_config *cfg)
90: {
91:     memset(eng, 0, sizeof(*eng));
92:     eng->tree = tree;
93:     if (cfg)
94:         eng->cfg = *cfg;
95:     else
96:         ms_rule_config_default(&eng->cfg);
97: }
98:
99: void ms_rules_destroy(struct ms_rule_engine *eng)
100: {
101:     struct ms_uid_window *cur, *tmp;
102:
103:     HASH_ITER(hh, eng->uid_windows, cur, tmp) {
104:         HASH_DEL(eng->uid_windows, cur);
105:         free(cur->ts);
106:         free(cur);
107:     }
108:     eng->uid_windows = NULL;
109: }
110:
111: const char *ms_rule_name(enum ms_rule_id id)
112: {
113:     switch (id) {
114:     case MS_RULE_R1_SVC_SHELL:  return "R1_SERVICE_TO_SHELL";
115:     case MS_RULE_R2_UNALLOWED:  return "R2_UNALLOWED_SHELL_CREATOR";
116:     case MS_RULE_R3_SPAWN_RATE: return "R3_SPAWN_RATE_EXCEEDED";
117:     case MS_RULE_R4_SENS_OPEN:  return "R4_SENSITIVE_OPENAT";
118:     case MS_RULE_LSM_ENFORCE:   return "LSM_CANARY_DENIED";
119:     default:                    return "UNKNOWN";
120:     }
121: }
```
- **(a) Syntax & Mechanics:**
  - `ms_rules_init()` zeroes all `11,432` bytes of `*eng`, stores the borrowed `tree` pointer (which may be `NULL`), and either copies `*cfg` by value or loads defaults.
  - `ms_rules_destroy()` walks every `struct ms_uid_window` in `eng->uid_windows` via `HASH_ITER`, unlinks it with `HASH_DEL`, frees the dynamic timestamp array `cur->ts`, frees the 104-byte node `cur`, and resets `eng->uid_windows = NULL`. It deliberately does **not** destroy `eng->tree` (caller retains ownership of `proc_tree`).
  - `ms_rule_name()` maps each enum constant to a static `.rodata` string literal, with a defensive `default: return "UNKNOWN";`.
- **(b) Runtime State:** When `ms_rules_destroy()` removes the last `ms_uid_window`, `uthash` frees its internal `UT_hash_table` and bucket array, leaving zero heap allocations belonging to `eng`. Neither `ms_rules_init()` nor `ms_rules_destroy()` checks `if (!eng) return;`.
- **(c) Engineering Rationale:** Two-level teardown (`free(cur->ts)` before `free(cur)`) prevents leaking the dynamically grown timestamp arrays under Valgrind.

#### `src/rules.c` Lines 123–135: `fprint_json_str()`
```c
123: static void fprint_json_str(FILE *fp, const char *s)
124: {
125:     fputc('"', fp);
126:     for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
127:         if (*p == '"' || *p == '\\')
128:             fprintf(fp, "\\%c", *p);
129:         else if (*p < 0x20)
130:             fprintf(fp, "\\u%04x", (unsigned int)*p);
131:         else
132:             fputc((int)*p, fp);
133:     }
134:     fputc('"', fp);
135: }
```
- **(a) Syntax & Mechanics:** Emits an opening `"`, iterates byte-by-byte using `const unsigned char *p` (critical on platforms where plain `char` is signed: on `x86_64` Linux, `char` is signed `[-128, 127]`, so casting to `unsigned char` prevents bytes `>= 0x80` from comparing `< 0x20` as negative integers!), escapes `"` and `\` as `\"` and `\\`, escapes ASCII control bytes `0x01..0x1f` as `\u00xx`, writes all bytes `>= 0x20` verbatim via `fputc()`, and emits a closing `"`.
- **(b) Runtime State:** Streams directly into `fp`'s stdio buffer with zero heap allocation.
  - **RFC 8259 validity bug on lines 129–132:** Because Linux filenames can contain arbitrary non-UTF-8 byte sequences in `0x80..0xff` (e.g., `\xff\xfe`) as well as `0x7f` (DEL), line 132 writes invalid UTF-8 bytes directly into the JSON output, causing strict JSON parsers (`jq`, Python `json.loads()`) to fail (flagged in Section 6.1).
- **(c) Engineering Rationale:** Avoids pulling in an external JSON library (`libjansson` or `json-c`) while handling standard ASCII control characters and quote/backslash escaping.

#### `src/rules.c` Lines 137–197: `emit_alert()`
```c
137: __attribute__((format(printf, 5, 6)))
138: static void emit_alert(struct ms_rule_engine *eng, enum ms_rule_id rule,
139:                        const struct ms_event *ev, const char *parent_comm,
140:                        const char *fmt, ...)
141: {
142:     struct ms_alert a = {
143:         .rule = rule,
144:         .ts_ns = ev->ts_ns,
145:         .tgid = ev->tgid,
146:         .ppid = ev->ppid,
147:         .uid = ev->uid,
148:         .syscall_nr = ev->syscall_nr,
149:     };
150:     va_list ap;
151:
152:     snprintf(a.comm, sizeof(a.comm), "%s", ev->comm);
153:     snprintf(a.parent_comm, sizeof(a.parent_comm), "%s",
154:              (parent_comm && parent_comm[0]) ? parent_comm : ev->parent_comm);
155:     snprintf(a.path, sizeof(a.path), "%s", ev->path);
156:
157:     va_start(ap, fmt);
158:     vsnprintf(a.detail, sizeof(a.detail), fmt, ap);
159:     va_end(ap);
160:
161:     switch (rule) {
162:     case MS_RULE_R1_SVC_SHELL:  eng->stats.alerts_r1++; break;
163:     case MS_RULE_R2_UNALLOWED:  eng->stats.alerts_r2++; break;
164:     case MS_RULE_R3_SPAWN_RATE: eng->stats.alerts_r3++; break;
165:     case MS_RULE_R4_SENS_OPEN:  eng->stats.alerts_r4++; break;
166:     case MS_RULE_LSM_ENFORCE:   eng->stats.alerts_lsm++; break;
167:     }
168:
169:     if (eng->cfg.alert_cb)
170:         eng->cfg.alert_cb(&a, eng->cfg.alert_ctx);
171:
172:     FILE *fp = eng->cfg.out;
173:     if (eng->cfg.quiet || !fp)
174:         return;
175:
176:     if (eng->cfg.json_output) {
177:         fprintf(fp, "{\"rule\":");
178:         fprint_json_str(fp, ms_rule_name(a.rule));
179:         fprintf(fp, ",\"ts_ns\":%" PRIu64 ",\"pid\":%" PRIu32 ",\"ppid\":%" PRIu32
180:                     ",\"uid\":%" PRIu32 ",\"comm\":",
181:                 a.ts_ns, a.tgid, a.ppid, a.uid);
182:         fprint_json_str(fp, a.comm);
183:         fprintf(fp, ",\"parent_comm\":");
184:         fprint_json_str(fp, a.parent_comm);
185:         fprintf(fp, ",\"path\":");
186:         fprint_json_str(fp, a.path);
187:         fprintf(fp, ",\"detail\":");
188:         fprint_json_str(fp, a.detail);
189:         fprintf(fp, "}\n");
190:     } else {
191:         fprintf(fp, "[ALERT][%s] ts=%" PRIu64 " pid=%" PRIu32 " ppid=%" PRIu32
192:                     " uid=%" PRIu32 " comm=%s parent=%s path=%s detail=\"%s\"\n",
193:                 ms_rule_name(a.rule), a.ts_ns, a.tgid, a.ppid, a.uid,
194:                 a.comm, a.parent_comm, a.path, a.detail);
195:     }
196:     fflush(fp);
197: }
```
- **(a) Syntax & Mechanics:**
  - Lines 142–159 construct a stack-allocated `struct ms_alert a` (704 bytes), populate scalar fields from `ev`, copy `comm`, `parent_comm` (preferring non-empty caller-resolved `parent_comm` over `ev->parent_comm`), and `path` via `snprintf()`, and format `detail` via `vsnprintf()`.
  - Lines 161–167 increment the matching per-rule counter in `eng->stats`.
  - Lines 169–170 deliver `&a` to the registered `alert_cb` (regardless of `quiet` or `out`).
  - Lines 172–196 format the alert either as JSON Lines (`json_output == true`) or single-line key-value text (`json_output == false`) to `fp`, followed by `fflush(fp)` so alerts piped to log files or test runners appear immediately rather than sitting in stdio's 4 KiB block buffer.
- **(b) Runtime State:**
  - Stack footprint of `emit_alert()` is `>= 750` bytes (`704 B` for `a` + `va_list` + saved registers).
  - **Four defects in `emit_alert()` (audited in Section 6):** (1) lines 152–155 use unbounded `"%s"` instead of bounded `"%.*s"` on wire-record char arrays; (2) line 158 discards `vsnprintf()`'s truncation return value; (3) lines 176–195 omit `(cpu, cpu_seq)` evidence IDs and `a.syscall_nr`; (4) lines 191–194 print untrusted strings unescaped in text mode, allowing newline/quote log injection.
- **(c) Engineering Rationale:** Centralizes statistics accounting, test callback dispatch, dual output formatting, and immediate buffer flushing so individual rule functions remain concise and consistent.

#### `src/rules.c` Lines 199–208: `append_chain()`
```c
199: static void append_chain(char *buf, size_t sz, size_t *pos, const char *comm, uint32_t pid)
200: {
201:     if (*pos + 1 >= sz)
202:         return;
203:     int w = snprintf(buf + *pos, sz - *pos, "%s%s(%u)", *pos ? " <- " : "", comm, pid);
204:     if (w > 0) {
205:         size_t avail = sz - *pos - 1;
206:         *pos += ((size_t)w < avail) ? (size_t)w : avail;
207:     }
208: }
```
- **(a) Syntax & Mechanics:** Appends `"comm(pid)"` (or `" <- comm(pid)"` when `*pos > 0`) into `buf` at offset `*pos`. Line 201 exits early once `*pos` reaches `sz - 1` (the NUL terminator slot). Because `snprintf()` returns the number of bytes that *would* have been written (excluding NUL) even when truncated, lines 205–206 clamp the cursor advance to `avail = sz - *pos - 1`, guaranteeing `*pos <= sz - 1` across repeated calls.
- **(b) Runtime State:** Prevents the classic `*pos += snprintf(...)` integer-underflow heap/stack smash where `sz - *pos` wraps around after truncation. However, when truncation occurs (`(size_t)w >= avail`), `append_chain()` returns silently with no `bool *truncated` indicator and no `"...[truncated]"` marker, silently dropping later ancestors—including the matched service itself on deep chains (audited in Section 6.1).
- **(c) Engineering Rationale:** Builds human-readable R1 lineage strings (`sh(4012) <- worker(4010) <- nginx(1200)`) inside a fixed stack buffer with zero dynamic memory allocation.

#### `src/rules.c` Lines 210–252: `check_r1_service_to_shell()`
```c
210: static void check_r1_service_to_shell(struct ms_rule_engine *eng, const struct ms_event *ev)
211: {
212:     char chain[MS_DETAIL_LEN - 64];
213:     size_t pos = 0;
214:     const char *service = NULL;
215:     uint32_t cur_ppid = ev->ppid;
216:     uint64_t cur_ptick = ev->parent_start_tick;
217:
218:     append_chain(chain, sizeof(chain), &pos,
219:                  ev->comm[0] ? ev->comm : path_basename(ev->path), ev->tgid);
220:
221:     if (has_comm(eng->cfg.services, eng->cfg.num_services, ev->parent_comm)) {
222:         service = ev->parent_comm;
223:         append_chain(chain, sizeof(chain), &pos, ev->parent_comm, ev->ppid);
224:     } else if (eng->tree) {
225:         for (int depth = 0; depth < MS_MAX_ANCESTOR_DEPTH && cur_ppid != 0; depth++) {
226:             const struct ms_proc_entry *anc =
227:                 ms_proc_tree_find_parent(eng->tree, cur_ppid, cur_ptick);
228:             if (!anc)
229:                 break;
230:
231:             append_chain(chain, sizeof(chain), &pos, anc->comm, anc->key.tgid);
232:
233:             if (has_comm(eng->cfg.services, eng->cfg.num_services, anc->comm)) {
234:                 service = anc->comm;
235:                 break;
236:             }
237:             if (has_comm(eng->cfg.services, eng->cfg.num_services, anc->parent_comm)) {
238:                 service = anc->parent_comm;
239:                 append_chain(chain, sizeof(chain), &pos, anc->parent_comm, anc->ppid);
240:                 break;
241:             }
242:             if (anc->ppid == anc->key.tgid && anc->parent_start_tick == anc->key.start_tick)
243:                 break;
244:
245:             cur_ppid = anc->ppid;
246:             cur_ptick = anc->parent_start_tick;
247:         }
248:     }
249:
250:     if (service)
251:         emit_alert(eng, MS_RULE_R1_SVC_SHELL, ev, NULL, "service=%s chain=%s", service, chain);
252: }
```
- **(a) Syntax & Mechanics:**
  - Line 212 allocates `char chain[320]` (`384 - 64`) on the stack (not zero-initialized).
  - Lines 218–219 seed `chain` with the shell process itself (`ev->comm` or `path_basename(ev->path)` + `ev->tgid`).
  - Lines 221–223 fast-path a direct 1-hop service->shell spawn by checking `ev->parent_comm` against `cfg.services` without even touching `eng->tree`.
  - Lines 224–248 walk upward through `eng->tree` for up to `MS_MAX_ANCESTOR_DEPTH` (`64`) hops while `cur_ppid != 0`:
    1. Resolves `(cur_ppid, cur_ptick)` via `ms_proc_tree_find_parent()` (which falls back to `(cur_ppid, 0)` on miss). Breaks if not found (`!anc`).
    2. Appends `anc->comm(anc->key.tgid)` to `chain`.
    3. Checks `anc->comm` against `cfg.services`; if matched, sets `service = anc->comm` and breaks.
    4. Checks `anc->parent_comm` against `cfg.services` (an extra look-ahead hop that works even if `anc`'s parent is missing from `eng->tree`); if matched, appends `anc->parent_comm(anc->ppid)` and breaks.
    5. Line 242 breaks on a 1-node self-loop (`anc->ppid == anc->key.tgid && anc->parent_start_tick == anc->key.start_tick`).
    6. Advances `(cur_ppid, cur_ptick)` to `(anc->ppid, anc->parent_start_tick)`.
  - Lines 250–251 emit an R1 alert if `service != NULL`.
- **(b) Runtime State:** `service` points either to `ev->parent_comm` (stack/ringbuf memory valid for the call) or to `anc->comm` / `anc->parent_comm` inside `eng->tree` (valid because `emit_alert()` does not mutate `eng->tree`). Notice the return type is `void`, so the caller on line 369 cannot tell whether R1 fired before invoking R2 on line 370 (flagged in Section 6.1). Notice also that `chain` (`320` bytes) fills after `~10–15` long-named ancestors even though `depth` walks up to `64`.
- **(c) Engineering Rationale:** Checking both `anc->comm` and `anc->parent_comm` at each hop increases resilience when the root service itself was not present in `proc_tree` (for example, in unit tests without `/proc` seeding).

#### `src/rules.c` Lines 254–270: `check_r2_unallowed_shell()`
```c
254: static void check_r2_unallowed_shell(struct ms_rule_engine *eng, const struct ms_event *ev)
255: {
256:     const char *parent = ev->parent_comm;
257:
258:     if (!parent[0] && eng->tree && ev->ppid != 0) {
259:         const struct ms_proc_entry *p =
260:             ms_proc_tree_find_parent(eng->tree, ev->ppid, ev->parent_start_tick);
261:         if (p)
262:             parent = p->comm;
263:     }
264:
265:     if (!has_comm(eng->cfg.allow_parents, eng->cfg.num_allow_parents, parent)) {
266:         emit_alert(eng, MS_RULE_R2_UNALLOWED, ev, parent,
267:                    "parent_comm=%s not in allowlist spawned shell=%s",
268:                    parent[0] ? parent : "<unknown>", ev->path[0] ? ev->path : ev->comm);
269:     }
270: }
```
- **(a) Syntax & Mechanics:** Resolves the immediate parent's `comm`: uses `ev->parent_comm` first, falling back to `ms_proc_tree_find_parent()` only when `ev->parent_comm[0] == '\0'`. If `parent` is not in `cfg.allow_parents` (including when `parent` is empty `""`, since `has_comm()` returns `false` on `""`), emits `MS_RULE_R2_UNALLOWED` with `parent` passed into `emit_alert()` so `a.parent_comm` captures the tree-resolved parent name.
- **(b) Runtime State:** Pure read-only evaluation (`0` allocations). Because `ms_rules_handle_event()` invokes `check_r2_unallowed_shell()` unconditionally right after `check_r1_service_to_shell()`, any service in `cfg.services` not also listed in `cfg.allow_parents` triggers **both** R1 and R2 on the same shell execution!
- **(c) Engineering Rationale:** Catches unexpected applications (`python3`, `java`, `curl`, custom binaries) spawning interactive shells even when they are not registered in the R1 `services` list.

#### `src/rules.c` Lines 272–296: `prune_uid_window()` & `uid_window_push()`
```c
272: static void prune_uid_window(struct ms_uid_window *w, uint64_t cutoff_ns)
273: {
274:     while (w->count > 0 && w->ts[w->head] < cutoff_ns) {
275:         w->head = (w->head + 1) % w->cap;
276:         w->count--;
277:     }
278: }
279:
280: static bool uid_window_push(struct ms_uid_window *w, uint64_t ts_ns)
281: {
282:     if (w->count == w->cap) {
283:         size_t new_cap = w->cap ? (w->cap * 2) : 32;
284:         uint64_t *new_ts = malloc(new_cap * sizeof(*new_ts));
285:         if (!new_ts)
286:             return false;
287:         for (size_t i = 0; i < w->count; i++)
288:             new_ts[i] = w->ts[(w->head + i) % w->cap];
289:         free(w->ts);
290:         w->ts = new_ts;
291:         w->cap = new_cap;
292:         w->head = 0;
293:     }
294:     w->ts[(w->head + w->count++) % w->cap] = ts_ns;
295:     return true;
296: }
```
- **(a) Syntax & Mechanics:**
  - `prune_uid_window()` pops entries from the front (`w->head`) of the circular buffer while `w->count > 0` and `w->ts[w->head] < cutoff_ns`. Note that `w->count > 0` implies `w->cap > 0` (so `% w->cap` never divides by zero).
  - `uid_window_push()` checks whether the circular array is full (`w->count == w->cap`). If full, allocates a doubled array (`32`, `64`, `128`, ...) via `malloc()`, unwraps the ring into contiguous indices `0..w->count - 1` with `w->head = 0`, frees the old array, and updates `w->ts`/`w->cap`/`w->head`. Finally, writes `ts_ns` at `(w->head + w->count) % w->cap` and increments `w->count`.
- **(b) Runtime State:**
  - Amortized $O(1)$ push and pop per event under monotonically increasing timestamps.
  - **Three subtle defects:** (1) `w->ts` never shrinks after a transient spawn spike and has no maximum capacity cap; (2) line 283–284 performs `w->cap * 2` and `new_cap * sizeof(*new_ts)` without checking for `size_t` overflow; (3) line 274 relies on FIFO monotonicity (`ts[head]` is the minimum timestamp in the buffer), which breaks under non-monotonic cross-CPU ringbuf timestamps (audited in Section 6.3).
- **(c) Engineering Rationale:** Linearizing the circular buffer on growth keeps modular wrap-around math simple and guarantees contiguous memory locality.

#### `src/rules.c` Lines 298–339: `check_r3_spawn_rate()`
```c
298: static void check_r3_spawn_rate(struct ms_rule_engine *eng, const struct ms_event *ev)
299: {
300:     struct ms_uid_window *w = NULL, *cur, *tmp;
301:     uint64_t window_ns, cutoff_ns;
302:
303:     if (!eng->cfg.rate_limit_n || !eng->cfg.rate_window_sec)
304:         return;
305:
306:     window_ns = (uint64_t)eng->cfg.rate_window_sec * NS_PER_SEC;
307:     cutoff_ns = (ev->ts_ns > window_ns) ? (ev->ts_ns - window_ns) : 0;
308:
309:     if ((eng->stats.events_exec & 1023ULL) == 0) {
310:         HASH_ITER(hh, eng->uid_windows, cur, tmp) {
311:             prune_uid_window(cur, cutoff_ns);
312:             if (cur->count == 0) {
313:                 HASH_DEL(eng->uid_windows, cur);
314:                 free(cur->ts);
315:                 free(cur);
316:             }
317:         }
318:     }
319:
320:     HASH_FIND_INT(eng->uid_windows, &ev->uid, w);
321:     if (!w) {
322:         w = calloc(1, sizeof(*w));
323:         if (!w)
324:             return;
325:         w->uid = ev->uid;
326:         HASH_ADD_INT(eng->uid_windows, uid, w);
327:     }
328:
329:     prune_uid_window(w, cutoff_ns);
330:     if (!uid_window_push(w, ev->ts_ns) || w->count <= eng->cfg.rate_limit_n)
331:         return;
332:     if (w->last_alert_ns && ev->ts_ns < w->last_alert_ns + window_ns)
333:         return;
334:
335:     w->last_alert_ns = ev->ts_ns;
336:     emit_alert(eng, MS_RULE_R3_SPAWN_RATE, ev, NULL,
337:                "uid=%u exec_count=%zu exceeded limit=%u in %us window",
338:                ev->uid, w->count, eng->cfg.rate_limit_n, eng->cfg.rate_window_sec);
339: }
```
- **(a) Syntax & Mechanics:**
  - Lines 303–304 allow disabling R3 by setting `rate_limit_n == 0` or `rate_window_sec == 0`.
  - Line 306 computes `window_ns` (safe from overflow because `UINT32_MAX * 10^9 = 4.294967295e18 < UINT64_MAX = 1.8446744e19`).
  - Line 307 computes `cutoff_ns` with an explicit underflow guard when `ev->ts_ns <= window_ns`.
  - Lines 309–318 run periodic garbage collection on every 1,024th `MS_EVENT_EXEC` (`(eng->stats.events_exec & 1023ULL) == 0`, since `events_exec` was already incremented at line 362): prunes every tracked UID against `cutoff_ns` and deletes any UID whose `count` drops to `0`.
  - Lines 320–327 look up `ev->uid` in `eng->uid_windows` via `HASH_FIND_INT`, allocating and inserting a new zeroed `struct ms_uid_window` on miss.
  - Lines 329–338 prune `w`, push `ev->ts_ns`, check threshold (`w->count > eng->cfg.rate_limit_n`), check cooldown (`w->last_alert_ns && ev->ts_ns < w->last_alert_ns + window_ns`), update `w->last_alert_ns`, and emit `MS_RULE_R3_SPAWN_RATE`.
- **(b) Runtime State:**
  - **Missing high-water mark `t_hw = max(ts)` (lines 307, 311, 329–335):** Uses raw `ev->ts_ns` everywhere instead of tracking `t_hw`, causing retrograde `cutoff_ns` on out-of-order cross-CPU events, breaking queue ordering, and making periodic GC prune all UIDs against an arbitrary out-of-order timestamp!
  - **Cooldown addition overflow & `ts_ns == 0` sentinel bug (line 332):** `w->last_alert_ns + window_ns` can wrap around `UINT64_MAX` for large timestamps, and checking `w->last_alert_ns != 0` treats timestamp `0` as "never alerted" instead of tracking a dedicated `bool has_alerted`.
- **(c) Engineering Rationale:** Combines amortized $O(1)$ per-UID rate detection with periodic stale-UID reaping and per-window alert suppression to prevent fork bombs from overwhelming the alert sink.

#### `src/rules.c` Lines 341–354: `check_r4_sensitive_openat()`
```c
341: static void check_r4_sensitive_openat(struct ms_rule_engine *eng, const struct ms_event *ev)
342: {
343:     for (size_t i = 0; i < eng->cfg.num_sensitive_prefixes; i++) {
344:         const char *pfx = eng->cfg.sensitive_prefixes[i];
345:         size_t len = strlen(pfx);
346:         if (len > 0 && strncmp(ev->path, pfx, len) == 0) {
347:             emit_alert(eng, MS_RULE_R4_SENS_OPEN, ev, NULL,
348:                        "syscall=%s prefix=%s dfd=%d flags=0x%x arg4=%" PRIu64,
349:                        (ev->syscall_nr == MS_NR_OPENAT2) ? "openat2" : "openat",
350:                        pfx, ev->open_dfd, (unsigned int)ev->open_flags, (uint64_t)ev->open_arg4);
351:             return;
352:         }
353:     }
354: }
```
- **(a) Syntax & Mechanics:** Iterates all configured `sensitive_prefixes`, checks `strncmp(ev->path, pfx, len) == 0`, emits a single `MS_RULE_R4_SENS_OPEN` alert on the first match (`return;` on line 351 prevents multiple alerts if two prefixes overlap), and reports the syscall name, matched prefix, directory FD (`open_dfd`), flags hex mask (`open_flags`), and 4th syscall argument (`open_arg4`: `mode` for `openat`, `sizeof(struct open_how)` for `openat2`).
- **(b) Runtime State:** Recomputes `strlen(pfx)` on every `MS_EVENT_OPENAT` event (rather than caching prefix lengths in `ms_rule_config`). Performs raw byte-prefix matching with zero path normalization (`//`, `/./`, `/../`) and zero path-boundary validation (flagged in Section 6.1).
- **(c) Engineering Rationale:** Returning on first prefix match avoids duplicate alerts when overlapping prefixes (such as `/etc/` and `/etc/shadow`) are configured simultaneously.

#### `src/rules.c` Lines 356–392: `ms_rules_handle_event()`
```c
356: void ms_rules_handle_event(struct ms_rule_engine *eng, const struct ms_event *ev)
357: {
358:     eng->stats.events_total++;
359:
360:     switch (ev->type) {
361:     case MS_EVENT_EXEC:
362:         eng->stats.events_exec++;
363:         if (eng->tree) {
364:             ms_proc_tree_upsert(eng->tree, ev->tgid, ev->start_tick,
365:                                 ev->ppid, ev->parent_start_tick, ev->comm, ev->parent_comm);
366:         }
367:         if (has_comm(eng->cfg.shells, eng->cfg.num_shells, path_basename(ev->path)) ||
368:             has_comm(eng->cfg.shells, eng->cfg.num_shells, ev->comm)) {
369:             check_r1_service_to_shell(eng, ev);
370:             check_r2_unallowed_shell(eng, ev);
371:         }
372:         check_r3_spawn_rate(eng, ev);
373:         break;
374:
375:     case MS_EVENT_EXIT:
376:         eng->stats.events_exit++;
377:         if (eng->tree)
378:             ms_proc_tree_remove(eng->tree, ev->tgid, ev->start_tick);
379:         break;
380:
381:     case MS_EVENT_OPENAT:
382:         eng->stats.events_openat++;
383:         check_r4_sensitive_openat(eng, ev);
384:         break;
385:
386:     case MS_EVENT_LSM_DENY:
387:         eng->stats.events_lsm_deny++;
388:         emit_alert(eng, MS_RULE_LSM_ENFORCE, ev, NULL,
389:                    "lsm/file_open denied sentinel canary path=%s (-EACCES)", ev->path);
390:         break;
391:     }
392: }
```
- **(a) Syntax & Mechanics:** Single top-level event dispatcher invoked for every record drained from the BPF ring buffer (or replayed by tests):
  - Increments `events_total`, then dispatches on `ev->type`.
  - For `MS_EVENT_EXEC`: updates `eng->tree` first (so the newly executed process is recorded immediately), checks shell membership against both `path_basename(ev->path)` and `ev->comm`, runs `check_r1_service_to_shell()` and unconditionally `check_r2_unallowed_shell()`, then always runs `check_r3_spawn_rate()` (counting all `execve` calls, not just shells).
  - For `MS_EVENT_EXIT`: immediately removes `(ev->tgid, ev->start_tick)` from `eng->tree`.
  - For `MS_EVENT_OPENAT`: evaluates R4.
  - For `MS_EVENT_LSM_DENY`: unconditionally emits `MS_RULE_LSM_ENFORCE`.
  - Unknown `ev->type` values (including `0`) increment `events_total` and fall silently past the `switch` without a `default:` drop/error counter.
- **(b) Runtime State:** Does not check `if (!eng || !ev) return;`. Notice that `ms_proc_tree_upsert()`'s return value (lines 364–365) is ignored—if `calloc()` fails under OOM, the failure is silently dropped.
- **(c) Engineering Rationale:** Updating `proc_tree` on `MS_EVENT_EXEC` before evaluating R1/R2 ensures the process table stays synchronized with the event stream, and removing on `MS_EVENT_EXIT` reclaims table slots in real time.

---

## 5. Concrete Execution Trace & Decoded Expected Output

### Trace 1: Service-to-Shell Double-Alert (Demonstrating Actual R1 + R2 Behavior)

Suppose `ms_test_svc` (`PID 2100`, `start_tick = 5000`) spawns `worker` (`PID 2110`, `start_tick = 5100`), which spawns `/bin/sh` (`PID 2120`, `start_tick = 5200`, `uid = 1000`, `ts_ns = 15,000,000,000`):

1. **Event 1 (`MS_EVENT_EXEC`, `worker`):**
   - `ms_proc_tree_upsert(tree, 2110, 5100, 2100, 5000, "worker", "ms_test_svc")` succeeds.
   - `"worker"` is not in `cfg.shells` -> R1 and R2 skipped.
   - `check_r3_spawn_rate`: UID `1000` `count = 1 <= 20` -> no R3 alert.
2. **Event 2 (`MS_EVENT_EXEC`, `/bin/sh`):**
   - `ms_proc_tree_upsert(tree, 2120, 5200, 2110, 5100, "sh", "worker")` succeeds.
   - `has_comm(shells, 8, path_basename("/bin/sh"))` -> `"sh"` -> **`true`**.
   - `check_r1_service_to_shell()`:
     - `chain` seeded with `"sh(2120)"`.
     - `ev->parent_comm` (`"worker"`) is not in `services`.
     - Loop `depth = 0`: `ms_proc_tree_find_parent(tree, 2110, 5100)` finds `worker(2110)` (`parent_comm = "ms_test_svc"`).
     - `chain` becomes `"sh(2120) <- worker(2110)"`.
     - Line 237 matches `anc->parent_comm` (`"ms_test_svc"`) -> `chain` becomes `"sh(2120) <- worker(2110) <- ms_test_svc(2100)"`.
     - Emits **Alert 1 (`R1_SERVICE_TO_SHELL`)** (`stats.alerts_r1 = 1`).
   - Line 370 **unconditionally** calls `check_r2_unallowed_shell()`:
     - `parent = "worker"` is not in `cfg.allow_parents`.
     - Emits **Alert 2 (`R2_UNALLOWED_SHELL_CREATOR`)** (`stats.alerts_r2 = 1`) for the exact same `MS_EVENT_EXEC`!

Decoded JSONL output (`cfg.json_output = true`):
```json
{"rule":"R1_SERVICE_TO_SHELL","ts_ns":15000000000,"pid":2120,"ppid":2110,"uid":1000,"comm":"sh","parent_comm":"worker","path":"/bin/sh","detail":"service=ms_test_svc chain=sh(2120) <- worker(2110) <- ms_test_svc(2100)"}
{"rule":"R2_UNALLOWED_SHELL_CREATOR","ts_ns":15000000000,"pid":2120,"ppid":2110,"uid":1000,"comm":"sh","parent_comm":"worker","path":"/bin/sh","detail":"parent_comm=worker not in allowlist spawned shell=/bin/sh"}
```

### Trace 2: Non-Monotonic Cross-CPU Timestamp Corruption in R3 (`rate_limit_n = 2`, `rate_window_sec = 5`)

Assume `window_ns = 5,000,000,000` (`5.0 s`), UID `1000`:
1. Event A (CPU 1): `ts_ns = 10,000,000,000` (`10.0 s`) -> `cutoff = 5.0 s`, `w->ts = [10.0]`, `count = 1`.
2. Event B (CPU 0, reserved slightly after CPU 1 but sampled clock earlier): `ts_ns = 9,000,000,000` (`9.0 s`) -> `cutoff = 4.0 s`, `w->ts = [10.0, 9.0]`, `count = 2`. **Queue is now unsorted (`head = 10.0 > tail = 9.0`)!**
3. Event C (CPU 1): `ts_ns = 14,500,000,000` (`14.5 s`) -> `cutoff = 9.5 s`.
   - True count of events in `[9.5 s, 14.5 s]` is **2** (`10.0 s` and `14.5 s`; `9.0 s` has **expired**!).
   - `prune_uid_window(w, 9.5 s)` checks `w->ts[head]` (`10.0 < 9.5` -> **FALSE**!) and stops immediately!
   - Expired timestamp `9.0 s` stays trapped behind `10.0 s`!
   - `uid_window_push(w, 14.5 s)` appends `14.5 s` -> `w->ts = [10.0, 9.0, 14.5]`, `w->count = 3 > 2` -> **FALSE-POSITIVE R3 ALERT FIRED!**

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Locked R1–R4 Rule Fidelity, Escaping & `snprintf` Truncation Audit

- **`[BUG FOUND at src/rules.c:210–270, 367–371]` (R2 Does NOT Exclude R1 — Violates Locked R2 Invariant):**
  ```c
  367:         if (has_comm(eng->cfg.shells, eng->cfg.num_shells, path_basename(ev->path)) ||
  368:             has_comm(eng->cfg.shells, eng->cfg.num_shells, ev->comm)) {
  369:             check_r1_service_to_shell(eng, ev);
  370:             check_r2_unallowed_shell(eng, ev);
  371:         }
  ```
  The locked detection specification requires R2 to alert on non-allowlisted shell creators **excluding R1**. Because `check_r1_service_to_shell()` returns `void` and line 370 calls `check_r2_unallowed_shell()` unconditionally, every service-to-shell execution where the immediate parent is not allowlisted fires **two** alerts (R1 + R2) for one event. `check_r1_service_to_shell()` must return `bool`, and line 370 must be gated by `if (!check_r1_service_to_shell(eng, ev)) check_r2_unallowed_shell(eng, ev);`.

- **`[BUG FOUND at src/rules.c:123–135, 191–195]` (RFC 8259-Invalid JSON on Arbitrary Non-UTF-8 Path Bytes & Unescaped Plain-Text Log Injection):**
  ```c
  129:         else if (*p < 0x20)
  130:             fprintf(fp, "\\u%04x", (unsigned int)*p);
  131:         else
  132:             fputc((int)*p, fp);
  ...
  191:         fprintf(fp, "[ALERT][%s] ts=%" PRIu64 " pid=%" PRIu32 " ppid=%" PRIu32
  192:                     " uid=%" PRIu32 " comm=%s parent=%s path=%s detail=\"%s\"\n",
  ```
  1. **JSON Escaping Failure on Arbitrary Linux Path Bytes:** Linux filenames allow arbitrary bytes `0x80..0xff` and `0x7f` (DEL). `fprint_json_str()` emits every byte `>= 0x20` verbatim via `fputc()`. An attacker opening `/tmp/minisentinel_test/secret/\xff\xfe` causes MiniSentinel to emit raw invalid UTF-8 bytes inside JSON strings, violating RFC 8259 §8.1 and breaking downstream JSON parsers (`jq`, Python `json.loads()`, SIEM ingest pipelines). Safe handling must validate UTF-8 sequences and escape invalid bytes (or escape all bytes `>= 0x7f` / invalid UTF-8 octets cleanly, e.g., `\u007f` or hex-escaped representation).
  2. **Plain-Text Log Forging:** Lines 191–194 print `a.comm`, `a.parent_comm`, `a.path`, and `a.detail` without escaping spaces, quotes (`"`), or newlines (`\n`/`\r`), allowing an attacker with a crafted filename or `prctl(PR_SET_NAME)` to inject forged `[ALERT][...]` lines into plain-text logs.
  3. **Unchecked Stdio Write Errors:** Neither `fprint_json_str()` nor `emit_alert()` checks return values from `fputc`/`fprintf`/`fflush` (e.g., `ENOSPC` or `EPIPE`).

- **`[BUG FOUND at src/rules.c:17–27, 76–86, 152–159, 199–208, 212]` (Silent `snprintf`/`vsnprintf` Truncations, Dedup Bypass & Unbounded Wire String Reads):**
  ```c
  25:     snprintf(list[(*count)++], MS_COMM_LEN, "%s", val);
  ...
  84:     snprintf(cfg->sensitive_prefixes[cfg->num_sensitive_prefixes++], MS_MAX_ITEM_LEN, "%s", prefix);
  ...
  152:     snprintf(a.comm, sizeof(a.comm), "%s", ev->comm);
  155:     snprintf(a.path, sizeof(a.path), "%s", ev->path);
  158:     vsnprintf(a.detail, sizeof(a.detail), fmt, ap);
  ...
  212:     char chain[MS_DETAIL_LEN - 64];
  ```
  1. **`add_comm()` (line 25) & `ms_rule_config_add_sensitive_prefix()` (line 84):** Both discard `snprintf()`'s return value (`>= buf_sz` means truncation). Passing an overlong string twice fails the `strcmp(list[i], val)` deduplication check on the second call (comparing truncated `list[i]` against untruncated `val`) and inserts duplicate truncated rows. Worse, silently truncating a 150-byte sensitive prefix to 127 bytes **widens** R4's prefix match to unintended sibling files without returning `false`!
  2. **Unbounded `%s` on wire buffers (`lines 152–155`):** `emit_alert()` trusts that `ev->comm`, `ev->parent_comm`, and `ev->path` are NUL-terminated within `16` / `256` bytes. Using `"%.*s", (int)sizeof(ev->path), ev->path` prevents out-of-bounds reads if a synthetic or malformed record lacks a NUL terminator.
  3. **Discarded `vsnprintf()` truncation (`line 158`) & silent ancestry truncation (`lines 199–208, 212`):** `char chain[320]` is not zero-initialized (`chain[0] = '\0'`) before `append_chain()`. More critically, although `append_chain()` correctly clamps `*pos` to prevent buffer overflow, `320` bytes holds only `~10–15` deep hops (far fewer than `MS_MAX_ANCESTOR_DEPTH = 64`). When R1 matches a service at depth 16, `append_chain()` silently drops the matched service entry from `chain` with zero truncation marker (`"...[truncated]"`).

- **`[BUG FOUND at src/rules.c:341–354]` (R4 Prefix-Boundary False Positives, Zero Canonicalization & Unbounded Alert Floods):**
  ```c
  346:         if (len > 0 && strncmp(ev->path, pfx, len) == 0) {
  347:             emit_alert(eng, MS_RULE_R4_SENS_OPEN, ev, NULL,
  348:                        "syscall=%s prefix=%s dfd=%d flags=0x%x arg4=%" PRIu64,
  349:                        (ev->syscall_nr == MS_NR_OPENAT2) ? "openat2" : "openat",
  ```
  1. **No path-component boundary check:** For prefixes not ending in `'/'` (`/etc/shadow`, `/etc/sudoers`, `/root/.ssh`), `strncmp()` matches unrelated sibling names like `/etc/shadow_doc` or `/root/.ssh_notes`.
  2. **No lexical path normalization:** Trivial variants such as `"/etc//shadow"`, `"/etc/./shadow"`, or `"/tmp/../etc/shadow"` miss `strncmp(ev->path, "/etc/shadow", 11)`.
  3. **Syscall mislabeling:** Line 349 labels any `syscall_nr != MS_NR_OPENAT2` as `"openat"`, even if an unexpected syscall number is replayed.
  4. **No rate-limiting / cooldown on R4:** A process executing `openat("/etc/shadow", O_RDONLY)` in a tight loop triggers unbounded `emit_alert()` + `fflush()` calls, saturating CPU and disk I/O.

### 6.2 Struct Padding, Type Widths & Stack Footprint Audit

- **Implicit Alignment Holes:**
  - `struct ms_alert` (`src/rules.h:25–36`): 4-byte unnamed hole at offsets `4..7` (`rule` before `ts_ns`).
  - `struct ms_rule_config` (`src/rules.h:40–56`): 6-byte unnamed hole at offsets `11306..11311` (`bool quiet` before `FILE *out`).
  - `struct ms_uid_window` (`src/rules.h:58–66`): 4-byte unnamed hole at offsets `4..7` (`uint32_t uid` before `uint64_t *ts`).
- **`HASH_FIND_INT` / `HASH_ADD_INT` Type Assumption (`src/rules.c:320, 326`):** Expands to `keylen = sizeof(int)` against `uint32_t uid`. Valid on `x86_64` LP64 Linux (`sizeof(int) == 4 == sizeof(uint32_t)`), but explicitly passing `sizeof(ev->uid)` via `HASH_FIND(hh, ...)` or adding `_Static_assert(sizeof(int) == sizeof(uint32_t), ...)` eliminates target-ABI fragility.
- **Unvalidated `cfg->num_*` Bounds in `ms_rules_init()` (`src/rules.c:93–94`):** Copying `*cfg` verbatim without clamping `num_services`, `num_allow_parents`, `num_shells`, and `num_sensitive_prefixes` to `<= MS_MAX_LIST_ITEMS` allows a misconfigured caller struct to trigger out-of-bounds array reads inside `has_comm()` and `check_r4_sensitive_openat()`.

### 6.3 Locked Roadmap Invariants: Non-Monotonic R3 Timestamps, Cooldown Cleanup & `(cpu, cpu_seq)` Evidence IDs

- **`[BUG FOUND at src/rules.h:58–66, 81–86 & src/rules.c:272–339]` (R3 Lacks Monotonic High-Water Mark `t_hw = max(ts)` for Non-Monotonic Cross-CPU Ringbuf Timestamps & Has Cooldown Overflow):**
  ```c
  307:     cutoff_ns = (ev->ts_ns > window_ns) ? (ev->ts_ns - window_ns) : 0;
  ...
  329:     prune_uid_window(w, cutoff_ns);
  330:     if (!uid_window_push(w, ev->ts_ns) || w->count <= eng->cfg.rate_limit_n)
  331:         return;
  332:     if (w->last_alert_ns && ev->ts_ns < w->last_alert_ns + window_ns)
  333:         return;
  ```
  1. **No High-Water Mark `t_hw = max(ts)`:** `struct ms_rule_engine` stores no `t_hw` timestamp. Although line 307 guards against unsigned underflow when `ev->ts_ns <= window_ns`, it computes `cutoff_ns` from raw `ev->ts_ns`. When cross-CPU events arrive out of order (`ev->ts_ns < t_hw`):
     - `uid_window_push()` appends `ev->ts_ns` out of sorted order into `w->ts[]`, breaking `prune_uid_window()`'s FIFO invariant and trapping expired timestamps behind newer ones (demonstrated in Section 5 Trace 2).
     - Already-expired late arrivals (`ev->ts_ns < t_hw - window_ns`) are NOT discarded—instead they pull `cutoff_ns` backward and inflate `w->count`!
     - If an out-of-order event lands on the periodic GC tick `(events_exec & 1023ULL) == 0`, line 311 prunes **every** UID in `eng->uid_windows` against the stale retrograde `cutoff_ns`.
     - **Required fix:** Maintain `t_hw = (ev->ts_ns > eng->t_hw) ? ev->ts_ns : eng->t_hw;`, compute `cutoff_ns = (t_hw > window_ns) ? (t_hw - window_ns) : 0;`, drop or clamp events with `ev->ts_ns < cutoff_ns` (never underflowing `t_hw - ev->ts_ns` since `t_hw >= ev->ts_ns` holds by definition!), and either clamp inserted timestamps to `t_hw` or keep `w->ts` ordered (e.g., insertion-shift from tail when `ts_ns < ts[tail - 1]`).
  2. **Cooldown Unsigned Addition Wrap-Around & Zero Sentinel (`line 332`):** `w->last_alert_ns + window_ns` can overflow `uint64_t` if `w->last_alert_ns > UINT64_MAX - window_ns`, silently disabling cooldown. Using `w->has_alerted && (t_hw - w->last_alert_ns) < window_ns` (guaranteed non-underflowing because `t_hw >= w->last_alert_ns`) avoids both overflow and the `ts_ns == 0` ambiguity.

- **`[BUG FOUND at src/rules.c:280–296, 309–318, 332–335]` (R3 Cooldown Cleanup & Unbounded Deque Memory Retention):**
  1. **Event-Count-Only GC Leaks Idle UIDs:** Lines 309–318 only sweep `eng->uid_windows` when `(events_exec & 1023ULL) == 0`. If container/user-namespace churn creates hundreds of short-lived UIDs and total `events_exec` stalls between multiples of `1024`, expired `ms_uid_window` structs and their `ts` buffers stay allocated indefinitely.
  2. **Unbounded `w->ts` Peak Memory & Unchecked Doubling (`lines 283–284`):** `uid_window_push()` doubles `w->cap` without any upper cap, without checking `w->cap > SIZE_MAX / (2 * sizeof(uint64_t))`, and without ever shrinking `w->ts` when `w->count` drops back to `1`. A single 100,000-exec fork bomb by UID 1000 pins a `1 MiB` heap buffer inside UID 1000's `ms_uid_window` for as long as UID 1000 executes at least once per `rate_window_sec`.
  3. **Coupled Cooldown Lifetime:** Because `last_alert_ns` lives inside `ms_uid_window`, deleting `cur` when `cur->count == 0` permanently erases cooldown state—safe only while cooldown duration `<= window_ns`, but immediately broken if an independent cooldown duration `> window_ns` is configured.

- **`[BUG FOUND at src/rules.h:25–36 & src/rules.c:137–197]` (Missing `(cpu, cpu_seq)` Evidence ID Resolution & Dropped `syscall_nr` in Output):**
  `struct ms_alert` contains neither `cpu_id` nor `cpu_seq`, and `emit_alert()` emits no event evidence identifier in JSON or text output. Analysts cannot trace an alert back to its exact `(cpu, cpu_seq)` ring-buffer slot or verify drop-free continuity leading up to the alert. Additionally, `a.syscall_nr` is copied at line 148 yet omitted from both the JSON schema (lines 177–189) and text format (lines 191–194).

- **`[BUG FOUND at src/rules.h:22 & src/rules.c:40–109, 118, 166, 356–392]` (Scope Divergence `MS_RULE_LSM_ENFORCE` & Missing Public API `NULL` Guards):**
  1. Consistent with Chapter 03's audit of `SEC("lsm/file_open")`, `MS_RULE_LSM_ENFORCE` (`LSM_CANARY_DENIED`) is a 5th rule variant outside the locked R1–R4 observability ruleset.
  2. Public entrypoints `ms_rule_config_default()`, `ms_rule_config_add_service()`, `ms_rule_config_add_allow_parent()`, `ms_rule_config_add_sensitive_prefix()`, `ms_rules_init()`, `ms_rules_destroy()`, and `ms_rules_handle_event()` perform no `NULL` pointer checks on `cfg`, `eng`, or `ev`, crashing immediately on `NULL` input.

### 6.4 Memory-Safety & Allocator Hygiene Audit

- **Valgrind & Leak Hygiene:** Under `make test-valgrind`, `ms_rules_destroy()` cleanly frees every `cur->ts` and `cur` node in `eng->uid_windows`.
- **`uthash` Fatal OOM on `HASH_ADD_INT` (`src/rules.c:326`):** Although line 323 checks `if (!w) return;` for `calloc()` failure and line 285 checks `if (!new_ts) return false;` for `malloc()` failure, `HASH_ADD_INT()` still uses `uthash`'s default fatal `exit(-1)` OOM handler when bucket expansion fails.

---

## 7. Failure Modes, Memory/Concurrency Landmines & Security Limits

1. **Shell Renaming & Interpreter Execution Bypasses R1 and R2:** `ms_rules_handle_event()` (lines 367–368) only invokes R1 and R2 when `path_basename(ev->path)` or `ev->comm` exactly matches one of the 8 hardcoded shell names (`sh`, `bash`, `dash`, `zsh`, `ash`, `ksh`, `csh`, `tcsh`). An attacker who copies `/bin/sh` to `/tmp/worker` and executes `/tmp/worker`, or spawns `/usr/bin/python3 -c 'import pty; pty.spawn(...)'` or `/usr/bin/perl` directly from `nginx`, bypasses both R1 and R2 completely.
2. **Allowlisted Parent (`systemd`) + Double-Fork Bypasses Both R1 and R2:** Because `"systemd"` and `"init"` are in `cfg.allow_parents` (line 44), an orphan child double-forked by `nginx` and reparented to PID 1 (`systemd`) arrives with `parent_comm = "systemd"`, suppressing both R1 (broken lineage) and R2 (parent is allowlisted).
3. **Lexical Path Variations & Relative `openat()` Bypass R4:** Opening `"/etc//shadow"`, `"/etc/./shadow"`, `"/tmp/../etc/shadow"`, a symlink `"/tmp/x" -> "/etc/shadow"`, or `openat(dirfd_of_etc, "shadow", O_RDONLY)` produces an `ev->path` that does not start with `"/etc/shadow"`, completely evading R4's raw `strncmp()` prefix check.
4. **JSON Parser DoS via Non-UTF-8 Filename Bytes:** Any unprivileged local user can create `/tmp/minisentinel_test/secret/$(printf '\xff\xfe')` and open it; `fprint_json_str()` emits raw `0xff 0xfe` bytes into the JSONL alert stream, crashing strict downstream log shippers or JSON decoders.
5. **Memory Pinning Attack Against R3 (`w->ts` Never Shrinks):** A single unprivileged UID executing a brief burst of `131,072` `execve` calls (for example, `execve("/bin/true")` in a loop) forces `w->ts` to grow to `1 MiB`. By subsequently running one `execve` every `rate_window_sec - 1` seconds, that UID keeps `w->count >= 1` permanently, preventing periodic GC from ever freeing the `1 MiB` buffer.
6. **Multi-Node Cycle Amplification in R1 (`src/rules.c:242`):** Line 242 only breaks on a 1-hop self-loop (`anc->ppid == anc->key.tgid && anc->parent_start_tick == anc->key.start_tick`). A 2-hop cycle (`A -> B -> A`, possible under corrupted tick-0 reuse) spins for all `64` iterations of `MS_MAX_ANCESTOR_DEPTH`, filling `chain[320]` with repeated `A <- B <- A <- ...` fragments until `depth == 64`.

---

## 8. Primary Sources & References

- **Specifications & Standards:**
  - Tim Bray (ed.), *RFC 8259: The JavaScript Object Notation (JSON) Data Interchange Format* (IETF, December 2017), Section 7 ("Strings": mandatory escaping of `"`, `\`, and `U+0000..U+001F`) and Section 8.1 ("Character Encoding": mandatory UTF-8 encoding).
  - ISO/IEC 9899:2011 (C11 Standard), Section 7.21.6.5 (`snprintf` return value semantics: returns would-have-written count, not bytes written) and Section 6.2.5p9 (unsigned modular arithmetic wrap-around).
- **Books:**
  - Michael Kerrisk, *The Linux Programming Interface* (No Starch Press, 2010), Chapter 18: "Directories and Links" (POSIX pathname byte rules—only `'/'` and `'\0'` are forbidden—and symlink/dot-dot traversal).
  - Brendan Gregg, *BPF Performance Tools* (Addison-Wesley, 2019), Chapter 2 ("Technology Background": ring buffer asynchronous consumption and multi-CPU event timestamp ordering).
- **Man Pages:**
  - `snprintf(3)` and `vsnprintf(3)` manual pages (return value truncation contract vs. negative encoding error).
  - `openat(2)` and `openat2(2)` manual pages (`dfd`, `flags`, `mode`, and `struct open_how` size in argument 4).
  - `uthash` User Guide (`https://troydhanson.github.io/uthash/userguide.html`, `HASH_FIND_INT`, `HASH_ADD_INT`, `HASH_ITER`, and `HASH_DEL`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `kernel/bpf/ringbuf.c`, functions `__bpf_ringbuf_reserve()` and `bpf_ringbuf_commit()` (explaining why cross-CPU timestamps sampled after reservation arrive non-monotonically in userspace).
  - `fs/namei.c`, function `filename_lookup()` (illustrating why VFS resolves `//`, `..`, symlinks, and `dirfd` only after `sys_enter`).

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Verify Compiled DWARF Layouts & Implicit Padding of All `rules.h` Structs
```bash
gdb -batch \
  -ex "ptype /o struct ms_alert" \
  -ex "ptype /o struct ms_rule_config" \
  -ex "ptype /o struct ms_uid_window" \
  -ex "ptype /o struct ms_rule_stats" \
  -ex "ptype /o struct ms_rule_engine" \
  build/minisentinel
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
/* offset      |    size */  type = struct ms_alert {
/*      0      |       4 */    enum ms_rule_id rule;
/* XXX  4-byte hole      */
/*      8      |       8 */    uint64_t ts_ns;
/*     16      |       4 */    uint32_t tgid;
/*     20      |       4 */    uint32_t ppid;
/*     24      |       4 */    uint32_t uid;
/*     28      |       4 */    uint32_t syscall_nr;
/*     32      |      16 */    char comm[16];
/*     48      |      16 */    char parent_comm[16];
/*     64      |     256 */    char path[256];
/*    320      |     384 */    char detail[384];

                               /* total size (bytes):  704 */
                             }
/* offset      |    size */  type = struct ms_rule_config {
...
/*  11304      |       1 */    _Bool json_output;
/*  11305      |       1 */    _Bool quiet;
/* XXX  6-byte hole      */
/*  11312      |       8 */    FILE *out;
/*  11320      |       8 */    ms_alert_cb_t alert_cb;
/*  11328      |       8 */    void *alert_ctx;

                               /* total size (bytes): 11336 */
                             }
/* offset      |    size */  type = struct ms_uid_window {
/*      0      |       4 */    uint32_t uid;
/* XXX  4-byte hole      */
/*      8      |       8 */    uint64_t *ts;
/*     16      |       8 */    size_t cap;
/*     24      |       8 */    size_t head;
/*     32      |       8 */    size_t count;
/*     40      |       8 */    uint64_t last_alert_ns;
/*     48      |      56 */    UT_hash_handle hh;

                               /* total size (bytes):  104 */
                             }
/* offset      |    size */  type = struct ms_rule_stats {
...
                               /* total size (bytes):   80 */
                             }
/* offset      |    size */  type = struct ms_rule_engine {
...
                               /* total size (bytes): 11432 */
                             }
```

### Command 2: Verify Offline Rules Engine & Zero-Leak Teardown Under Valgrind
```bash
make test-valgrind
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1 ./build/test_replay
...
==PID== HEAP SUMMARY:
==PID==     in use at exit: 0 bytes in 0 blocks
==PID==   total heap usage: ... allocs, ... frees, ... bytes allocated
==PID== All heap blocks were freed -- no leaks are possible
==PID== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)
```

### Command 3: Confirm `fprint_json_str()` RFC 8259 Failure on Raw Non-UTF-8 Bytes (`0xff 0xfe`)
```bash
python3 -c '
import json
bad_line = b"{\"rule\":\"R4_SENSITIVE_OPENAT\",\"path\":\"/tmp/minisentinel_test/secret/\xff\xfe\"}\n"
try:
    json.loads(bad_line.decode("utf-8"))
except UnicodeDecodeError as e:
    print("RFC 8259 UTF-8 parse failure:", e)
'
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
RFC 8259 UTF-8 parse failure: 'utf-8' codec can't decode byte 0xff in position 68: invalid start byte
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** In Linux `v6.8` `fs/exec.c`, trace `do_execveat_common()` -> `bprm_execve()` -> `load_script()` (`fs/binfmt_script.c`) -> `exec_binprm()` when a process executes an executable script `/tmp/run.sh` whose first line is `#!/bin/sh`: what exact strings are held in `bprm->filename`, `bprm->interp`, and `current->comm` at the instant `trace_sched_process_exec(current, old_pid, bprm)` executes, and how does that affect `path_basename(ev->path)` vs. `ev->comm` in `src/rules.c:367–368`?
2. **[ABI / Memory-Layout / Compiler & Allocator Trap]:** Examine `emit_alert()` in `src/rules.c:142–159` and `ms_rules_init()` in `src/rules.c:88–97`. Suppose `ms_alert` is later hashed, written to a binary ring file, or passed across IPC via `write(fd, &a, sizeof(a))`. Under ISO C11 §6.2.6.1p6 and GCC 13 `-O2`, is the 4-byte unnamed padding hole at offsets `4..7` of `struct ms_alert` guaranteed to be zeroed by designated aggregate initialization `struct ms_alert a = { .rule = rule, ... };`, and what happens to the 6-byte hole at offsets `11306..11311` of `struct ms_rule_config` during `eng->cfg = *cfg;`?
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** Suppose `check_r3_spawn_rate()` is upgraded to maintain a global high-water mark `t_hw = max(t_hw, ev->ts_ns)`. Consider a 64-core host running a multi-threaded burst under `CONFIG_PREEMPT_DYNAMIC=y` where CPU 0 reserves a ringbuf record at `t = 10.000s`, gets preempted by an IRQ for `6 ms`, while CPU 1..63 reserve and commit 500 records up to `t = 10.006s`, and suppose a single synthetic or clock-skewed event ever causes `t_hw` to jump far ahead of subsequent events. Derive the exact mathematical worst-case bound on timestamp reordering lag $\Delta_{\max} = t_{\text{hw}} - t_{\text{ev}}$ in `BPF_MAP_TYPE_RINGBUF`, and prove whether clamping out-of-order `ev->ts_ns` up to `t_hw` vs. maintaining a min-heap or insertion-sorted ring deque preserves exact sliding-window counts across window boundaries.
4. **[Adversarial Evasion / Bypass Mechanic]:** An attacker wants to read `/etc/shadow` (or `/tmp/minisentinel_test/secret/dummy_cred`) and spawn an interactive shell from a compromised `nginx` worker while triggering **zero** alerts across all four rules (`R1`, `R2`, `R3`, `R4`) in `src/rules.c` without disabling or killing `minisentinel`. Detail concrete unprivileged Linux syscall techniques that independently defeat R1, R2, R3 (under `rate_limit_n = 20, rate_window_sec = 5`), and R4 (including both pre-DAC pathname tricks and non-`openat` / `io_uring` / `execveat` pathways).

---

# MiniSentinel Deep-Dive — Chapter 06: `src/main.c`

## 1. The Systems / Kernel Problem This File Solves

The eBPF programs in `bpf/minisentinel.bpf.c` cannot load, verify, or attach themselves, and the userspace process table (`src/proc_tree.c`) and rule engine (`src/rules.c`) have no knowledge of `libbpf`, kernel file descriptors, POSIX signals, or Linux capability sets. `src/main.c` is the Ring 3 daemon orchestrator that binds all three subsystems into a single, fail-safe host monitoring process while solving five core Linux systems problems:

1. **Runtime Environment Introspection Without Crashing on Stock Kernels:** On Ubuntu 24.04 (`Linux 6.8.0-149-generic`), `/sys/kernel/security/lsm` defaults to `lockdown,capability,landlock,yama,apparmor` (omitting `bpf`), and `kernel.perf_event_paranoid` defaults to `4`. If `main.c` unconditionally attempts to load and attach `SEC("lsm/file_open")`, `BPF_PROG_LOAD` or `BPF_RAW_TRACEPOINT_OPEN` fails with `-ENOENT`/`-EPERM`, aborting the entire observability daemon. `src/main.c` must probe `/sys/kernel/security/lsm`, `/proc/self/status` (`CapEff`), and `/proc/sys/kernel/perf_event_paranoid`, then disable `handle_file_open` autoload via `bpf_program__set_autoload()` before `minisentinel_bpf__load()` whenever enforcement preconditions are unmet.
2. **Dual-Phase `libbpf` Skeleton Lifecycle (`open -> configure -> load -> map-init -> attach -> poll -> destroy`):** Configuring program autoload flags or map attributes (`bpf_map__set_max_entries()`, `.rodata` globals) is only legal *between* `open()` and `load()`. Writing runtime configuration into `cfg_map` is only legal *after* `load()` (once the kernel has created map FDs) and *before* `attach()` (so probes never run with uninitialized `self_tgid = 0`). Every intermediate failure must unwind all previously allocated resources cleanly.
3. **Zero-Copy Ring-Buffer Consumption & Per-CPU Map Aggregation:** `main.c` must attach a `struct ring_buffer` consumer (`epoll_wait` + double-mapped `mmap` pages) to `skel->maps.events`, feed 360-byte `struct ms_event` records into `ms_rules_handle_event()` in consumption order, and query the per-CPU array map `drop_cnt` using `libbpf_num_possible_cpus()` so buffer sizing matches `kernel/bpf/arraymap.c:bpf_percpu_array_copy()`.
4. **Async-Signal-Safe Graceful Shutdown:** Receiving `SIGINT` or `SIGTERM` interrupts `main()` asynchronously on the same thread executing `ring_buffer__poll()`. The signal handler must only touch `volatile sig_atomic_t`, wake `epoll_wait()` cleanly via `-EINTR`, drain pending telemetry, report drop/event summaries, and detach every `bpf_link` and free every heap structure so neither kernel links nor userspace memory leak.
5. **Test Synchronization & Self-Exclusion:** Automated harnesses (`tests/run_live_tests.sh`) need a deterministic readiness signal (`--ready-file`) after probes attach and a bounded run timer (`--duration`), while kernel hooks must know the daemon's own TGID (`self_tgid`) to avoid self-induced `openat` feedback loops.

---

## 2. Foundational Concepts First (Zero Assumptions)

### 2.1 POSIX Signals, `sigaction(2)`, `SA_RESTART`, and `volatile sig_atomic_t`
- **Why `sigaction(2)` beats legacy `signal(2)`:** Portable `sigaction()` gives explicit control over `sa_mask` (signals blocked during handler execution) and `sa_flags`. Critically, initializing `struct sigaction sa = { .sa_handler = on_signal };` sets `sa.sa_flags = 0`, leaving `SA_RESTART` **clear**. When `SIGINT` or `SIGTERM` arrives while the main thread is blocked in `epoll_wait()` inside `ring_buffer__poll(rb, 100)`, the kernel immediately aborts `epoll_wait()` with `-EINTR` instead of silently restarting the syscall for the remaining timeout.
- **Why `volatile sig_atomic_t` is mandatory:**
  - `sig_atomic_t` (32-bit `int` on `x86_64` Linux) is the ISO C / POSIX integer type guaranteed to be read and written as a single indivisible instruction with respect to asynchronous signal delivery on the same thread.
  - `volatile` forbids GCC `-O2` from hoisting `g_stop` into a CPU register across iterations of `while (!g_stop)` (which would turn the loop into an infinite spin ignoring the signal handler's store to memory).
- **Async-Signal Safety (`signal-safety(7)`):** Because a signal can interrupt `main()` in the middle of `malloc()`, `fprintf()`, or `HASH_ADD()` (while internal glibc mutexes or hash pointers are half-updated), `on_signal()` must never call stdio, `malloc`, `free`, or `libbpf` functions—only set `g_stop = 1`.

### 2.2 Linux Capabilities (`/proc/self/status` `CapEff`) & LSM Stacking (`/sys/kernel/security/lsm`)
- **Capability Bitmask Encoding:** Linux `v6.8` defines 41 capabilities (`0..40` in `/usr/include/linux/capability.h`):
  - `CAP_SYS_ADMIN = 21` (`1ULL << 21 = 0x0000000000200000`): Required by `kernel/bpf/syscall.c` to attach `BPF_PROG_TYPE_LSM` (`lsm/file_open`) programs, and required on Ubuntu's `perf_event_paranoid = 4` for traditional `perf_event_open()` tracepoints (`SEC("tp/...")`).
  - `CAP_PERFMON = 38` (`1ULL << 38 = 0x0000004000000000`): Required alongside `CAP_BPF` to attach tracing eBPF programs (`tp_btf`, `kprobe`, `fentry`) and inspect kernel pointers.
  - `CAP_BPF = 39` (`1ULL << 39 = 0x0000008000000000`): Grants unprivileged-root creation of eBPF maps and loading of eBPF programs (`BPF_MAP_CREATE`, `BPF_PROG_LOAD`).
  - `/proc/self/status` prints `CapEff:` as 16 lowercase hexadecimal digits (64-bit mask, e.g., `000001ffffffffff` for full root or `000000c000000000` for `CAP_BPF + CAP_PERFMON` alone).
- **Active LSM Chain:** `/sys/kernel/security/lsm` (exported by `security/security.c:lsm_read()`) lists the comma-separated security modules initialized at boot (`lockdown,capability,landlock,yama,apparmor` on stock Ubuntu 24.04). Unless `"bpf"` appears in this comma-delimited list (via kernel boot parameter `lsm=...,bpf`), the kernel's BPF LSM trampoline hooks are inactive and `lsm/file_open` cannot attach.

### 2.3 `libbpf` Skeleton (`minisentinel.skel.h`) & Ring-Buffer API (`libbpf v1.3` / `v1.4`)
- **Skeleton Lifecycle Stages (`build/minisentinel.skel.h`):**
  1. `minisentinel_bpf__open()` — Allocates the 120-byte `struct minisentinel_bpf`, parses the embedded ELF bytecode (`minisentinel.bpf.o`), populates map/program metadata pointers (`skel->maps.*`, `skel->progs.*`), and creates zero kernel objects yet.
  2. Pre-load configuration (`bpf_program__set_autoload()`, `bpf_map__set_max_entries()`, `skel->rodata->*`) — Mutates in-memory ELF/BTF object state *before* any `bpf(2)` syscall runs.
  3. `minisentinel_bpf__load(skel)` — Performs CO-RE BTF relocations against `/sys/kernel/btf/vmlinux`, issues `BPF_MAP_CREATE` for each map, freezes read-only data maps (`.rodata`), and issues `BPF_PROG_LOAD` for every program whose `autoload` flag is `true`.
  4. `minisentinel_bpf__attach(skel)` — Issues `BPF_RAW_TRACEPOINT_OPEN` (`tp_btf/*`) or `BPF_LINK_CREATE` (`lsm/file_open`) for every loaded program, saving each kernel `struct bpf_link *` into `skel->links.*`.
  5. `minisentinel_bpf__detach(skel)` — Calls `bpf_link__destroy()` on every attached link, closing each link FD (triggering kernel hook detachment and `synchronize_rcu_tasks_trace()` so no CPU remains executing the detached `tp_btf` program!).
  6. `minisentinel_bpf__destroy(skel)` — Detaches any still-attached links, closes all program and map FDs, frees `struct bpf_object`, and frees `skel`.
- **Ring-Buffer Consumer API:**
  - `ring_buffer__new(map_fd, sample_cb, ctx, opts)`: Creates an internal `epoll` FD (`epoll_create1(EPOLL_CLOEXEC)`), registers `map_fd` for `EPOLLIN`, and calls `mmap()` twice (1 read/write consumer page for `cons_pos`, and read-only producer page + `2 * max_entries` double-mapped data pages).
  - `ring_buffer__poll(rb, timeout_ms)`: Calls `epoll_wait(rb->epoll_fd, ..., timeout_ms)` and then drains all ready committed records via `ringbuf_process_ring()`, returning the number of consumed records (`>= 0`) or a negative errno (`-EINTR` when interrupted by a signal).
  - `ring_buffer__consume(rb)`: Non-blocking drain of currently committed records without calling `epoll_wait()`.
  - `ring_buffer__free(rb)`: Unmaps all consumer/producer/data pages, closes `epoll_fd`, and frees `rb` (safe to call with `NULL`).

### 2.4 Per-CPU Map Userspace Read Contract (`libbpf_num_possible_cpus()`)
When userspace calls `bpf_map_lookup_elem(map_fd, &key, vals)` on a `BPF_MAP_TYPE_PERCPU_ARRAY`, Linux `v6.8` `kernel/bpf/arraymap.c:bpf_percpu_array_copy()` writes `num_possible_cpus()` entries into `vals`, each strided by `round_up(map->value_size, 8)` bytes. Using `sysconf(_SC_NPROCESSORS_ONLN)` instead of `libbpf_num_possible_cpus()` (which parses `/sys/devices/system/cpu/possible`) causes a **heap buffer overflow** on hosts with offline or hot-pluggable CPUs where `possible_cpus > online_cpus`!

---

## 3. Memory Layouts, Struct Byte Maps & Diagrams

### 3.1 `struct minisentinel_bpf` Skeleton Byte Map (120 Bytes, 8-Byte Aligned)

Verified directly against DWARF metadata in `build/minisentinel` (`gdb -batch -ex "ptype /o struct minisentinel_bpf"`):

| Field Group | Member | C Type | `offsetof` | Size (B) | Alignment (B) | Purpose |
|---|---|---|---:|---:|---:|---|
| Core | `skeleton` | `struct bpf_object_skeleton *` | `0` (`0x00`) | 8 | 8 | Descriptor passed to `bpf_object__*_skeleton()` |
| Core | `obj` | `struct bpf_object *` | `8` (`0x08`) | 8 | 8 | Parsed libbpf ELF object handle |
| `maps` | `events` | `struct bpf_map *` | `16` (`0x10`) | 8 | 8 | `BPF_MAP_TYPE_RINGBUF` (1 MiB) |
| `maps` | `drop_cnt` | `struct bpf_map *` | `24` (`0x18`) | 8 | 8 | `BPF_MAP_TYPE_PERCPU_ARRAY` (1 x `u64`) |
| `maps` | `cfg_map` | `struct bpf_map *` | `32` (`0x20`) | 8 | 8 | `BPF_MAP_TYPE_ARRAY` (1 x `struct ms_config`) |
| `maps` | `path_scratch` | `struct bpf_map *` | `40` (`0x28`) | 8 | 8 | `BPF_MAP_TYPE_PERCPU_ARRAY` (1 x `256 B`) |
| `maps` | `rodata_str1_1` | `struct bpf_map *` | `48` (`0x30`) | 8 | 8 | Compiler-generated `.rodata.str1.1` string pool (`MS_LSM_CANARY_PATH`); note **no `.rodata` user globals map** exists! |
| `progs` | `handle_sched_process_exec` | `struct bpf_program *` | `56` (`0x38`) | 8 | 8 | `tp_btf/sched_process_exec` |
| `progs` | `handle_sched_process_exit` | `struct bpf_program *` | `64` (`0x40`) | 8 | 8 | `tp_btf/sched_process_exit` |
| `progs` | `handle_sys_enter` | `struct bpf_program *` | `72` (`0x48`) | 8 | 8 | `tp_btf/sys_enter` |
| `progs` | `handle_file_open` | `struct bpf_program *` | `80` (`0x50`) | 8 | 8 | `lsm/file_open` (autoload toggled at L245) |
| `links` | `handle_sched_process_exec` | `struct bpf_link *` | `88` (`0x58`) | 8 | 8 | Attached link FD handle (`NULL` until `attach`) |
| `links` | `handle_sched_process_exit` | `struct bpf_link *` | `96` (`0x60`) | 8 | 8 | Attached link FD handle |
| `links` | `handle_sys_enter` | `struct bpf_link *` | `104` (`0x68`) | 8 | 8 | Attached link FD handle |
| `links` | `handle_file_open` | `struct bpf_link *` | `112` (`0x70`) | 8 | 8 | Attached link FD handle (`NULL` when skipped) |

### 3.2 `main()` Stack Frame & Auxiliary Struct Layouts (`x86_64`)

```text
  main() Local Stack Frame (~23.6 KiB total on default 8 MiB Linux thread stack):
  +------------------------------------------------------------------------+
  | struct ms_rule_engine engine    : 11,432 bytes (cfg + tree* + wins + stats)
  | struct ms_rule_config cfg       : 11,336 bytes (parsed CLI defaults; copied into engine.cfg!)
  | char lsm_list[512]              :    512 bytes (/sys/kernel/security/lsm string)
  | struct sigaction sa             :    152 bytes (sa_handler + sa_flags + sa_restorer + sa_mask)
  | struct ms_proc_tree tree        :     16 bytes (head + count)
  | struct ms_config bpf_cfg        :      8 bytes (enforce_lsm + self_tgid)
  | Pointers & scalars              :   ~104 bytes (skel, rb, out_fp, paths, caps, deadline_ms, ...)
  +------------------------------------------------------------------------+
  Note: static const struct option long_opts[13] (13 x 32 B = 416 B) lives in .rodata, NOT on stack.
  (Each struct option is 32 B: name[0..7], has_arg[8..11], 4B hole[12..15], flag[16..23], val[24..27], 4B tail pad[28..31].)
```

### 3.3 Actual vs. Locked Startup & Shutdown State Machine

```text
  ACTUAL src/main.c LIFECYCLE                          LOCKED REFERENCE LIFECYCLE
  ===============================================      ===============================================
  1. CLI getopt_long + fopen(out_path)                 1. CLI parse (validated strtoul + ringbuf size)
  2. sigaction(SIGINT/SIGTERM) [NO SIGPIPE IGN!]       2. sigaction(SIGINT/SIGTERM) + SIGPIPE = SIG_IGN
  3. Read CapEff, /sys/kernel/security/lsm, paranoid   3. Read CapEff, LSM, paranoid
  4. ms_proc_tree_seed_from_proc(&tree)  <-- [RACE!]   4. open() -> set .rodata monitor_tgid
  5. minisentinel_bpf__open()                             -> bpf_map__set_max_entries(events, sz)
  6. bpf_program__set_autoload(lsm, ...)               5. load() -> attach() -> ring_buffer__new()
  7. minisentinel_bpf__load(skel)                      6. seed_from_proc(&tree) [post-attach, 0 gap!]
  8. bpf_map_update_elem(cfg_map, self_tgid)           7. atomic ready_file write (tmp + rename)
  9. minisentinel_bpf__attach(skel)                    8. while (!g_stop) ring_buffer__poll()
 10. ring_buffer__new() + non-atomic ready_file        --- SHUTDOWN ON SIGINT/SIGTERM/DURATION ---
 11. while (!g_stop) ring_buffer__poll(rb, 100)        9. minisentinel_bpf__detach(skel) [STOP PRODUCERS]
 --- SHUTDOWN (INVERTED ORDER!) ---                   10. while (ring_buffer__consume(rb) > 0) {} [DRAIN]
 12. ring_buffer__consume(rb)  [PROBES STILL LIVE!]   11. Read FINAL per-CPU cpu_seq (S_c) & drops (D_c)
 13. read_ringbuf_drops(skel)  [STILL MUTATING!]      12. Verify sum(S_c) == sum(R_c) + sum(D_c);
 14. ring_buffer__free(rb)     [DROPS TAIL EVENTS!]       report interior gaps vs trailing loss
 15. minisentinel_bpf__destroy [FINALLY DETACHES!]    13. fflush/fclose JSONL output (CHECK RETURN!)
 16. ms_rules_destroy + ms_proc_tree_destroy          14. ring_buffer__free + destroy skel/rules/tree
 17. fclose(out_fp)            [UNCHECKED RETURN!]
```

---

## 4. Complete Line-by-Line & Memory-Level Walkthrough (Line 1 to EOF)

### Lines 1–24: Standard Headers, `libbpf` Headers, Local Headers & Capability Constants
```c
1: #include <errno.h>
2: #include <getopt.h>
3: #include <inttypes.h>
4: #include <signal.h>
5: #include <stdbool.h>
6: #include <stdint.h>
7: #include <stdio.h>
8: #include <stdlib.h>
9: #include <string.h>
10: #include <time.h>
11: #include <unistd.h>
12:
13: #include <bpf/bpf.h>
14: #include <bpf/libbpf.h>
15:
16: #include "common.h"
17: #include "minisentinel.skel.h"
18: #include "proc_tree.h"
19: #include "rules.h"
20:
21: #define MS_CAP_SYS_ADMIN 21
22: #define MS_CAP_PERFMON   38
23: #define MS_CAP_BPF       39
```
- **(a) Syntax & Mechanics:** Pulls in POSIX/GNU headers (`<getopt.h>` for `getopt_long()`, `<signal.h>` for `sigaction()`, `<time.h>` for `clock_gettime()`, `<unistd.h>` for `getpid()`), `libbpf` low-level syscall wrappers (`<bpf/bpf.h>` for `bpf_map_update_elem()` and `bpf_map_lookup_elem()`) and high-level object/ringbuf APIs (`<bpf/libbpf.h>`), the generated skeleton (`"minisentinel.skel.h"` found via `-Ibuild`), and project headers. Defines three Linux capability bit positions (`21`, `38`, `39`).
- **(b) Runtime State:** Including `"minisentinel.skel.h"` embeds the entire raw ELF image of `build/minisentinel.bpf.o` as a static byte array inside `.rodata` of `build/minisentinel`, making the compiled daemon a self-contained single binary that requires no external `.bpf.o` file at runtime.
- **(c) Engineering Rationale:** Hardcoding `MS_CAP_*` avoids a build-time dependency on kernel UAPI `<linux/capability.h>` macros (which on older distros lacked `CAP_BPF`/`CAP_PERFMON`), though on Ubuntu 24.04 `/usr/include/linux/capability.h` defines all three identically.

### Lines 25–36: Global Stop Flag, Signal Handler & `libbpf` Log Filter
```c
25: static volatile sig_atomic_t g_stop = 0;
26:
27: static void on_signal(int sig)
28: {
29:     (void)sig;
30:     g_stop = 1;
31: }
32:
33: static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt, va_list args)
34: {
35:     return (level == LIBBPF_DEBUG) ? 0 : vfprintf(stderr, fmt, args);
36: }
```
- **(a) Syntax & Mechanics:**
  - `g_stop` is a file-scoped (`static`) `volatile sig_atomic_t` stored in `.bss` (4 bytes, initialized to `0`). `on_signal()` discards the signal number (`(void)sig;` to satisfy `-Wunused-parameter -Werror`) and stores `1` into `g_stop`.
  - `libbpf_print_cb()` suppresses verbose `LIBBPF_DEBUG` relocation/BTF traces while forwarding `LIBBPF_WARN` and `LIBBPF_INFO` messages to `stderr`.
- **(b) Runtime State:** When `SIGINT` or `SIGTERM` arrives, the kernel delivers the signal frame onto the thread stack, calls `on_signal()`, writes `movl $1, g_stop(%rip)`, and returns via `rt_sigreturn(2)`. `libbpf_print_cb` is installed at line 217 via `libbpf_set_print()`.
- **(c) Engineering Rationale:** Keeping `on_signal()` to a single atomic store satisfies POSIX async-signal safety (`signal-safety(7)`), and routing `libbpf` logs to `stderr` keeps `stdout` clean for machine-readable `--json` alert streams.

### Lines 38–59: `detect_bpf_lsm()` — Inspecting `/sys/kernel/security/lsm`
```c
38: static bool detect_bpf_lsm(char *lsm_buf, size_t lsm_buf_sz)
39: {
40:     FILE *fp = fopen("/sys/kernel/security/lsm", "r");
41:     char tmp[512], *tok, *saveptr = NULL;
42:
43:     lsm_buf[0] = '\0';
44:     if (!fp)
45:         return false;
46:     bool ok = fgets(tmp, sizeof(tmp), fp) != NULL;
47:     fclose(fp);
48:     if (!ok)
49:         return false;
50:
51:     tmp[strcspn(tmp, "\r\n ")] = '\0';
52:     snprintf(lsm_buf, lsm_buf_sz, "%s", tmp);
53:
54:     for (tok = strtok_r(tmp, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
55:         if (strcmp(tok, "bpf") == 0)
56:             return true;
57:     }
58:     return false;
59: }
```
- **(a) Syntax & Mechanics:** Opens `/sys/kernel/security/lsm`, reads up to 511 bytes into stack buffer `tmp[512]`, closes `fp` immediately, strips trailing newline/CR/space at the first match of `strcspn(tmp, "\r\n ")`, copies the unmodified list into caller buffer `lsm_buf` via `snprintf()`, and tokenizes `tmp` on `","` using reentrant `strtok_r()`, returning `true` only on an exact token match (`strcmp(tok, "bpf") == 0`).
- **(b) Runtime State:** On stock Ubuntu 24.04 (`lockdown,capability,landlock,yama,apparmor`), `strtok_r` inspects 5 tokens, finds no `"bpf"`, leaves `lsm_buf` holding the full comma-separated string for diagnostic logging at line 235, and returns `false`. Note that checking exact token equality prevents a hypothetical LSM named `"bpf_test"` from falsely matching `"bpf"` (a bug that naive `strstr(tmp, "bpf")` would suffer).
- **(c) Engineering Rationale:** Copying `tmp` to `lsm_buf` *before* `strtok_r()` preserves the diagnostic string because `strtok_r()` overwrites every `','` inside `tmp` with `'\0'`.

### Lines 61–90: `read_effective_caps()` & `read_perf_event_paranoid()`
```c
61: static uint64_t read_effective_caps(void)
62: {
63:     FILE *fp = fopen("/proc/self/status", "r");
64:     char line[256];
65:     uint64_t caps = 0;
66:
67:     if (!fp)
68:         return 0;
69:     while (fgets(line, sizeof(line), fp)) {
70:         if (strncmp(line, "CapEff:", 7) == 0) {
71:             caps = strtoull(line + 7, NULL, 16);
72:             break;
73:         }
74:     }
75:     fclose(fp);
76:     return caps;
77: }
78:
79: static int read_perf_event_paranoid(void)
80: {
81:     FILE *fp = fopen("/proc/sys/kernel/perf_event_paranoid", "r");
82:     int val = -999;
83:
84:     if (fp) {
85:         if (fscanf(fp, "%d", &val) != 1)
86:             val = -999;
87:         fclose(fp);
88:     }
89:     return val;
90: }
```
- **(a) Syntax & Mechanics:**
  - `read_effective_caps()` scans `/proc/self/status` line-by-line until `"CapEff:"`, parses the base-16 mask with `strtoull(line + 7, NULL, 16)` (which skips leading tabs/spaces), closes `fp`, and returns the 64-bit capability mask (or `0` on failure).
  - `read_perf_event_paranoid()` reads the signed integer from `/proc/sys/kernel/perf_event_paranoid` (`4` on Ubuntu 24.04), returning sentinel `-999` if the sysctl cannot be opened or parsed.
- **(b) Runtime State:** Both functions open and close their `FILE *` within their own stack frames (`0` leaked FDs). Returning `-999` rather than `-1` distinguishes "unreadable" from the valid Linux sysctl setting `perf_event_paranoid = -1` (unrestricted perf events).
- **(c) Engineering Rationale:** Avoids adding a `libcap` shared library dependency just to inspect three capability bits, while surfacing exact runtime privilege diagnostics on startup.

### Lines 92–112: `read_ringbuf_drops()` — Per-CPU Drop Counter Aggregation
```c
92: static uint64_t read_ringbuf_drops(struct minisentinel_bpf *skel)
93: {
94:     int ncpus = libbpf_num_possible_cpus();
95:     int map_fd = bpf_map__fd(skel->maps.drop_cnt);
96:     uint32_t key = 0;
97:     uint64_t total = 0;
98:
99:     if (ncpus <= 0 || map_fd < 0)
100:         return 0;
101:
102:     uint64_t *vals = calloc((size_t)ncpus, sizeof(*vals));
103:     if (!vals)
104:         return 0;
105:
106:     if (bpf_map_lookup_elem(map_fd, &key, vals) == 0) {
107:         for (int i = 0; i < ncpus; i++)
108:             total += vals[i];
109:     }
110:     free(vals);
111:     return total;
112: }
```
- **(a) Syntax & Mechanics:** Queries `libbpf_num_possible_cpus()` and the FD of `skel->maps.drop_cnt`. Allocates `ncpus * 8` zeroed bytes on the heap, invokes `sys_bpf(BPF_MAP_LOOKUP_ELEM, ...)` for `key = 0` to copy every CPU's `uint64_t` drop counter into `vals[0..ncpus-1]`, sums all CPUs into `total`, frees `vals`, and returns `total`.
- **(b) Runtime State:** Because `sizeof(uint64_t) == 8` satisfies `kernel/bpf/arraymap.c`'s 8-byte per-CPU element rounding (`round_up(8, 8) == 8`), `vals[i]` maps 1-to-1 to CPU `i`'s slot. However, `skel` is not NULL-checked on line 95, lookup/OOM errors silently return `0`, and at its call site (line 306) BPF probes are still attached and mutating `drop_cnt` concurrently (flagged in Section 6).
- **(c) Engineering Rationale:** Heap-allocating `vals` based on runtime `libbpf_num_possible_cpus()` works cleanly on anything from a 2-vCPU VM to a 512-core server without stack VLAs or fixed CPU limits.

### Lines 114–136: `on_ringbuf_event()`, `monotonic_ms()` & `usage()`
```c
114: static int on_ringbuf_event(void *ctx, void *data, size_t data_sz)
115: {
116:     if (data_sz >= sizeof(struct ms_event))
117:         ms_rules_handle_event(ctx, data);
118:     return 0;
119: }
120:
121: static uint64_t monotonic_ms(void)
122: {
123:     struct timespec ts;
124:     clock_gettime(CLOCK_MONOTONIC, &ts);
125:     return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
126: }
127:
128: static void usage(const char *prog)
129: {
130:     fprintf(stderr,
131:             "Usage: %s [--json] [--quiet] [--output <path>] [--service <comm>]\n"
132:             "          [--allow-parent <comm>] [--sensitive-prefix <path>]\n"
133:             "          [--rate-limit <N>] [--window-sec <T>] [--enforce]\n"
134:             "          [--duration <sec>] [--ready-file <path>]\n",
135:             prog);
136: }
```
- **(a) Syntax & Mechanics:**
  - `on_ringbuf_event()` matches libbpf's `ring_buffer_sample_fn` signature (`int (*)(void *ctx, void *data, size_t size)`). Verifies `data_sz >= 360`, forwards `ctx` (pointer to `struct ms_rule_engine`) and `data` (pointer directly into the `mmap`-ed ring-buffer data page) to `ms_rules_handle_event()`, and returns `0` (returning a non-zero value from a libbpf ringbuf callback aborts `ring_buffer__poll()`/`consume()` early!).
  - `monotonic_ms()` reads `CLOCK_MONOTONIC` via the `x86_64` vDSO (zero syscall transition) and converts `(tv_sec, tv_nsec)` into unsigned 64-bit milliseconds.
  - `usage()` prints the 11 CLI flags to `stderr`.
- **(b) Runtime State:** `data` in `on_ringbuf_event()` is a read-only pointer into the ring buffer's double-mapped virtual page, valid strictly until `on_ringbuf_event()` returns (after which `ring_buffer__poll()` advances `cons_pos` with `smp_store_release`, allowing the kernel to overwrite those bytes). Notice that `data_sz < sizeof(struct ms_event)` is dropped silently without logging or counting (flagged in Section 6.3).
- **(c) Engineering Rationale:** Using `CLOCK_MONOTONIC` (rather than `CLOCK_REALTIME`) ensures `--duration` cannot hang or prematurely expire if NTP/chrony steps the wall-clock time backward or forward.

### Lines 138–186: `main()` Declarations & `getopt_long()` CLI Parsing
```c
138: int main(int argc, char **argv)
139: {
140:     static const struct option long_opts[] = {
141:         { "json",             no_argument,       NULL, 'j' },
142:         { "quiet",            no_argument,       NULL, 'q' },
143:         { "output",           required_argument, NULL, 'o' },
144:         { "service",          required_argument, NULL, 's' },
145:         { "allow-parent",     required_argument, NULL, 'a' },
146:         { "sensitive-prefix", required_argument, NULL, 'p' },
147:         { "rate-limit",       required_argument, NULL, 'n' },
148:         { "window-sec",       required_argument, NULL, 'w' },
149:         { "enforce",          no_argument,       NULL, 'e' },
150:         { "duration",         required_argument, NULL, 'd' },
151:         { "ready-file",       required_argument, NULL, 'r' },
152:         { "help",             no_argument,       NULL, 'h' },
153:         { NULL,               0,                 NULL,  0  }
154:     };
155:
156:     struct ms_rule_config cfg;
157:     struct ms_proc_tree tree;
158:     struct ms_rule_engine engine;
159:     struct minisentinel_bpf *skel = NULL;
160:     struct ring_buffer *rb = NULL;
161:     FILE *out_fp = NULL;
162:     const char *out_path = NULL, *ready_file = NULL;
163:     bool want_enforce = false, lsm_attached = false;
164:     unsigned int duration_sec = 0;
165:     char lsm_list[512];
166:     int opt, err = 0;
167:
168:     ms_rule_config_default(&cfg);
169:
170:     while ((opt = getopt_long(argc, argv, "jqo:s:a:p:n:w:ed:r:h", long_opts, NULL)) != -1) {
171:         switch (opt) {
172:         case 'j': cfg.json_output = true; break;
173:         case 'q': cfg.quiet = true; break;
174:         case 'o': out_path = optarg; break;
175:         case 's': ms_rule_config_add_service(&cfg, optarg); break;
176:         case 'a': ms_rule_config_add_allow_parent(&cfg, optarg); break;
177:         case 'p': ms_rule_config_add_sensitive_prefix(&cfg, optarg); break;
178:         case 'n': cfg.rate_limit_n = (uint32_t)strtoul(optarg, NULL, 10); break;
179:         case 'w': cfg.rate_window_sec = (uint32_t)strtoul(optarg, NULL, 10); break;
180:         case 'e': want_enforce = true; break;
181:         case 'd': duration_sec = (unsigned int)strtoul(optarg, NULL, 10); break;
182:         case 'r': ready_file = optarg; break;
183:         case 'h': usage(argv[0]); return 0;
184:         default:  usage(argv[0]); return 2;
185:         }
186:     }
```
- **(a) Syntax & Mechanics:** Declares the 12-option `long_opts` table (sentinel-terminated with `{ NULL, 0, NULL, 0 }`), allocates `cfg`, `tree`, and `engine` on `main()`'s stack, initializes `skel`, `rb`, and `out_fp` to `NULL` so `goto cleanup;` is always well-defined, seeds `cfg` with `ms_rule_config_default()`, and loops over `getopt_long()`. `--help` exits `0`; unknown options exit `2`.
- **(b) Runtime State:**
  - Notice `tree` and `engine` are **uninitialized** until lines 218 and 221, which is safe ONLY because every `return` prior to line 221 exits directly (lines 183, 184, 192) and no `goto cleanup;` occurs before line 227!
  - Lines 175–181 contain unchecked `strtoul()` conversions and discarded `ms_rule_config_add_*()` return values (flagged in Section 6.1).
  - There is no CLI flag to tune ring-buffer size (`--ringbuf-bytes`) or select offline replay mode (`--replay`).
- **(c) Engineering Rationale:** Initializing all resource pointers (`skel`, `rb`, `out_fp`) to `NULL` at declaration establishes the single-exit `goto cleanup;` pattern.

### Lines 188–222: Output Stream Setup, Signal Installation, Privilege Diagnostics & `/proc` Seeding
```c
188:     if (out_path) {
189:         out_fp = fopen(out_path, "a");
190:         if (!out_fp) {
191:             fprintf(stderr, "[ERROR] fopen '%s': %s\n", out_path, strerror(errno));
192:             return 1;
193:         }
194:         cfg.out = out_fp;
195:     }
196:     setvbuf(cfg.out, NULL, _IOLBF, 0);
197:
198:     struct sigaction sa = { .sa_handler = on_signal };
199:     sigemptyset(&sa.sa_mask);
200:     sigaction(SIGINT, &sa, NULL);
201:     sigaction(SIGTERM, &sa, NULL);
202:
203:     uint64_t caps = read_effective_caps();
204:     bool has_bpf = (caps & (1ULL << MS_CAP_BPF)) != 0;
205:     bool has_perfmon = (caps & (1ULL << MS_CAP_PERFMON)) != 0;
206:     bool has_sys_admin = (caps & (1ULL << MS_CAP_SYS_ADMIN)) != 0;
207:     bool lsm_active = detect_bpf_lsm(lsm_list, sizeof(lsm_list));
208:
209:     fprintf(stderr,
210:             "[INFO] MiniSentinel starting (pid=%d, CapEff=0x%016" PRIx64
211:             " [CAP_BPF=%d CAP_PERFMON=%d CAP_SYS_ADMIN=%d], perf_event_paranoid=%d)\n",
212:             (int)getpid(), caps, has_bpf, has_perfmon, has_sys_admin, read_perf_event_paranoid());
213:
214:     if (!has_bpf || !has_perfmon)
215:         fprintf(stderr, "[WARN] Missing CAP_BPF and/or CAP_PERFMON; load/attach may fail.\n");
216:
217:     libbpf_set_print(libbpf_print_cb);
218:     ms_proc_tree_init(&tree);
219:     fprintf(stderr, "[INFO] Seeded %zu existing processes from /proc\n",
220:             ms_proc_tree_seed_from_proc(&tree));
221:     ms_rules_init(&engine, &tree, &cfg);
```
- **(a) Syntax & Mechanics:**
  - Lines 188–196 open `--output` in append mode (`"a"`), redirect `cfg.out`, and set line buffering (`_IOLBF`) on `cfg.out`.
  - Lines 198–201 install `on_signal` for `SIGINT` and `SIGTERM` with `sa_flags = 0` (`SA_RESTART` disabled) and an empty signal mask. Notice `SIGPIPE` is **not** set to `SIG_IGN` (flagged in Section 6.1).
  - Lines 203–215 read `CapEff`, test bits 39 (`CAP_BPF`), 38 (`CAP_PERFMON`), and 21 (`CAP_SYS_ADMIN`), probe `/sys/kernel/security/lsm` and `perf_event_paranoid`, and log a startup banner to `stderr`.
  - Lines 217–221 install `libbpf_print_cb`, initialize `tree`, scan `/proc` via `ms_proc_tree_seed_from_proc(&tree)`, and initialize `engine` (copying all 11,336 bytes of `cfg` into `engine.cfg`).
- **(b) Runtime State:** Seeding `/proc` at line 220 runs *before* eBPF probe attachment at line 259, creating a startup blind-spot window of ~50–200 ms where newly spawned processes are neither seeded nor traced (flagged in Section 6.2).
- **(c) Engineering Rationale:** Initializing `tree` and `engine` before `minisentinel_bpf__open()` guarantees that every subsequent `goto cleanup;` path can unconditionally invoke `ms_rules_destroy(&engine)` and `ms_proc_tree_destroy(&tree)`.

### Lines 223–275: Skeleton Open, LSM Autoload Gating, Load, `cfg_map` Init, Attach & Ringbuf Setup
```c
223:     skel = minisentinel_bpf__open();
224:     if (!skel) {
225:         fprintf(stderr, "[ERROR] minisentinel_bpf__open: %s\n", strerror(errno));
226:         err = 1;
227:         goto cleanup;
228:     }
229:
230:     /* Disable lsm/file_open autoload unless --enforce, active 'bpf' LSM, and CAP_SYS_ADMIN. */
231:     if (!lsm_active) {
232:         fprintf(stderr,
233:                 "[INFO] 'bpf' LSM is absent from /sys/kernel/security/lsm (%s); "
234:                 "skipping lsm/file_open and running full observability mode (R1-R4).\n",
235:                 lsm_list[0] ? lsm_list : "unreadable");
236:         if (want_enforce)
237:             fprintf(stderr, "[WARN] --enforce ignored: kernel lacks active 'bpf' LSM.\n");
238:     } else if (want_enforce && has_sys_admin) {
239:         lsm_attached = true;
240:         fprintf(stderr, "[INFO] Enabling fail-open lsm/file_open canary enforcement: %s\n",
241:                 MS_LSM_CANARY_PATH);
242:     } else {
243:         fprintf(stderr, "[INFO] Running observability-only mode (lsm/file_open skipped).\n");
244:     }
245:     bpf_program__set_autoload(skel->progs.handle_file_open, lsm_attached);
246:
247:     if ((err = minisentinel_bpf__load(skel)) != 0) {
248:         fprintf(stderr, "[ERROR] minisentinel_bpf__load: %d (%s)\n", err, strerror(-err));
249:         goto cleanup;
250:     }
251:
252:     struct ms_config bpf_cfg = { .enforce_lsm = lsm_attached, .self_tgid = (uint32_t)getpid() };
253:     uint32_t zero = 0;
254:     if ((err = bpf_map_update_elem(bpf_map__fd(skel->maps.cfg_map), &zero, &bpf_cfg, BPF_ANY)) != 0) {
255:         fprintf(stderr, "[ERROR] cfg_map update: %s\n", strerror(errno));
256:         goto cleanup;
257:     }
258:
259:     if ((err = minisentinel_bpf__attach(skel)) != 0) {
260:         fprintf(stderr, "[ERROR] minisentinel_bpf__attach: %d (%s)\n", err, strerror(-err));
261:         goto cleanup;
262:     }
263:
264:     rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_ringbuf_event, &engine, NULL);
265:     if (!rb) {
266:         fprintf(stderr, "[ERROR] ring_buffer__new: %s\n", strerror(errno));
267:         err = 1;
268:         goto cleanup;
269:     }
270:
271:     fprintf(stderr,
272:             "[INFO] MiniSentinel active (probes: tp_btf/sched_process_exec, "
273:             "tp_btf/sched_process_exit, tp_btf/sys_enter%s)\n",
274:             lsm_attached ? ", lsm/file_open" : "");
```
- **(a) Syntax & Mechanics:**
  - Lines 223–228 open the embedded skeleton.
  - Lines 231–245 decide `lsm_attached` (requires all three: `lsm_active && want_enforce && has_sys_admin`) and call `bpf_program__set_autoload(skel->progs.handle_file_open, lsm_attached)` *before* `load()`.
  - Lines 247–250 load maps and programs into the kernel verifier. Because `minisentinel_bpf__load()` returns negative errno (`-EPERM`, `-EINVAL`, `-EACCES`), line 248 passes `-err` to `strerror()`.
  - Lines 252–257 write `{ enforce_lsm, self_tgid }` to `cfg_map[0]` *before* probes attach.
  - Lines 259–262 attach all loaded programs (`libbpf` automatically skips attaching any program whose `autoload` was set to `false`).
  - Lines 264–269 mmap the 1 MiB `events` ring buffer and register `on_ringbuf_event` with `&engine`.
  - Lines 271–274 emit the active-probe banner.
- **(b) Runtime State:**
  - Every failure path between lines 224 and 269 sets non-zero `err` and jumps to `cleanup:`, releasing `rb` (if allocated), `skel` (detaching any partially attached links and closing all map/prog FDs), `engine`, `tree`, and `out_fp` with zero resource leaks.
  - Notice three architectural gaps audited in Section 6: (1) if `lsm_active && want_enforce && !has_sys_admin`, lines 242–244 silently downgrade `--enforce` without warning; (2) `.rodata` `monitor_tgid` is not set before `load()`; (3) `bpf_map__set_max_entries()` is never called to configure ring-buffer size before `load()`.
- **(c) Engineering Rationale:** Populating `cfg_map[0]` strictly before `minisentinel_bpf__attach()` ensures `handle_sys_enter` never runs with `self_tgid == 0`.

### Lines 276–316: Ready-File Signal, Poll Loop, Summary & Cleanup Teardown
```c
276:     if (ready_file) {
277:         FILE *rf = fopen(ready_file, "w");
278:         if (rf) {
279:             fprintf(rf, "%d\n", (int)getpid());
280:             fclose(rf);
281:         }
282:     }
283:
284:     uint64_t deadline_ms = duration_sec ? (monotonic_ms() + (uint64_t)duration_sec * 1000ULL) : 0;
285:     while (!g_stop) {
286:         int rc = ring_buffer__poll(rb, 100);
287:         if (rc < 0 && rc != -EINTR) {
288:             err = rc;
289:             break;
290:         }
291:         if (deadline_ms && monotonic_ms() >= deadline_ms)
292:             break;
293:     }
294:
295:     ring_buffer__consume(rb);
296:
297:     fprintf(stderr,
298:             "[SUMMARY] events=%" PRIu64 " (exec=%" PRIu64 " exit=%" PRIu64
299:             " openat=%" PRIu64 " lsm_deny=%" PRIu64 ") "
300:             "alerts=(R1=%" PRIu64 " R2=%" PRIu64 " R3=%" PRIu64 " R4=%" PRIu64 " LSM=%" PRIu64 ") "
301:             "ringbuf_drops=%" PRIu64 " tracked_procs=%zu\n",
302:             engine.stats.events_total, engine.stats.events_exec, engine.stats.events_exit,
303:             engine.stats.events_openat, engine.stats.events_lsm_deny,
304:             engine.stats.alerts_r1, engine.stats.alerts_r2, engine.stats.alerts_r3,
305:             engine.stats.alerts_r4, engine.stats.alerts_lsm,
306:             read_ringbuf_drops(skel), ms_proc_tree_size(&tree));
307:
308: cleanup:
309:     ring_buffer__free(rb);
310:     minisentinel_bpf__destroy(skel);
311:     ms_rules_destroy(&engine);
312:     ms_proc_tree_destroy(&tree);
313:     if (out_fp)
314:         fclose(out_fp);
315:     return err ? 1 : 0;
316: }
```
- **(a) Syntax & Mechanics:**
  - Lines 276–282 write the daemon's PID into `ready_file` so external test scripts know probes are attached and the ring buffer is mapped.
  - Lines 284–293 compute optional `deadline_ms` and loop calling `ring_buffer__poll(rb, 100)` until `g_stop != 0`, a non-`EINTR` negative error occurs, or `monotonic_ms() >= deadline_ms`.
  - Line 295 performs a single non-blocking `ring_buffer__consume(rb)` pass.
  - Lines 297–306 print total event counts, per-rule alert counts, `read_ringbuf_drops(skel)`, and current `ms_proc_tree_size(&tree)` to `stderr`.
  - Lines 308–315 tear down `rb`, `skel`, `engine`, `tree`, and `out_fp`, returning `1` if `err != 0` or `0` on clean exit.
- **(b) Runtime State:**
  - **Critical shutdown race at lines 295–310:** `minisentinel_bpf__detach(skel)` is **never called** before lines 295 and 306! Probes remain live inside the kernel until line 310 (`minisentinel_bpf__destroy(skel)`), meaning new ringbuf records and new drop increments keep arriving *during and after* the final consume and summary printout, and records written between line 295 and line 309 are discarded silently when `ring_buffer__free(rb)` unmaps the ring buffer (flagged in Section 6.1).
  - Notice `ring_buffer__free(rb)` on line 309 runs *before* `minisentinel_bpf__destroy(skel)` on line 310 — that order is memory-safe in the kernel (because `events` map refcount stays `>= 1` while BPF programs reference it, and `bpf_ringbuf_reserve()` operates on kernel-side virtual pages, not userspace's `mmap`), **but** it destroys the userspace consumer before producers are silenced, making exact drain impossible.
- **(c) Engineering Rationale:** Using a 100 ms `epoll_wait` timeout bounds `--duration` latency without busy-polling CPU cores, while checking `rc != -EINTR` distinguishes clean signal wakeups from genuine `epoll`/`ringbuf` errors.

---

## 5. Concrete Execution Trace & Decoded Expected Output

### Trace: Stock Ubuntu 24.04 Launch -> Live Poll -> `SIGTERM` Shutdown Race

Invoke: `sudo ./build/minisentinel --json --output /tmp/minisentinel_test/alerts.jsonl --ready-file /tmp/minisentinel_test/ready --duration 10`

1. **Initialization (Lines 168–221):**
   - `ms_rule_config_default(&cfg)` populates defaults; `getopt_long()` sets `cfg.json_output = true`, `out_path`, `ready_file`, `duration_sec = 10`.
   - `fopen("/tmp/minisentinel_test/alerts.jsonl", "a")` returns FD `3`; `setvbuf(out_fp, NULL, _IOLBF, 0)`.
   - `sigaction(SIGINT/SIGTERM)` installs `on_signal` with `sa_flags = 0`.
   - `read_effective_caps()` reads `CapEff: 000001ffffffffff` (`has_bpf = 1, has_perfmon = 1, has_sys_admin = 1`).
   - `detect_bpf_lsm()` reads `"lockdown,capability,landlock,yama,apparmor"`, returns `false`.
   - `ms_proc_tree_seed_from_proc(&tree)` scans `/proc`, seeding e.g. `184` processes (`~22 KiB`).
2. **Skeleton & Ringbuf Setup (Lines 223–282):**
   - `minisentinel_bpf__open()` parses embedded `minisentinel.bpf.o`; `bpf_program__set_autoload(handle_file_open, false)` disables `lsm/file_open`.
   - `minisentinel_bpf__load(skel)` creates 4 maps (`events`, `drop_cnt`, `cfg_map`, `path_scratch` — note `path_scratch` is still created even though `handle_file_open` is disabled!) and loads 3 `tp_btf` programs.
   - `bpf_map_update_elem(cfg_map, 0, { 0, pid })` installs `self_tgid`.
   - `minisentinel_bpf__attach(skel)` opens 3 raw tracepoint link FDs (`sched_process_exec`, `sched_process_exit`, `sys_enter`).
   - `ring_buffer__new()` opens `epoll_fd` and `mmap`s `events` (`4 KiB` cons + `4 KiB` prod + `2 MiB` double-mapped data).
   - Writes `"<pid>\n"` to `/tmp/minisentinel_test/ready`.
3. **Signal Wakeup & Shutdown Race Window (Lines 285–315):**
   - At $t = 3.200\text{ s}$, harness sends `SIGTERM`.
   - Kernel interrupts `epoll_wait()` inside `ring_buffer__poll(rb, 100)`: `on_signal(15)` sets `g_stop = 1`; `ring_buffer__poll()` returns `-EINTR` (`-4`).
   - Line 287 sees `rc == -EINTR` (not treated as error), loops to line 285, sees `!g_stop == false`, breaks cleanly.
   - **Line 295 (`ring_buffer__consume(rb)`):** Drains `events_total = 412`. Meanwhile, CPU 2 is STILL running `handle_sys_enter` (link still attached!) and reserves event `#413` at $t = 3.2004\text{ s}$.
   - **Line 306 (`read_ringbuf_drops(skel)`):** Reads `drop_cnt` (`0`) while CPU 3 reserves event `#414`.
   - **Line 309 (`ring_buffer__free(rb)`):** Unmaps `events` — **events `#413` and `#414` are permanently lost uncounted** (neither in `events_total` nor in `ringbuf_drops`!).
   - **Line 310 (`minisentinel_bpf__destroy(skel)`):** Only *now* detaches the 3 `tp_btf` links and closes all BPF FDs.

---

## 6. Adversarial Self-Audit (4-Point PR Review Rubric — DO NOT RATIONALIZE BUGS)

### 6.1 Signals, `EINTR`, Shutdown Sequence & Loss-Accounting Audit

- **`[BUG FOUND at lines 295–315]` (Inverted Shutdown Order: Drains Ringbuf & Reads Drops While BPF Links Are Still Attached — Violates Locked Teardown & Conservation Invariants):**
  ```c
  295:     ring_buffer__consume(rb);
  296:
  297:     fprintf(stderr,
  ...
  306:             read_ringbuf_drops(skel), ms_proc_tree_size(&tree));
  307:
  308: cleanup:
  309:     ring_buffer__free(rb);
  310:     minisentinel_bpf__destroy(skel);
  311:     ms_rules_destroy(&engine);
  312:     ms_proc_tree_destroy(&tree);
  313:     if (out_fp)
  314:         fclose(out_fp);
  ```
  The locked shutdown sequence requires: **(1) detach BPF links (`minisentinel_bpf__detach(skel)`) → (2) drain in-flight ringbuf records (`while (ring_buffer__consume(rb) > 0) {}`) → (3) read final per-CPU `cpu_seq` & `drops` maps → (4) verify $\sum_c S_c == \sum_c R_c + \sum_c D_c$ and report interior sequence gaps vs. trailing loss → (5) flush & close JSONL FDs with checked return values → (6) free ringbuf, process tree, rules, and BPF skeleton**.
  `src/main.c` violates nearly every step:
  1. Never calls `minisentinel_bpf__detach(skel)` before draining, so probes remain live on all CPUs through lines 295–309.
  2. Calls `ring_buffer__consume(rb)` only once and discards its return value instead of draining in a loop after detachment (`bpf_link__destroy()` triggers `synchronize_rcu_tasks_trace()`, ensuring all in-flight `tp_btf` reservations have committed before the post-detach drain runs).
  3. Reads `drop_cnt` on line 306 while `drop_cnt` is still mutating, then unmaps the ring buffer on line 309, silently dropping any events reserved between line 295 and line 310.
  4. Performs zero per-CPU `cpu_seq` map read, zero $\sum_c S_c == \sum_c R_c + \sum_c D_c$ verification, and zero interior-gap vs. trailing-loss diagnostics.
  5. Closes `out_fp` on line 314 without checking `fclose(out_fp) == 0` (losing delayed `ENOSPC`/`EIO` flush errors), and never calls or checks `fflush(stdout)` when writing to `stdout`.

- **`[BUG FOUND at lines 198–202]` (Missing `SIGPIPE` Handling (`SIG_IGN`) & Unchecked `sigaction()` Calls):**
  ```c
  198:     struct sigaction sa = { .sa_handler = on_signal };
  199:     sigemptyset(&sa.sa_mask);
  200:     sigaction(SIGINT, &sa, NULL);
  201:     sigaction(SIGTERM, &sa, NULL);
  ```
  While `SIGINT` and `SIGTERM` properly use `sigaction()` (with `SA_RESTART` clear) and `volatile sig_atomic_t g_stop`, `SIGPIPE` is left at `SIG_DFL`. If stdout is piped to a reader that exits early (`minisentinel --json | head -n 5`), `emit_alert()`'s `fprintf()`/`fflush()` kills the daemon immediately with `SIGPIPE` (`exit 141`), bypassing `cleanup:` and skipping graceful summary reporting and explicit userspace teardown. Adding `signal(SIGPIPE, SIG_IGN)` (or `sigaction(SIGPIPE, ...)`) plus checking `sigaction()` return values fixes this cleanly.

- **`[BUG FOUND at lines 175–182]` (Unchecked `strtoul()` CLI Parsing & Discarded Policy List Insertion Failures):**
  ```c
  175:         case 's': ms_rule_config_add_service(&cfg, optarg); break;
  176:         case 'a': ms_rule_config_add_allow_parent(&cfg, optarg); break;
  177:         case 'p': ms_rule_config_add_sensitive_prefix(&cfg, optarg); break;
  178:         case 'n': cfg.rate_limit_n = (uint32_t)strtoul(optarg, NULL, 10); break;
  179:         case 'w': cfg.rate_window_sec = (uint32_t)strtoul(optarg, NULL, 10); break;
  181:         case 'd': duration_sec = (unsigned int)strtoul(optarg, NULL, 10); break;
  ```
  Passing `endptr = NULL` to `strtoul()` without validating `*end == '\0'`, negative signs, `errno == ERANGE`, or `> UINT32_MAX` causes `--rate-limit foo` or `--window-sec 4294967296` to silently evaluate to `0` (disabling R3!) and `--duration -1` to wrap to `4,294,967,295` seconds. Ignoring the `bool` return of `ms_rule_config_add_*()` silently drops entries once `MS_MAX_LIST_ITEMS` (`64`) is reached or an empty argument is supplied.

### 6.2 `libbpf` Skeleton, Map Lifecycle & Initialization-Order Audit

- **`[BUG FOUND at lines 223–257]` (Mutable `cfg_map` Update Post-Load Instead of Pre-Load `.rodata` `monitor_tgid`, Plus Missing Pre-Load `bpf_map__set_max_entries()` Ring-Buffer Sizing):**
  ```c
  247:     if ((err = minisentinel_bpf__load(skel)) != 0) {
  ...
  252:     struct ms_config bpf_cfg = { .enforce_lsm = lsm_attached, .self_tgid = (uint32_t)getpid() };
  253:     uint32_t zero = 0;
  254:     if ((err = bpf_map_update_elem(bpf_map__fd(skel->maps.cfg_map), &zero, &bpf_cfg, BPF_ANY)) != 0) {
  ```
  1. **No `.rodata` `monitor_tgid` before `load()`:** Updating `cfg_map[0]` after `load()` forces every `sys_enter` invocation across all CPUs to execute a runtime `bpf_map_lookup_elem()` call instead of letting the eBPF verifier constant-fold a read-only `skel->rodata->monitor_tgid` immediate set before `minisentinel_bpf__load(skel)`.
  2. **No `bpf_map__set_max_entries()` ring-buffer sizing before `load()`:** `main.c` provides no CLI option to resize `skel->maps.events` and never validates power-of-two, `sysconf(_SC_PAGESIZE)`-multiple bounds before calling `bpf_map__set_max_entries(skel->maps.events, sz)` prior to `load()`.
  3. **Partial-init error cleanup — PASS:** All 5 error branches (`L227`, `L249`, `L256`, `L261`, `L268`) cleanly unwind `rb`, `skel`, `engine`, `tree`, and `out_fp` via `cleanup:` with zero FD or heap leaks.

- **`[BUG FOUND at lines 218–269]` (Startup Blind-Spot Race: `/proc` Seeding Runs Before BPF Open/Load/Attach):**
  `ms_proc_tree_seed_from_proc(&tree)` executes at line 220 before `minisentinel_bpf__open()` (L223), `minisentinel_bpf__load()` (L247), and `minisentinel_bpf__attach()` (L259). Any process created during the 50–200 ms verification and attachment window is missed by both `/proc` bootstrap and eBPF events. Once `proc_tree` normalizes `(tgid, start_tick)` using field 22 + `CLK_TCK`, seeding *after* `attach()` closes this gap idempotently.

- **`[BUG FOUND at lines 92–112]` (`read_ringbuf_drops()` Lacks `NULL` Guard & Silently Masks Kernel/OOM Errors as Zero Drops):**
  Line 95 dereferences `skel->maps.drop_cnt` without checking `if (!skel)`, and lines 99–109 return `0` if `calloc()` or `bpf_map_lookup_elem()` fails—silently reporting `ringbuf_drops=0` instead of flagging a telemetry read error.

- **`[BUG FOUND at lines 231–245]` (Silent `--enforce` Downgrade When `bpf` LSM Is Active Without `CAP_SYS_ADMIN`):**
  When `lsm_active == true`, `want_enforce == true`, and `has_sys_admin == false`, control falls into the generic `else` branch (line 242) and prints `[INFO] Running observability-only mode` without emitting a `[WARN]` or error notifying the operator that `--enforce` was ignored due to missing `CAP_SYS_ADMIN`.

### 6.3 Logging, Deterministic Replay & Self-Exclusion Audit

- **`[BUG FOUND at lines 114–119, 170–196, 276–282, 313–314]` (Silent Undersized Record Drop, Unchecked I/O Returns, Non-Atomic `ready_file`, & Missing Event-Log Persistence / Rotation / Replay):**
  1. **Consumption-order dispatch — PASS, but silent truncation drop (L114–119):** `on_ringbuf_event()` processes records strictly in ring-buffer consumption order without timestamp re-sorting, but silently drops any record with `data_sz < sizeof(struct ms_event)` with no counter or warning.
  2. **Non-atomic `ready_file` & unchecked I/O (L196, L276–282, L313–314):** `fopen(ready_file, "w")` exposes a half-written/0-byte file to polling scripts (instead of writing `<ready_file>.tmp` + `rename()`) and ignores `fopen`/`fprintf`/`fclose` failures. Likewise, `setvbuf()` (L196) and `fclose(out_fp)` (L314) discard return values, masking write errors (`ENOSPC`/`EPIPE`).
  3. **No JSONL rotation or raw-event replay CLI:** `main.c` appends alerts indefinitely to `--output` with no size-based rotation or `SIGHUP` log-reopen handler, and exposes no `--replay <jsonl>` mode to deterministically replay recorded streams through `ms_rules_handle_event()`.
  4. **Self-exclusion coverage:** `self_tgid = (uint32_t)getpid()` protects `handle_sys_enter` (`openat`/`openat2`) and `handle_file_open` from observing `minisentinel`'s own file opens (such as `ready_file` at L277), preventing alert feedback loops—though `sched_process_exec`/`sched_process_exit` in `bpf/minisentinel.bpf.c` do not check `self_tgid`.

### 6.4 Memory-Safety & Resource Lifecycle Hygiene Audit

- **Stack Frame Footprint:** `main()` places both `struct ms_rule_config cfg` (`11,336 B`) and `struct ms_rule_engine engine` (`11,432 B`) simultaneously on its stack frame (`~23.6 KiB` total). Safe on Linux's default `8 MiB` main stack, though initializing `engine.cfg` directly would halve stack consumption.
- **Map Creation Waste When LSM Disabled:** Calling `bpf_program__set_autoload(skel->progs.handle_file_open, false)` stops `handle_file_open` from loading, yet `skel->maps.path_scratch` (`256 B` per CPU) is still created in the kernel by `minisentinel_bpf__load()` because `bpf_map__set_autocreate(skel->maps.path_scratch, false)` is never called!

---

## 7. Failure Modes, Runtime Landmines & Security Limits

1. **Silent Telemetry Loss During Graceful Shutdown:** Because `ring_buffer__consume(rb)` and `read_ringbuf_drops(skel)` execute *before* `minisentinel_bpf__detach(skel)`, any process executions or sensitive `openat` calls occurring in the microseconds between line 295 and line 310 vanish with neither an alert nor an increment in `ringbuf_drops`.
2. **Broken-Pipe Termination (`SIGPIPE`) Leaves Unclean Exit:** Running `sudo ./build/minisentinel --json | jq ...` where the downstream pipeline terminates causes `SIGPIPE` to abort `main()` immediately on the next `fprintf()`/`fflush()`, bypassing `[SUMMARY]` output and explicit userspace cleanup (note: the kernel still auto-destroys closed `bpf_link` FDs on process exit, preventing permanent kernel hook leaks, but ASan/LSan leak checks and final log flushes are aborted).
3. **Unchecked Disk-Full (`ENOSPC`) Alert Loss:** When `--output /var/log/minisentinel.jsonl` fills the partition, `emit_alert()`'s `fprintf()`/`fflush()` and `main()`'s `fclose(out_fp)` all ignore errors; the daemon keeps running and exits `0` while silently losing every alert.
4. **Silent Policy Weakening via Malformed CLI Flags:** A typo in a systemd unit file (`--rate-limit 2O` with letter `O` instead of zero `0`, or `--window-sec five`) parses as `2` or `0` via unchecked `strtoul(optarg, NULL, 10)`, silently lowering the threshold or disabling R3 entirely.
5. **Non-Atomic `ready_file` Race in Automation:** A test script polling `while [ ! -f "$READY" ]; do sleep 0.05; done; PID=$(cat "$READY")` can observe `/tmp/minisentinel_test/ready` immediately after `openat(..., O_CREAT|O_WRONLY|O_TRUNC)` and before `fprintf()`/`fclose()` flushes the PID bytes, reading an empty `PID=""`.

---

## 8. Primary Sources & References

- **Books:**
  - Michael Kerrisk, *The Linux Programming Interface* (No Starch Press, 2010), Chapter 20 ("Signals: Fundamental Concepts"), Chapter 21 ("Signals: Signal Handlers" — async-signal-safe functions, `SA_RESTART`, `volatile sig_atomic_t`), and Chapter 39 ("Capabilities").
  - Liz Rice, *Learning eBPF* (O'Reilly, 2023), Chapter 5 ("CO-RE, BTF, and Libbpf" — skeleton lifecycle, `.rodata` globals, and `bpf_map__set_max_entries()`).
- **Man Pages:**
  - `sigaction(2)`, `signal-safety(7)`, and `capabilities(7)` manual pages.
  - `getopt_long(3)`, `strtoul(3)`, `setvbuf(3)`, and `clock_gettime(2)` manual pages.
  - `libbpf` API headers on Ubuntu 24.04: `/usr/include/bpf/libbpf.h` (`ring_buffer__new`, `ring_buffer__poll`, `ring_buffer__consume`, `ring_buffer__free`, `bpf_map__set_max_entries`, `bpf_program__set_autoload`, `libbpf_num_possible_cpus`) and `/usr/include/bpf/bpf.h` (`bpf_map_lookup_elem`, `bpf_map_update_elem`).
- **Linux `v6.8` Kernel Source (Elixir Bootlin):**
  - `kernel/bpf/syscall.c`, functions `bpf_link_release()`, `bpf_raw_tp_link_release()`, and `bpf_prog_load()` (FD-backed link detachment and `CAP_BPF`/`CAP_PERFMON`/`CAP_SYS_ADMIN` checks).
  - `kernel/bpf/arraymap.c`, function `bpf_percpu_array_copy()` (`num_possible_cpus()` + 8-byte element stride contract).
  - `security/security.c`, function `lsm_read()` (exporting `/sys/kernel/security/lsm`).
  - `fs/proc/array.c`, function `task_cap()` (formatting `CapEff:` in `/proc/<pid>/status`).

---

## 9. Primary-Source VM Cross-Verification Commands

### Command 1: Inspect Generated `struct minisentinel_bpf` Layout and Embedded Skeleton Symbols
```bash
gdb -batch \
  -ex "ptype /o struct minisentinel_bpf" \
  -ex "ptype /o struct option" \
  build/minisentinel
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
/* offset      |    size */  type = struct minisentinel_bpf {
/*      0      |       8 */    struct bpf_object_skeleton *skeleton;
/*      8      |       8 */    struct bpf_object *obj;
/*     16      |      40 */    struct {
/*     16      |       8 */        struct bpf_map *events;
/*     24      |       8 */        struct bpf_map *drop_cnt;
/*     32      |       8 */        struct bpf_map *cfg_map;
/*     40      |       8 */        struct bpf_map *path_scratch;
/*     48      |       8 */        struct bpf_map *rodata_str1_1;

                                   /* total size (bytes):   40 */
                               } maps;
/*     56      |      32 */    struct {
/*     56      |       8 */        struct bpf_program *handle_sched_process_exec;
/*     64      |       8 */        struct bpf_program *handle_sched_process_exit;
/*     72      |       8 */        struct bpf_program *handle_sys_enter;
/*     80      |       8 */        struct bpf_program *handle_file_open;

                                   /* total size (bytes):   32 */
                               } progs;
/*     88      |      32 */    struct {
/*     88      |       8 */        struct bpf_link *handle_sched_process_exec;
/*     96      |       8 */        struct bpf_link *handle_sched_process_exit;
/*    104      |       8 */        struct bpf_link *handle_sys_enter;
/*    112      |       8 */        struct bpf_link *handle_file_open;

                                   /* total size (bytes):   32 */
                               } links;

                               /* total size (bytes):  120 */
                             }
```

### Command 2: Verify Capability Bits, Active LSM List & `perf_event_paranoid` Under `sudo`
```bash
cat /sys/kernel/security/lsm
cat /proc/sys/kernel/perf_event_paranoid
sudo ./build/minisentinel --quiet --duration 2
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
lockdown,capability,landlock,yama,apparmor
4
[INFO] MiniSentinel starting (pid=5120, CapEff=0x000001ffffffffff [CAP_BPF=1 CAP_PERFMON=1 CAP_SYS_ADMIN=1], perf_event_paranoid=4)
[INFO] Seeded 184 existing processes from /proc
[INFO] 'bpf' LSM is absent from /sys/kernel/security/lsm (lockdown,capability,landlock,yama,apparmor); skipping lsm/file_open and running full observability mode (R1-R4).
[INFO] MiniSentinel active (probes: tp_btf/sched_process_exec, tp_btf/sched_process_exit, tp_btf/sys_enter)
[SUMMARY] events=... (exec=... exit=... openat=... lsm_deny=0) alerts=(R1=0 R2=0 R3=0 R4=0 LSM=0) ringbuf_drops=0 tracked_procs=...
```

### Command 3: Verify Clean BPF Link Detachment & Zero Residual FDs After `SIGTERM`
```bash
sudo ./build/minisentinel --quiet --duration 30 --ready-file /tmp/ms_ready &
sleep 1
MS_PID=$(cat /tmp/ms_ready)
sudo ls -l /proc/"$MS_PID"/fd
sudo bpftool link list | grep -A 2 "raw_tracepoint"
sudo kill -TERM "$MS_PID"
wait
sudo bpftool link list | grep -A 2 "raw_tracepoint" || echo "All BPF links detached cleanly"
rm -f /tmp/ms_ready
```
#### Expected Output (Verify on Ubuntu 6.8 VM)
```text
total 0
lrwx------ 1 root root 64 ... 3 -> anon_inode:bpf-map
lrwx------ 1 root root 64 ... 4 -> anon_inode:bpf-map
lrwx------ 1 root root 64 ... 5 -> anon_inode:bpf-map
lrwx------ 1 root root 64 ... 6 -> anon_inode:bpf-map
lrwx------ 1 root root 64 ... 7 -> anon_inode:bpf-prog
lrwx------ 1 root root 64 ... 8 -> anon_inode:bpf-prog
lrwx------ 1 root root 64 ... 9 -> anon_inode:bpf-prog
lrwx------ 1 root root 64 ... 10 -> anon_inode:bpf-link
lrwx------ 1 root root 64 ... 11 -> anon_inode:bpf-link
lrwx------ 1 root root 64 ... 12 -> anon_inode:bpf-link
lrwx------ 1 root root 64 ... 13 -> anon_inode:[eventpoll]
All BPF links detached cleanly
```

---

## 10. 4 Veteran Kernel-Engineer Research Questions (Hard Only — NO Answers, NO Hints)

1. **[Linux `v6.8` Kernel Source Trace]:** Trace `bpf_link__destroy()` (`close(link_fd)`) for a `tp_btf` raw tracepoint link in `kernel/bpf/syscall.c:bpf_raw_tp_link_release()` -> `bpf_probe_unregister()` -> `tracepoint_probe_unregister()` -> `tracepoint_synchronize_unregister()`: does `close(link_fd)` synchronously execute `synchronize_rcu_tasks_trace()` *before* returning to userspace, or can a CPU still be mid-execution inside `handle_sys_enter` (holding an uncommitted `BPF_RINGBUF_BUSY_BIT` slot) immediately after `minisentinel_bpf__detach(skel)` returns?
2. **[ABI / Memory-Layout / Compiler & Allocator Trap]:** Suppose `bpf/minisentinel.bpf.c` replaces `cfg_map` with `const volatile __u32 monitor_tgid = 0;` so `main.c` writes `skel->rodata->monitor_tgid = (uint32_t)getpid();` between `open()` and `load()`. Explain at the ELF, `libbpf`, and kernel verifier (`kernel/bpf/verifier.c:check_map_access()` + `BPF_MAP_FREEZE`) level why `volatile` is strictly required in the BPF C declaration, how `libbpf` freezes the `.rodata` internal array map before `BPF_PROG_LOAD`, and what happens to verifier branch pruning and dead-code elimination when `monitor_tgid` is read from a frozen `.rodata` map versus a mutable `BPF_MAP_TYPE_ARRAY`.
3. **[Concurrency / Preemption / Loss-Accounting Edge Case]:** Suppose `main.c` is fixed to follow the locked shutdown order (`detach -> drain -> read final cpu_seq & drop_cnt -> verify sum(S_c) == sum(R_c) + sum(D_c)`), and CPU 0 increments its per-CPU `cpu_seq` (`S_0`) atomically *before* calling `bpf_ringbuf_reserve()`. If CPU 0 executes `handle_sys_enter`, reserves a slot (`S_0` incremented), hits `bpf_probe_read_user_str() <= 0`, and calls `bpf_ringbuf_discard(e, 0)` instead of `bpf_ringbuf_submit(e, 0)`, what happens to the conservation identity $\sum_c S_c == \sum_c R_c + \sum_c D_c$ and interior gap detection unless discards are explicitly accounted for?
4. **[Adversarial Evasion / Bypass Mechanic]:** Suppose an unprivileged local user discovers that `minisentinel` is launched with `--output /tmp/minisentinel_test/alerts.jsonl --ready-file /tmp/minisentinel_test/ready` where `/tmp/minisentinel_test` is world-writable or sticky-bit-free, or runs `minisentinel` while piping alerts to a slow consumer. Analyze two distinct local attacks targeting `src/main.c` specifically: (a) a symlink/FIFO race against `fopen(out_path, "a")` (L189) or `fopen(ready_file, "w")` (L277) under Ubuntu's `fs.protected_symlinks` and `fs.protected_fifos` sysctls, and (b) stalling the single-threaded `ring_buffer__poll()` loop via blocking `fprintf()`/`fflush()` on a full pipe buffer (`64 KiB`) to force silent ring-buffer drops (`drop_cnt > 0`) while executing an exploit payload.

---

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

---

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
