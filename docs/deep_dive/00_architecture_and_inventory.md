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
