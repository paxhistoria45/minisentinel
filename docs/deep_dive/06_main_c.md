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
