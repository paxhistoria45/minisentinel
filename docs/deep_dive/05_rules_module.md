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
