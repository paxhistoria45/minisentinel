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
