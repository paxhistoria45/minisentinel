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
