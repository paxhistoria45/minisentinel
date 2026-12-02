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
