CC       ?= gcc
CLANG    ?= clang
BPFTOOL  ?= bpftool

BUILD_DIR := build
VMLINUX_H := bpf/vmlinux.h
BPF_SRC   := bpf/minisentinel.bpf.c
BPF_OBJ   := $(BUILD_DIR)/minisentinel.bpf.o
BPF_SKEL  := $(BUILD_DIR)/minisentinel.skel.h

CORE_SRCS   := src/proc_tree.c src/rules.c
DAEMON_SRCS := src/main.c $(CORE_SRCS)
REPLAY_SRCS := tests/test_replay.c $(CORE_SRCS)
HEADERS     := include/common.h src/proc_tree.h src/rules.h

TARGET_DAEMON   := $(BUILD_DIR)/minisentinel
TARGET_ASAN     := $(BUILD_DIR)/minisentinel-asan
TARGET_VALGRIND := $(BUILD_DIR)/test_replay

LIBBPF_LIBS   := -lbpf -lelf -lz
WARN_FLAGS    := -Wall -Wextra -Werror
COMMON_CFLAGS := -std=gnu11 -O2 -g $(WARN_FLAGS) -Iinclude -Isrc -I$(BUILD_DIR)
ASAN_CFLAGS   := -std=gnu11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined $(WARN_FLAGS) -Iinclude -Isrc -I$(BUILD_DIR)
BPF_CFLAGS    := -target bpf -O2 -g -D__TARGET_ARCH_x86 $(WARN_FLAGS) -Iinclude -Ibpf
VALGRIND_ARGS := --leak-check=full --show-leak-kinds=all --track-origins=yes --track-fds=yes --error-exitcode=1

.PHONY: all vmlinux asan valgrind-harness test-unit test-valgrind test-live bench clean

all: $(TARGET_DAEMON) $(TARGET_ASAN) $(TARGET_VALGRIND)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

vmlinux: $(VMLINUX_H)
$(VMLINUX_H):
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

$(BPF_OBJ): $(BPF_SRC) include/common.h $(VMLINUX_H) | $(BUILD_DIR)
	$(CLANG) $(BPF_CFLAGS) -c $(BPF_SRC) -o $@

$(BPF_SKEL): $(BPF_OBJ) | $(BUILD_DIR)
	$(BPFTOOL) gen skeleton $< > $@

$(TARGET_DAEMON): $(DAEMON_SRCS) $(HEADERS) $(BPF_SKEL) | $(BUILD_DIR)
	$(CC) $(COMMON_CFLAGS) $(DAEMON_SRCS) -o $@ $(LIBBPF_LIBS)

asan: $(TARGET_ASAN)
$(TARGET_ASAN): $(DAEMON_SRCS) $(HEADERS) $(BPF_SKEL) | $(BUILD_DIR)
	$(CC) $(ASAN_CFLAGS) $(DAEMON_SRCS) -o $@ -fsanitize=address,undefined $(LIBBPF_LIBS)

valgrind-harness: $(TARGET_VALGRIND)
$(TARGET_VALGRIND): $(REPLAY_SRCS) $(HEADERS) | $(BUILD_DIR)
	$(CC) -std=gnu11 -O0 -g $(WARN_FLAGS) -Iinclude -Isrc $(REPLAY_SRCS) -o $@

test-unit: $(TARGET_VALGRIND)
	./$(TARGET_VALGRIND)

test-valgrind: $(TARGET_VALGRIND)
	valgrind $(VALGRIND_ARGS) ./$(TARGET_VALGRIND)

test-live: $(TARGET_ASAN)
	sudo bash tests/run_live_tests.sh ./$(TARGET_ASAN)

bench: $(TARGET_DAEMON)
	sudo bash bench/run_cp6_bench.sh ./$(TARGET_DAEMON)

clean:
	rm -rf $(BUILD_DIR)
