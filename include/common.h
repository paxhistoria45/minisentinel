#ifndef MINISENTINEL_COMMON_H
#define MINISENTINEL_COMMON_H

/*
 * Shared kernel/userspace ABI. Fields are ordered by descending alignment with
 * explicit padding so clang (-target bpf) and gcc produce identical layouts.
 * Composite uthash keys (struct ms_proc_key) must be memset-zeroed before use.
 */

#ifdef __BPF__
typedef __u64 ms_u64;
typedef __u32 ms_u32;
typedef __s32 ms_s32;
typedef __u8  ms_u8;
#else
#include <stddef.h>
#include <stdint.h>
typedef uint64_t ms_u64;
typedef uint32_t ms_u32;
typedef int32_t  ms_s32;
typedef uint8_t  ms_u8;
#endif

#define MS_OFFSETOF(type, member) __builtin_offsetof(type, member)

#define MS_COMM_LEN        16
#define MS_PATH_LEN        256
#define MS_RINGBUF_SIZE    (1U << 20)
#define MS_NR_OPENAT       257
#define MS_NR_OPENAT2      437
#define MS_LSM_CANARY_PATH "/tmp/minisentinel_test/lsm_blocked_file"
#define MS_LSM_CANARY_LEN  39

enum ms_event_type {
    MS_EVENT_EXEC     = 1,
    MS_EVENT_EXIT     = 2,
    MS_EVENT_OPENAT   = 3,
    MS_EVENT_LSM_DENY = 4,
};

struct ms_event {
    ms_u64 ts_ns;
    ms_u64 start_tick;
    ms_u64 parent_start_tick;
    ms_u64 open_arg4; /* openat: mode; openat2: open_how size (x86_64 r10) */
    ms_u32 tgid;
    ms_u32 tid;
    ms_u32 ppid;
    ms_u32 uid;
    ms_u32 gid;
    ms_u32 syscall_nr;
    ms_s32 open_dfd;
    ms_s32 open_flags;
    ms_u8  type;
    ms_u8  _pad[7];
    char   comm[MS_COMM_LEN];
    char   parent_comm[MS_COMM_LEN];
    char   path[MS_PATH_LEN];
};

_Static_assert(sizeof(struct ms_event) == 360, "ms_event size");
_Static_assert(MS_OFFSETOF(struct ms_event, ts_ns) == 0, "ts_ns");
_Static_assert(MS_OFFSETOF(struct ms_event, start_tick) == 8, "start_tick");
_Static_assert(MS_OFFSETOF(struct ms_event, parent_start_tick) == 16, "parent_start_tick");
_Static_assert(MS_OFFSETOF(struct ms_event, open_arg4) == 24, "open_arg4");
_Static_assert(MS_OFFSETOF(struct ms_event, tgid) == 32, "tgid");
_Static_assert(MS_OFFSETOF(struct ms_event, tid) == 36, "tid");
_Static_assert(MS_OFFSETOF(struct ms_event, ppid) == 40, "ppid");
_Static_assert(MS_OFFSETOF(struct ms_event, uid) == 44, "uid");
_Static_assert(MS_OFFSETOF(struct ms_event, gid) == 48, "gid");
_Static_assert(MS_OFFSETOF(struct ms_event, syscall_nr) == 52, "syscall_nr");
_Static_assert(MS_OFFSETOF(struct ms_event, open_dfd) == 56, "open_dfd");
_Static_assert(MS_OFFSETOF(struct ms_event, open_flags) == 60, "open_flags");
_Static_assert(MS_OFFSETOF(struct ms_event, type) == 64, "type");
_Static_assert(MS_OFFSETOF(struct ms_event, _pad) == 65, "_pad");
_Static_assert(MS_OFFSETOF(struct ms_event, comm) == 72, "comm");
_Static_assert(MS_OFFSETOF(struct ms_event, parent_comm) == 88, "parent_comm");
_Static_assert(MS_OFFSETOF(struct ms_event, path) == 104, "path");

struct ms_config {
    ms_u32 enforce_lsm;
    ms_u32 self_tgid;
};

_Static_assert(sizeof(struct ms_config) == 8, "ms_config size");
_Static_assert(MS_OFFSETOF(struct ms_config, enforce_lsm) == 0, "enforce_lsm");
_Static_assert(MS_OFFSETOF(struct ms_config, self_tgid) == 4, "self_tgid");

struct ms_proc_key {
    ms_u64 start_tick;
    ms_u32 tgid;
    ms_u32 _pad;
};

_Static_assert(sizeof(struct ms_proc_key) == 16, "ms_proc_key size");
_Static_assert(MS_OFFSETOF(struct ms_proc_key, start_tick) == 0, "key.start_tick");
_Static_assert(MS_OFFSETOF(struct ms_proc_key, tgid) == 8, "key.tgid");
_Static_assert(MS_OFFSETOF(struct ms_proc_key, _pad) == 12, "key._pad");

#endif /* MINISENTINEL_COMMON_H */
