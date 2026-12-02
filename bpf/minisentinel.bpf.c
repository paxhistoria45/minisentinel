// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MS_EACCES 13

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, MS_RINGBUF_SIZE);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_cnt SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ms_config);
} cfg_map SEC(".maps");

/* Per-CPU buffer for bpf_d_path() so 256 B paths never sit on the 512 B BPF stack. */
struct path_scratch_buf {
    char buf[MS_PATH_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_scratch_buf);
} path_scratch SEC(".maps");

static __always_inline struct ms_event *reserve_event(__u8 type, struct task_struct *task)
{
    struct ms_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    struct task_struct *parent;
    __u64 uid_gid;
    __u32 zero = 0;

    if (!e) {
        __u64 *cnt = bpf_map_lookup_elem(&drop_cnt, &zero);
        if (cnt)
            __sync_fetch_and_add(cnt, 1);
        return NULL;
    }

    __builtin_memset(e, 0, MS_OFFSETOF(struct ms_event, path));
    e->ts_ns = bpf_ktime_get_ns();
    e->type = type;
    e->path[0] = '\0';

    uid_gid = bpf_get_current_uid_gid();
    e->tgid = BPF_CORE_READ(task, tgid);
    e->tid = BPF_CORE_READ(task, pid);
    e->uid = (__u32)uid_gid;
    e->gid = (__u32)(uid_gid >> 32);
    e->start_tick = BPF_CORE_READ(task, start_boottime);
    BPF_CORE_READ_STR_INTO(&e->comm, task, comm);

    parent = BPF_CORE_READ(task, real_parent);
    if (parent) {
        e->ppid = BPF_CORE_READ(parent, tgid);
        e->parent_start_tick = BPF_CORE_READ(parent, start_boottime);
        BPF_CORE_READ_STR_INTO(&e->parent_comm, parent, comm);
    }
    return e;
}

/* tp_btf attaches without perf_event_open(), working under perf_event_paranoid=4. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid,
             struct linux_binprm *bprm)
{
    struct ms_event *e;
    const char *filename;

    (void)ctx;
    (void)old_pid;

    e = reserve_event(MS_EVENT_EXEC, p);
    if (!e)
        return 0;

    filename = BPF_CORE_READ(bprm, filename);
    if (filename && bpf_probe_read_kernel_str(e->path, sizeof(e->path), filename) < 0)
        e->path[0] = '\0';

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_process_exit, struct task_struct *p)
{
    struct ms_event *e;

    (void)ctx;

    /* Ignore worker thread exits; only reap when thread-group leader exits. */
    if (BPF_CORE_READ(p, tgid) != BPF_CORE_READ(p, pid))
        return 0;

    e = reserve_event(MS_EVENT_EXIT, p);
    if (e)
        bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Pre-DAC openat/openat2 telemetry; PT_REGS_PARM*_CORE_SYSCALL reads x86_64 r10 for arg4. */
SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter, struct pt_regs *regs, long id)
{
    const struct ms_config *cfg;
    const char *user_path;
    struct ms_event *e;
    __u32 zero = 0, tgid;

    (void)ctx;

    if (id != MS_NR_OPENAT && id != MS_NR_OPENAT2)
        return 0;

    tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (cfg && cfg->self_tgid == tgid)
        return 0;

    user_path = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    if (!user_path)
        return 0;

    e = reserve_event(MS_EVENT_OPENAT, (struct task_struct *)bpf_get_current_task_btf());
    if (!e)
        return 0;

    e->syscall_nr = (__u32)id;
    e->open_dfd = (__s32)PT_REGS_PARM1_CORE_SYSCALL(regs);
    e->open_flags = (id == MS_NR_OPENAT) ? (__s32)PT_REGS_PARM3_CORE_SYSCALL(regs) : 0;
    e->open_arg4 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);

    if (bpf_probe_read_user_str(e->path, sizeof(e->path), user_path) <= 0) {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Fail-open post-DAC enforcer (Linux 6.8 bpf_d_path); blocks only MS_LSM_CANARY_PATH. */
SEC("lsm/file_open")
int BPF_PROG(handle_file_open, struct file *file)
{
    static const char canary[MS_LSM_CANARY_LEN + 1] = MS_LSM_CANARY_PATH;
    const struct ms_config *cfg;
    struct path_scratch_buf *scratch;
    struct ms_event *e;
    __u32 zero = 0;

    (void)ctx;

    cfg = bpf_map_lookup_elem(&cfg_map, &zero);
    if (!cfg || !cfg->enforce_lsm)
        return 0;

    scratch = bpf_map_lookup_elem(&path_scratch, &zero);
    if (!scratch)
        return 0;

    if (bpf_d_path(&file->f_path, scratch->buf, sizeof(scratch->buf)) != (MS_LSM_CANARY_LEN + 1))
        return 0;

#pragma unroll
    for (int i = 0; i <= MS_LSM_CANARY_LEN; i++) {
        if (scratch->buf[i] != canary[i])
            return 0;
    }

    e = reserve_event(MS_EVENT_LSM_DENY, (struct task_struct *)bpf_get_current_task_btf());
    if (e) {
        __builtin_memcpy(e->path, canary, MS_LSM_CANARY_LEN + 1);
        bpf_ringbuf_submit(e, 0);
    }
    return -MS_EACCES;
}
