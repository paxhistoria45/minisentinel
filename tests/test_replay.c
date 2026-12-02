#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"
#include "proc_tree.h"
#include "rules.h"

#define SEC_NS 1000000000ULL

struct test_ctx {
    struct ms_proc_tree   tree;
    struct ms_rule_config cfg;
    struct ms_rule_engine eng;
    struct ms_alert       items[64];
    size_t                count;
};

static void capture_cb(const struct ms_alert *a, void *ctx)
{
    struct test_ctx *t = ctx;
    if (t->count < 64)
        t->items[t->count] = *a;
    t->count++;
}

static void test_ctx_init(struct test_ctx *t, uint32_t limit_n, uint32_t window_sec)
{
    memset(t, 0, sizeof(*t));
    ms_proc_tree_init(&t->tree);
    ms_rule_config_default(&t->cfg);
    t->cfg.quiet = true;
    t->cfg.out = NULL;
    t->cfg.rate_limit_n = limit_n;
    t->cfg.rate_window_sec = window_sec;
    t->cfg.alert_cb = capture_cb;
    t->cfg.alert_ctx = t;
    ms_rules_init(&t->eng, &t->tree, &t->cfg);
}

static void test_ctx_destroy(struct test_ctx *t)
{
    ms_rules_destroy(&t->eng);
    ms_proc_tree_destroy(&t->tree);
}

static size_t count_rule(const struct test_ctx *t, enum ms_rule_id rule)
{
    size_t n = 0;
    for (size_t i = 0; i < t->count && i < 64; i++) {
        if (t->items[i].rule == rule)
            n++;
    }
    return n;
}

static void send_exec(struct test_ctx *t, uint64_t ts_ns, uint32_t tgid, uint64_t tick,
                      uint32_t ppid, uint64_t ptick, uint32_t uid,
                      const char *comm, const char *pcomm, const char *path)
{
    struct ms_event ev = {
        .ts_ns = ts_ns, .start_tick = tick, .parent_start_tick = ptick,
        .tgid = tgid, .tid = tgid, .ppid = ppid, .uid = uid, .gid = uid,
        .type = MS_EVENT_EXEC,
    };
    snprintf(ev.comm, sizeof(ev.comm), "%s", comm);
    snprintf(ev.parent_comm, sizeof(ev.parent_comm), "%s", pcomm);
    snprintf(ev.path, sizeof(ev.path), "%s", path);
    ms_rules_handle_event(&t->eng, &ev);
}

static void send_exit(struct test_ctx *t, uint64_t ts_ns, uint32_t tgid, uint64_t tick)
{
    struct ms_event ev = {
        .ts_ns = ts_ns, .start_tick = tick, .tgid = tgid, .tid = tgid, .type = MS_EVENT_EXIT,
    };
    ms_rules_handle_event(&t->eng, &ev);
}

static void send_open(struct test_ctx *t, uint64_t ts_ns, uint32_t tgid, uint32_t uid,
                      uint32_t nr, uint64_t arg4, const char *comm, const char *path)
{
    struct ms_event ev = {
        .ts_ns = ts_ns, .open_arg4 = arg4, .tgid = tgid, .tid = tgid, .uid = uid,
        .syscall_nr = nr, .open_dfd = -100, .type = MS_EVENT_OPENAT,
    };
    snprintf(ev.comm, sizeof(ev.comm), "%s", comm);
    snprintf(ev.path, sizeof(ev.path), "%s", path);
    ms_rules_handle_event(&t->eng, &ev);
}

static void test_abi_and_padding(void)
{
    struct ms_event ev;
    struct ms_proc_key k1, k2;

    memset(&ev, 0, sizeof(ev));
    for (size_t i = 0; i < sizeof(ev._pad); i++)
        assert(ev._pad[i] == 0);

    memset(&k1, 0xAA, sizeof(k1));
    memset(&k2, 0x55, sizeof(k2));
    memset(&k1, 0, sizeof(k1));
    memset(&k2, 0, sizeof(k2));
    k1.tgid = k2.tgid = 1234;
    k1.start_tick = k2.start_tick = 999999ULL;
    assert(memcmp(&k1, &k2, sizeof(k1)) == 0);
    printf("[PASS] test_abi_and_padding\n");
}

static void test_proc_tree_pid_reuse_and_cleanup(void)
{
    struct ms_proc_tree tree;
    ms_proc_tree_init(&tree);

    assert(ms_proc_tree_upsert(&tree, 4242, 1000, 1, 10, "nginx", "systemd") == 0);
    assert(ms_proc_tree_upsert(&tree, 4242, 2000, 1, 10, "benign_app", "systemd") == 0);
    assert(ms_proc_tree_size(&tree) == 2);

    const struct ms_proc_entry *e1 = ms_proc_tree_find(&tree, 4242, 1000);
    const struct ms_proc_entry *e2 = ms_proc_tree_find(&tree, 4242, 2000);
    assert(e1 && e2 && strcmp(e1->comm, "nginx") == 0 && strcmp(e2->comm, "benign_app") == 0);

    assert(ms_proc_tree_remove(&tree, 4242, 1000));
    assert(!ms_proc_tree_find(&tree, 4242, 1000) && ms_proc_tree_find(&tree, 4242, 2000));
    assert(ms_proc_tree_remove(&tree, 4242, 2000) && ms_proc_tree_size(&tree) == 0);

    size_t seeded = ms_proc_tree_seed_from_proc(&tree);
    assert(seeded > 0);
    ms_proc_tree_destroy(&tree);
    printf("[PASS] test_proc_tree_pid_reuse_and_cleanup (seeded=%zu)\n", seeded);
}

static void test_rule_r1_service_to_shell(void)
{
    struct test_ctx t;
    test_ctx_init(&t, 1000, 5);

    send_exec(&t, 1 * SEC_NS, 100, 10, 1, 1, 33, "nginx", "systemd", "/usr/sbin/nginx");
    send_exec(&t, 2 * SEC_NS, 101, 20, 100, 10, 33, "sh", "nginx", "/bin/sh");
    assert(count_rule(&t, MS_RULE_R1_SVC_SHELL) == 1);

    send_exec(&t, 3 * SEC_NS, 200, 10, 1, 1, 0, "sshd", "systemd", "/usr/sbin/sshd");
    send_exec(&t, 4 * SEC_NS, 201, 20, 200, 10, 1000, "pyworker", "sshd", "/usr/bin/python3");
    send_exec(&t, 5 * SEC_NS, 202, 30, 201, 20, 1000, "helper", "pyworker", "/tmp/helper");
    send_exec(&t, 6 * SEC_NS, 203, 40, 202, 30, 1000, "bash", "helper", "/bin/bash");
    assert(count_rule(&t, MS_RULE_R1_SVC_SHELL) == 2);

    send_exec(&t, 7 * SEC_NS, 105, 50, 100, 10, 33, "cat", "nginx", "/usr/bin/cat");
    send_exec(&t, 8 * SEC_NS, 300, 10, 1, 1, 33, "nginx", "systemd", "/usr/sbin/nginx");
    send_exit(&t, 9 * SEC_NS, 300, 10);
    send_exec(&t, 10 * SEC_NS, 300, 99, 1, 1, 1000, "benign_app", "systemd", "/usr/bin/benign");
    send_exec(&t, 11 * SEC_NS, 301, 100, 300, 99, 1000, "sh", "benign_app", "/bin/sh");
    assert(count_rule(&t, MS_RULE_R1_SVC_SHELL) == 2);

    test_ctx_destroy(&t);
    printf("[PASS] test_rule_r1_service_to_shell\n");
}

static void test_rule_r2_unallowed_shell_creator(void)
{
    struct test_ctx t;
    test_ctx_init(&t, 1000, 5);

    send_exec(&t, 1 * SEC_NS, 500, 10, 499, 5, 1000, "bash", "tmux", "/bin/bash");
    send_exec(&t, 2 * SEC_NS, 501, 20, 500, 10, 1000, "sh", "bash", "/bin/sh");
    send_exec(&t, 3 * SEC_NS, 502, 30, 498, 6, 1000, "ls", "untrusted_app", "/usr/bin/ls");
    assert(count_rule(&t, MS_RULE_R2_UNALLOWED) == 0);

    send_exec(&t, 4 * SEC_NS, 503, 40, 498, 6, 1000, "dash", "untrusted_app", "/bin/dash");
    assert(count_rule(&t, MS_RULE_R2_UNALLOWED) == 1);

    test_ctx_destroy(&t);
    printf("[PASS] test_rule_r2_unallowed_shell_creator\n");
}

static void test_rule_r3_sliding_window(void)
{
    struct test_ctx t;
    test_ctx_init(&t, 3, 2);

    for (uint32_t i = 0; i < 3; i++)
        send_exec(&t, 10 * SEC_NS + i * 200000000ULL, 600 + i, 10 + i, 1, 1, 1000, "true", "bash", "/bin/true");
    for (uint32_t i = 0; i < 2; i++)
        send_exec(&t, 10 * SEC_NS + 500000000ULL + i * 100000000ULL, 700 + i, 20 + i, 1, 1, 2000, "true", "bash", "/bin/true");
    assert(count_rule(&t, MS_RULE_R3_SPAWN_RATE) == 0);

    send_exec(&t, 10 * SEC_NS + 800000000ULL, 610, 50, 1, 1, 1000, "true", "bash", "/bin/true");
    send_exec(&t, 10 * SEC_NS + 900000000ULL, 611, 51, 1, 1, 1000, "true", "bash", "/bin/true");
    assert(count_rule(&t, MS_RULE_R3_SPAWN_RATE) == 1);

    for (uint32_t i = 0; i < 3; i++)
        send_exec(&t, 15 * SEC_NS + i * 100000000ULL, 620 + i, 60 + i, 1, 1, 1000, "true", "bash", "/bin/true");
    assert(count_rule(&t, MS_RULE_R3_SPAWN_RATE) == 1);

    send_exec(&t, 15 * SEC_NS + 400000000ULL, 625, 65, 1, 1, 1000, "true", "bash", "/bin/true");
    assert(count_rule(&t, MS_RULE_R3_SPAWN_RATE) == 2);

    for (uint32_t i = 0; i < 1050; i++) {
        uint64_t ts = (20ULL + i) * SEC_NS;
        send_exec(&t, ts, 10000 + i, 1000 + i, 1, 1, 3000 + (i % 500), "true", "bash", "/bin/true");
        send_exit(&t, ts + 1000, 10000 + i, 1000 + i);
    }

    test_ctx_destroy(&t);
    printf("[PASS] test_rule_r3_sliding_window\n");
}

static void test_rule_r4_sensitive_openat(void)
{
    struct test_ctx t;
    test_ctx_init(&t, 1000, 5);

    send_open(&t, 1 * SEC_NS, 800, 1000, MS_NR_OPENAT, 0, "cat", "/tmp/minisentinel_test/public/readme.txt");
    assert(count_rule(&t, MS_RULE_R4_SENS_OPEN) == 0);

    send_open(&t, 2 * SEC_NS, 801, 1000, MS_NR_OPENAT, 0600, "probe", "/etc/shadow");
    send_open(&t, 3 * SEC_NS, 802, 1000, MS_NR_OPENAT2, 24, "probe2", "/tmp/minisentinel_test/secret/dummy_cred");
    send_open(&t, 4 * SEC_NS, 803, 1000, MS_NR_OPENAT, 0, "ssh_probe", "/root/.ssh/id_rsa");
    assert(count_rule(&t, MS_RULE_R4_SENS_OPEN) == 3);
    assert(strstr(t.items[1].detail, "syscall=openat2") && strstr(t.items[1].detail, "arg4=24"));

    test_ctx_destroy(&t);
    printf("[PASS] test_rule_r4_sensitive_openat\n");
}

static void test_lsm_deny_and_json_output(void)
{
    struct test_ctx t;
    FILE *sink = fopen("/dev/null", "w");
    assert(sink != NULL);

    test_ctx_init(&t, 1000, 5);
    t.eng.cfg.json_output = true;
    t.eng.cfg.quiet = false;
    t.eng.cfg.out = sink;

    struct ms_event ev = {
        .ts_ns = 99 * SEC_NS, .tgid = 900, .ppid = 1, .uid = 1000, .type = MS_EVENT_LSM_DENY,
    };
    snprintf(ev.comm, sizeof(ev.comm), "cat\"\\test");
    snprintf(ev.path, sizeof(ev.path), "%s", MS_LSM_CANARY_PATH);
    ms_rules_handle_event(&t.eng, &ev);

    assert(count_rule(&t, MS_RULE_LSM_ENFORCE) == 1);
    assert(strcmp(t.items[0].path, MS_LSM_CANARY_PATH) == 0);

    test_ctx_destroy(&t);
    fclose(sink);
    printf("[PASS] test_lsm_deny_and_json_output\n");
}

int main(void)
{
    test_abi_and_padding();
    test_proc_tree_pid_reuse_and_cleanup();
    test_rule_r1_service_to_shell();
    test_rule_r2_unallowed_shell_creator();
    test_rule_r3_sliding_window();
    test_rule_r4_sensitive_openat();
    test_lsm_deny_and_json_output();
    printf("=== ALL OFFLINE REPLAY UNIT TESTS PASSED ===\n");
    return 0;
}
