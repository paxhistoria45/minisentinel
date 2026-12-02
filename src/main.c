#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "common.h"
#include "minisentinel.skel.h"
#include "proc_tree.h"
#include "rules.h"

#define MS_CAP_SYS_ADMIN 21
#define MS_CAP_PERFMON   38
#define MS_CAP_BPF       39

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt, va_list args)
{
    return (level == LIBBPF_DEBUG) ? 0 : vfprintf(stderr, fmt, args);
}

static bool detect_bpf_lsm(char *lsm_buf, size_t lsm_buf_sz)
{
    FILE *fp = fopen("/sys/kernel/security/lsm", "r");
    char tmp[512], *tok, *saveptr = NULL;

    lsm_buf[0] = '\0';
    if (!fp)
        return false;
    bool ok = fgets(tmp, sizeof(tmp), fp) != NULL;
    fclose(fp);
    if (!ok)
        return false;

    tmp[strcspn(tmp, "\r\n ")] = '\0';
    snprintf(lsm_buf, lsm_buf_sz, "%s", tmp);

    for (tok = strtok_r(tmp, ",", &saveptr); tok; tok = strtok_r(NULL, ",", &saveptr)) {
        if (strcmp(tok, "bpf") == 0)
            return true;
    }
    return false;
}

static uint64_t read_effective_caps(void)
{
    FILE *fp = fopen("/proc/self/status", "r");
    char line[256];
    uint64_t caps = 0;

    if (!fp)
        return 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strncmp(line, "CapEff:", 7) == 0) {
            caps = strtoull(line + 7, NULL, 16);
            break;
        }
    }
    fclose(fp);
    return caps;
}

static int read_perf_event_paranoid(void)
{
    FILE *fp = fopen("/proc/sys/kernel/perf_event_paranoid", "r");
    int val = -999;

    if (fp) {
        if (fscanf(fp, "%d", &val) != 1)
            val = -999;
        fclose(fp);
    }
    return val;
}

static uint64_t read_ringbuf_drops(struct minisentinel_bpf *skel)
{
    int ncpus = libbpf_num_possible_cpus();
    int map_fd = bpf_map__fd(skel->maps.drop_cnt);
    uint32_t key = 0;
    uint64_t total = 0;

    if (ncpus <= 0 || map_fd < 0)
        return 0;

    uint64_t *vals = calloc((size_t)ncpus, sizeof(*vals));
    if (!vals)
        return 0;

    if (bpf_map_lookup_elem(map_fd, &key, vals) == 0) {
        for (int i = 0; i < ncpus; i++)
            total += vals[i];
    }
    free(vals);
    return total;
}

static int on_ringbuf_event(void *ctx, void *data, size_t data_sz)
{
    if (data_sz >= sizeof(struct ms_event))
        ms_rules_handle_event(ctx, data);
    return 0;
}

static uint64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [--json] [--quiet] [--output <path>] [--service <comm>]\n"
            "          [--allow-parent <comm>] [--sensitive-prefix <path>]\n"
            "          [--rate-limit <N>] [--window-sec <T>] [--enforce]\n"
            "          [--duration <sec>] [--ready-file <path>]\n",
            prog);
}

int main(int argc, char **argv)
{
    static const struct option long_opts[] = {
        { "json",             no_argument,       NULL, 'j' },
        { "quiet",            no_argument,       NULL, 'q' },
        { "output",           required_argument, NULL, 'o' },
        { "service",          required_argument, NULL, 's' },
        { "allow-parent",     required_argument, NULL, 'a' },
        { "sensitive-prefix", required_argument, NULL, 'p' },
        { "rate-limit",       required_argument, NULL, 'n' },
        { "window-sec",       required_argument, NULL, 'w' },
        { "enforce",          no_argument,       NULL, 'e' },
        { "duration",         required_argument, NULL, 'd' },
        { "ready-file",       required_argument, NULL, 'r' },
        { "help",             no_argument,       NULL, 'h' },
        { NULL,               0,                 NULL,  0  }
    };

    struct ms_rule_config cfg;
    struct ms_proc_tree tree;
    struct ms_rule_engine engine;
    struct minisentinel_bpf *skel = NULL;
    struct ring_buffer *rb = NULL;
    FILE *out_fp = NULL;
    const char *out_path = NULL, *ready_file = NULL;
    bool want_enforce = false, lsm_attached = false;
    unsigned int duration_sec = 0;
    char lsm_list[512];
    int opt, err = 0;

    ms_rule_config_default(&cfg);

    while ((opt = getopt_long(argc, argv, "jqo:s:a:p:n:w:ed:r:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'j': cfg.json_output = true; break;
        case 'q': cfg.quiet = true; break;
        case 'o': out_path = optarg; break;
        case 's': ms_rule_config_add_service(&cfg, optarg); break;
        case 'a': ms_rule_config_add_allow_parent(&cfg, optarg); break;
        case 'p': ms_rule_config_add_sensitive_prefix(&cfg, optarg); break;
        case 'n': cfg.rate_limit_n = (uint32_t)strtoul(optarg, NULL, 10); break;
        case 'w': cfg.rate_window_sec = (uint32_t)strtoul(optarg, NULL, 10); break;
        case 'e': want_enforce = true; break;
        case 'd': duration_sec = (unsigned int)strtoul(optarg, NULL, 10); break;
        case 'r': ready_file = optarg; break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 2;
        }
    }

    if (out_path) {
        out_fp = fopen(out_path, "a");
        if (!out_fp) {
            fprintf(stderr, "[ERROR] fopen '%s': %s\n", out_path, strerror(errno));
            return 1;
        }
        cfg.out = out_fp;
    }
    setvbuf(cfg.out, NULL, _IOLBF, 0);

    struct sigaction sa = { .sa_handler = on_signal };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    uint64_t caps = read_effective_caps();
    bool has_bpf = (caps & (1ULL << MS_CAP_BPF)) != 0;
    bool has_perfmon = (caps & (1ULL << MS_CAP_PERFMON)) != 0;
    bool has_sys_admin = (caps & (1ULL << MS_CAP_SYS_ADMIN)) != 0;
    bool lsm_active = detect_bpf_lsm(lsm_list, sizeof(lsm_list));

    fprintf(stderr,
            "[INFO] MiniSentinel starting (pid=%d, CapEff=0x%016" PRIx64
            " [CAP_BPF=%d CAP_PERFMON=%d CAP_SYS_ADMIN=%d], perf_event_paranoid=%d)\n",
            (int)getpid(), caps, has_bpf, has_perfmon, has_sys_admin, read_perf_event_paranoid());

    if (!has_bpf || !has_perfmon)
        fprintf(stderr, "[WARN] Missing CAP_BPF and/or CAP_PERFMON; load/attach may fail.\n");

    libbpf_set_print(libbpf_print_cb);
    ms_proc_tree_init(&tree);
    fprintf(stderr, "[INFO] Seeded %zu existing processes from /proc\n",
            ms_proc_tree_seed_from_proc(&tree));
    ms_rules_init(&engine, &tree, &cfg);

    skel = minisentinel_bpf__open();
    if (!skel) {
        fprintf(stderr, "[ERROR] minisentinel_bpf__open: %s\n", strerror(errno));
        err = 1;
        goto cleanup;
    }

    /* Disable lsm/file_open autoload unless --enforce, active 'bpf' LSM, and CAP_SYS_ADMIN. */
    if (!lsm_active) {
        fprintf(stderr,
                "[INFO] 'bpf' LSM is absent from /sys/kernel/security/lsm (%s); "
                "skipping lsm/file_open and running full observability mode (R1-R4).\n",
                lsm_list[0] ? lsm_list : "unreadable");
        if (want_enforce)
            fprintf(stderr, "[WARN] --enforce ignored: kernel lacks active 'bpf' LSM.\n");
    } else if (want_enforce && has_sys_admin) {
        lsm_attached = true;
        fprintf(stderr, "[INFO] Enabling fail-open lsm/file_open canary enforcement: %s\n",
                MS_LSM_CANARY_PATH);
    } else {
        fprintf(stderr, "[INFO] Running observability-only mode (lsm/file_open skipped).\n");
    }
    bpf_program__set_autoload(skel->progs.handle_file_open, lsm_attached);

    if ((err = minisentinel_bpf__load(skel)) != 0) {
        fprintf(stderr, "[ERROR] minisentinel_bpf__load: %d (%s)\n", err, strerror(-err));
        goto cleanup;
    }

    struct ms_config bpf_cfg = { .enforce_lsm = lsm_attached, .self_tgid = (uint32_t)getpid() };
    uint32_t zero = 0;
    if ((err = bpf_map_update_elem(bpf_map__fd(skel->maps.cfg_map), &zero, &bpf_cfg, BPF_ANY)) != 0) {
        fprintf(stderr, "[ERROR] cfg_map update: %s\n", strerror(errno));
        goto cleanup;
    }

    if ((err = minisentinel_bpf__attach(skel)) != 0) {
        fprintf(stderr, "[ERROR] minisentinel_bpf__attach: %d (%s)\n", err, strerror(-err));
        goto cleanup;
    }

    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_ringbuf_event, &engine, NULL);
    if (!rb) {
        fprintf(stderr, "[ERROR] ring_buffer__new: %s\n", strerror(errno));
        err = 1;
        goto cleanup;
    }

    fprintf(stderr,
            "[INFO] MiniSentinel active (probes: tp_btf/sched_process_exec, "
            "tp_btf/sched_process_exit, tp_btf/sys_enter%s)\n",
            lsm_attached ? ", lsm/file_open" : "");

    if (ready_file) {
        FILE *rf = fopen(ready_file, "w");
        if (rf) {
            fprintf(rf, "%d\n", (int)getpid());
            fclose(rf);
        }
    }

    uint64_t deadline_ms = duration_sec ? (monotonic_ms() + (uint64_t)duration_sec * 1000ULL) : 0;
    while (!g_stop) {
        int rc = ring_buffer__poll(rb, 100);
        if (rc < 0 && rc != -EINTR) {
            err = rc;
            break;
        }
        if (deadline_ms && monotonic_ms() >= deadline_ms)
            break;
    }

    ring_buffer__consume(rb);

    fprintf(stderr,
            "[SUMMARY] events=%" PRIu64 " (exec=%" PRIu64 " exit=%" PRIu64
            " openat=%" PRIu64 " lsm_deny=%" PRIu64 ") "
            "alerts=(R1=%" PRIu64 " R2=%" PRIu64 " R3=%" PRIu64 " R4=%" PRIu64 " LSM=%" PRIu64 ") "
            "ringbuf_drops=%" PRIu64 " tracked_procs=%zu\n",
            engine.stats.events_total, engine.stats.events_exec, engine.stats.events_exit,
            engine.stats.events_openat, engine.stats.events_lsm_deny,
            engine.stats.alerts_r1, engine.stats.alerts_r2, engine.stats.alerts_r3,
            engine.stats.alerts_r4, engine.stats.alerts_lsm,
            read_ringbuf_drops(skel), ms_proc_tree_size(&tree));

cleanup:
    ring_buffer__free(rb);
    minisentinel_bpf__destroy(skel);
    ms_rules_destroy(&engine);
    ms_proc_tree_destroy(&tree);
    if (out_fp)
        fclose(out_fp);
    return err ? 1 : 0;
}
