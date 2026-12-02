#include "rules.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define NS_PER_SEC    1000000000ULL

static const char *path_basename(const char *path)
{
    const char *slash = path ? strrchr(path, '/') : NULL;
    return slash ? (slash + 1) : (path ? path : "");
}

static bool add_comm(char list[][MS_COMM_LEN], size_t *count, const char *val)
{
    if (!val || !val[0] || *count >= MS_MAX_LIST_ITEMS)
        return false;
    for (size_t i = 0; i < *count; i++) {
        if (strcmp(list[i], val) == 0)
            return true;
    }
    snprintf(list[(*count)++], MS_COMM_LEN, "%s", val);
    return true;
}

static bool has_comm(const char list[][MS_COMM_LEN], size_t count, const char *name)
{
    if (!name || !name[0])
        return false;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(list[i], name) == 0)
            return true;
    }
    return false;
}

void ms_rule_config_default(struct ms_rule_config *cfg)
{
    static const char *const svcs[] = { "nginx", "sshd", "cron", "apache2", "httpd", "ms_test_svc" };
    static const char *const allow[] = {
        "login", "systemd", "tmux", "screen", "bash", "sh", "dash", "zsh", "sudo", "su", "make", "init"
    };
    static const char *const shells[] = { "sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh" };
    static const char *const prefixes[] = {
        "/etc/shadow", "/etc/sudoers", "/root/.ssh", "/tmp/minisentinel_test/secret/"
    };

    memset(cfg, 0, sizeof(*cfg));
    for (size_t i = 0; i < ARRAY_SIZE(svcs); i++)
        add_comm(cfg->services, &cfg->num_services, svcs[i]);
    for (size_t i = 0; i < ARRAY_SIZE(allow); i++)
        add_comm(cfg->allow_parents, &cfg->num_allow_parents, allow[i]);
    for (size_t i = 0; i < ARRAY_SIZE(shells); i++)
        add_comm(cfg->shells, &cfg->num_shells, shells[i]);
    for (size_t i = 0; i < ARRAY_SIZE(prefixes); i++)
        ms_rule_config_add_sensitive_prefix(cfg, prefixes[i]);

    cfg->rate_limit_n = 20;
    cfg->rate_window_sec = 5;
    cfg->out = stdout;
}

bool ms_rule_config_add_service(struct ms_rule_config *cfg, const char *name)
{
    return add_comm(cfg->services, &cfg->num_services, name);
}

bool ms_rule_config_add_allow_parent(struct ms_rule_config *cfg, const char *name)
{
    return add_comm(cfg->allow_parents, &cfg->num_allow_parents, name);
}

bool ms_rule_config_add_sensitive_prefix(struct ms_rule_config *cfg, const char *prefix)
{
    if (!prefix || !prefix[0] || cfg->num_sensitive_prefixes >= MS_MAX_LIST_ITEMS)
        return false;
    for (size_t i = 0; i < cfg->num_sensitive_prefixes; i++) {
        if (strcmp(cfg->sensitive_prefixes[i], prefix) == 0)
            return true;
    }
    snprintf(cfg->sensitive_prefixes[cfg->num_sensitive_prefixes++], MS_MAX_ITEM_LEN, "%s", prefix);
    return true;
}

void ms_rules_init(struct ms_rule_engine *eng, struct ms_proc_tree *tree,
                   const struct ms_rule_config *cfg)
{
    memset(eng, 0, sizeof(*eng));
    eng->tree = tree;
    if (cfg)
        eng->cfg = *cfg;
    else
        ms_rule_config_default(&eng->cfg);
}

void ms_rules_destroy(struct ms_rule_engine *eng)
{
    struct ms_uid_window *cur, *tmp;

    HASH_ITER(hh, eng->uid_windows, cur, tmp) {
        HASH_DEL(eng->uid_windows, cur);
        free(cur->ts);
        free(cur);
    }
    eng->uid_windows = NULL;
}

const char *ms_rule_name(enum ms_rule_id id)
{
    switch (id) {
    case MS_RULE_R1_SVC_SHELL:  return "R1_SERVICE_TO_SHELL";
    case MS_RULE_R2_UNALLOWED:  return "R2_UNALLOWED_SHELL_CREATOR";
    case MS_RULE_R3_SPAWN_RATE: return "R3_SPAWN_RATE_EXCEEDED";
    case MS_RULE_R4_SENS_OPEN:  return "R4_SENSITIVE_OPENAT";
    case MS_RULE_LSM_ENFORCE:   return "LSM_CANARY_DENIED";
    default:                    return "UNKNOWN";
    }
}

static void fprint_json_str(FILE *fp, const char *s)
{
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(fp, "\\%c", *p);
        else if (*p < 0x20)
            fprintf(fp, "\\u%04x", (unsigned int)*p);
        else
            fputc((int)*p, fp);
    }
    fputc('"', fp);
}

__attribute__((format(printf, 5, 6)))
static void emit_alert(struct ms_rule_engine *eng, enum ms_rule_id rule,
                       const struct ms_event *ev, const char *parent_comm,
                       const char *fmt, ...)
{
    struct ms_alert a = {
        .rule = rule,
        .ts_ns = ev->ts_ns,
        .tgid = ev->tgid,
        .ppid = ev->ppid,
        .uid = ev->uid,
        .syscall_nr = ev->syscall_nr,
    };
    va_list ap;

    snprintf(a.comm, sizeof(a.comm), "%s", ev->comm);
    snprintf(a.parent_comm, sizeof(a.parent_comm), "%s",
             (parent_comm && parent_comm[0]) ? parent_comm : ev->parent_comm);
    snprintf(a.path, sizeof(a.path), "%s", ev->path);

    va_start(ap, fmt);
    vsnprintf(a.detail, sizeof(a.detail), fmt, ap);
    va_end(ap);

    switch (rule) {
    case MS_RULE_R1_SVC_SHELL:  eng->stats.alerts_r1++; break;
    case MS_RULE_R2_UNALLOWED:  eng->stats.alerts_r2++; break;
    case MS_RULE_R3_SPAWN_RATE: eng->stats.alerts_r3++; break;
    case MS_RULE_R4_SENS_OPEN:  eng->stats.alerts_r4++; break;
    case MS_RULE_LSM_ENFORCE:   eng->stats.alerts_lsm++; break;
    }

    if (eng->cfg.alert_cb)
        eng->cfg.alert_cb(&a, eng->cfg.alert_ctx);

    FILE *fp = eng->cfg.out;
    if (eng->cfg.quiet || !fp)
        return;

    if (eng->cfg.json_output) {
        fprintf(fp, "{\"rule\":");
        fprint_json_str(fp, ms_rule_name(a.rule));
        fprintf(fp, ",\"ts_ns\":%" PRIu64 ",\"pid\":%" PRIu32 ",\"ppid\":%" PRIu32
                    ",\"uid\":%" PRIu32 ",\"comm\":",
                a.ts_ns, a.tgid, a.ppid, a.uid);
        fprint_json_str(fp, a.comm);
        fprintf(fp, ",\"parent_comm\":");
        fprint_json_str(fp, a.parent_comm);
        fprintf(fp, ",\"path\":");
        fprint_json_str(fp, a.path);
        fprintf(fp, ",\"detail\":");
        fprint_json_str(fp, a.detail);
        fprintf(fp, "}\n");
    } else {
        fprintf(fp, "[ALERT][%s] ts=%" PRIu64 " pid=%" PRIu32 " ppid=%" PRIu32
                    " uid=%" PRIu32 " comm=%s parent=%s path=%s detail=\"%s\"\n",
                ms_rule_name(a.rule), a.ts_ns, a.tgid, a.ppid, a.uid,
                a.comm, a.parent_comm, a.path, a.detail);
    }
    fflush(fp);
}

static void append_chain(char *buf, size_t sz, size_t *pos, const char *comm, uint32_t pid)
{
    if (*pos + 1 >= sz)
        return;
    int w = snprintf(buf + *pos, sz - *pos, "%s%s(%u)", *pos ? " <- " : "", comm, pid);
    if (w > 0) {
        size_t avail = sz - *pos - 1;
        *pos += ((size_t)w < avail) ? (size_t)w : avail;
    }
}

static void check_r1_service_to_shell(struct ms_rule_engine *eng, const struct ms_event *ev)
{
    char chain[MS_DETAIL_LEN - 64];
    size_t pos = 0;
    const char *service = NULL;
    uint32_t cur_ppid = ev->ppid;
    uint64_t cur_ptick = ev->parent_start_tick;

    append_chain(chain, sizeof(chain), &pos,
                 ev->comm[0] ? ev->comm : path_basename(ev->path), ev->tgid);

    if (has_comm(eng->cfg.services, eng->cfg.num_services, ev->parent_comm)) {
        service = ev->parent_comm;
        append_chain(chain, sizeof(chain), &pos, ev->parent_comm, ev->ppid);
    } else if (eng->tree) {
        for (int depth = 0; depth < MS_MAX_ANCESTOR_DEPTH && cur_ppid != 0; depth++) {
            const struct ms_proc_entry *anc =
                ms_proc_tree_find_parent(eng->tree, cur_ppid, cur_ptick);
            if (!anc)
                break;

            append_chain(chain, sizeof(chain), &pos, anc->comm, anc->key.tgid);

            if (has_comm(eng->cfg.services, eng->cfg.num_services, anc->comm)) {
                service = anc->comm;
                break;
            }
            if (has_comm(eng->cfg.services, eng->cfg.num_services, anc->parent_comm)) {
                service = anc->parent_comm;
                append_chain(chain, sizeof(chain), &pos, anc->parent_comm, anc->ppid);
                break;
            }
            if (anc->ppid == anc->key.tgid && anc->parent_start_tick == anc->key.start_tick)
                break;

            cur_ppid = anc->ppid;
            cur_ptick = anc->parent_start_tick;
        }
    }

    if (service)
        emit_alert(eng, MS_RULE_R1_SVC_SHELL, ev, NULL, "service=%s chain=%s", service, chain);
}

static void check_r2_unallowed_shell(struct ms_rule_engine *eng, const struct ms_event *ev)
{
    const char *parent = ev->parent_comm;

    if (!parent[0] && eng->tree && ev->ppid != 0) {
        const struct ms_proc_entry *p =
            ms_proc_tree_find_parent(eng->tree, ev->ppid, ev->parent_start_tick);
        if (p)
            parent = p->comm;
    }

    if (!has_comm(eng->cfg.allow_parents, eng->cfg.num_allow_parents, parent)) {
        emit_alert(eng, MS_RULE_R2_UNALLOWED, ev, parent,
                   "parent_comm=%s not in allowlist spawned shell=%s",
                   parent[0] ? parent : "<unknown>", ev->path[0] ? ev->path : ev->comm);
    }
}

static void prune_uid_window(struct ms_uid_window *w, uint64_t cutoff_ns)
{
    while (w->count > 0 && w->ts[w->head] < cutoff_ns) {
        w->head = (w->head + 1) % w->cap;
        w->count--;
    }
}

static bool uid_window_push(struct ms_uid_window *w, uint64_t ts_ns)
{
    if (w->count == w->cap) {
        size_t new_cap = w->cap ? (w->cap * 2) : 32;
        uint64_t *new_ts = malloc(new_cap * sizeof(*new_ts));
        if (!new_ts)
            return false;
        for (size_t i = 0; i < w->count; i++)
            new_ts[i] = w->ts[(w->head + i) % w->cap];
        free(w->ts);
        w->ts = new_ts;
        w->cap = new_cap;
        w->head = 0;
    }
    w->ts[(w->head + w->count++) % w->cap] = ts_ns;
    return true;
}

static void check_r3_spawn_rate(struct ms_rule_engine *eng, const struct ms_event *ev)
{
    struct ms_uid_window *w = NULL, *cur, *tmp;
    uint64_t window_ns, cutoff_ns;

    if (!eng->cfg.rate_limit_n || !eng->cfg.rate_window_sec)
        return;

    window_ns = (uint64_t)eng->cfg.rate_window_sec * NS_PER_SEC;
    cutoff_ns = (ev->ts_ns > window_ns) ? (ev->ts_ns - window_ns) : 0;

    if ((eng->stats.events_exec & 1023ULL) == 0) {
        HASH_ITER(hh, eng->uid_windows, cur, tmp) {
            prune_uid_window(cur, cutoff_ns);
            if (cur->count == 0) {
                HASH_DEL(eng->uid_windows, cur);
                free(cur->ts);
                free(cur);
            }
        }
    }

    HASH_FIND_INT(eng->uid_windows, &ev->uid, w);
    if (!w) {
        w = calloc(1, sizeof(*w));
        if (!w)
            return;
        w->uid = ev->uid;
        HASH_ADD_INT(eng->uid_windows, uid, w);
    }

    prune_uid_window(w, cutoff_ns);
    if (!uid_window_push(w, ev->ts_ns) || w->count <= eng->cfg.rate_limit_n)
        return;
    if (w->last_alert_ns && ev->ts_ns < w->last_alert_ns + window_ns)
        return;

    w->last_alert_ns = ev->ts_ns;
    emit_alert(eng, MS_RULE_R3_SPAWN_RATE, ev, NULL,
               "uid=%u exec_count=%zu exceeded limit=%u in %us window",
               ev->uid, w->count, eng->cfg.rate_limit_n, eng->cfg.rate_window_sec);
}

static void check_r4_sensitive_openat(struct ms_rule_engine *eng, const struct ms_event *ev)
{
    for (size_t i = 0; i < eng->cfg.num_sensitive_prefixes; i++) {
        const char *pfx = eng->cfg.sensitive_prefixes[i];
        size_t len = strlen(pfx);
        if (len > 0 && strncmp(ev->path, pfx, len) == 0) {
            emit_alert(eng, MS_RULE_R4_SENS_OPEN, ev, NULL,
                       "syscall=%s prefix=%s dfd=%d flags=0x%x arg4=%" PRIu64,
                       (ev->syscall_nr == MS_NR_OPENAT2) ? "openat2" : "openat",
                       pfx, ev->open_dfd, (unsigned int)ev->open_flags, (uint64_t)ev->open_arg4);
            return;
        }
    }
}

void ms_rules_handle_event(struct ms_rule_engine *eng, const struct ms_event *ev)
{
    eng->stats.events_total++;

    switch (ev->type) {
    case MS_EVENT_EXEC:
        eng->stats.events_exec++;
        if (eng->tree) {
            ms_proc_tree_upsert(eng->tree, ev->tgid, ev->start_tick,
                                ev->ppid, ev->parent_start_tick, ev->comm, ev->parent_comm);
        }
        if (has_comm(eng->cfg.shells, eng->cfg.num_shells, path_basename(ev->path)) ||
            has_comm(eng->cfg.shells, eng->cfg.num_shells, ev->comm)) {
            check_r1_service_to_shell(eng, ev);
            check_r2_unallowed_shell(eng, ev);
        }
        check_r3_spawn_rate(eng, ev);
        break;

    case MS_EVENT_EXIT:
        eng->stats.events_exit++;
        if (eng->tree)
            ms_proc_tree_remove(eng->tree, ev->tgid, ev->start_tick);
        break;

    case MS_EVENT_OPENAT:
        eng->stats.events_openat++;
        check_r4_sensitive_openat(eng, ev);
        break;

    case MS_EVENT_LSM_DENY:
        eng->stats.events_lsm_deny++;
        emit_alert(eng, MS_RULE_LSM_ENFORCE, ev, NULL,
                   "lsm/file_open denied sentinel canary path=%s (-EACCES)", ev->path);
        break;
    }
}
