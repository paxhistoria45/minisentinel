#ifndef MINISENTINEL_RULES_H
#define MINISENTINEL_RULES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <uthash.h>

#include "common.h"
#include "proc_tree.h"

#define MS_MAX_LIST_ITEMS 64
#define MS_MAX_ITEM_LEN   128
#define MS_DETAIL_LEN     384

enum ms_rule_id {
    MS_RULE_R1_SVC_SHELL  = 1,
    MS_RULE_R2_UNALLOWED  = 2,
    MS_RULE_R3_SPAWN_RATE = 3,
    MS_RULE_R4_SENS_OPEN  = 4,
    MS_RULE_LSM_ENFORCE   = 5,
};

struct ms_alert {
    enum ms_rule_id rule;
    uint64_t        ts_ns;
    uint32_t        tgid;
    uint32_t        ppid;
    uint32_t        uid;
    uint32_t        syscall_nr;
    char            comm[MS_COMM_LEN];
    char            parent_comm[MS_COMM_LEN];
    char            path[MS_PATH_LEN];
    char            detail[MS_DETAIL_LEN];
};

typedef void (*ms_alert_cb_t)(const struct ms_alert *alert, void *ctx);

struct ms_rule_config {
    char          services[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
    size_t        num_services;
    char          allow_parents[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
    size_t        num_allow_parents;
    char          shells[MS_MAX_LIST_ITEMS][MS_COMM_LEN];
    size_t        num_shells;
    char          sensitive_prefixes[MS_MAX_LIST_ITEMS][MS_MAX_ITEM_LEN];
    size_t        num_sensitive_prefixes;
    uint32_t      rate_limit_n;
    uint32_t      rate_window_sec;
    bool          json_output;
    bool          quiet;
    FILE         *out;
    ms_alert_cb_t alert_cb;
    void         *alert_ctx;
};

struct ms_uid_window {
    uint32_t       uid;
    uint64_t      *ts;
    size_t         cap;
    size_t         head;
    size_t         count;
    uint64_t       last_alert_ns;
    UT_hash_handle hh;
};

struct ms_rule_stats {
    uint64_t events_total;
    uint64_t events_exec;
    uint64_t events_exit;
    uint64_t events_openat;
    uint64_t events_lsm_deny;
    uint64_t alerts_r1;
    uint64_t alerts_r2;
    uint64_t alerts_r3;
    uint64_t alerts_r4;
    uint64_t alerts_lsm;
};

struct ms_rule_engine {
    struct ms_rule_config  cfg;
    struct ms_proc_tree   *tree;
    struct ms_uid_window  *uid_windows;
    struct ms_rule_stats   stats;
};

void ms_rule_config_default(struct ms_rule_config *cfg);
bool ms_rule_config_add_service(struct ms_rule_config *cfg, const char *name);
bool ms_rule_config_add_allow_parent(struct ms_rule_config *cfg, const char *name);
bool ms_rule_config_add_sensitive_prefix(struct ms_rule_config *cfg, const char *prefix);

void ms_rules_init(struct ms_rule_engine *eng, struct ms_proc_tree *tree,
                   const struct ms_rule_config *cfg);
void ms_rules_destroy(struct ms_rule_engine *eng);
void ms_rules_handle_event(struct ms_rule_engine *eng, const struct ms_event *ev);
const char *ms_rule_name(enum ms_rule_id id);

#endif /* MINISENTINEL_RULES_H */
