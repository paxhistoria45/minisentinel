#ifndef MINISENTINEL_PROC_TREE_H
#define MINISENTINEL_PROC_TREE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <uthash.h>

#include "common.h"

#define MS_MAX_ANCESTOR_DEPTH 64

struct ms_proc_entry {
    struct ms_proc_key key;
    uint32_t           ppid;
    uint64_t           parent_start_tick;
    char               comm[MS_COMM_LEN];
    char               parent_comm[MS_COMM_LEN];
    UT_hash_handle     hh;
};

struct ms_proc_tree {
    struct ms_proc_entry *head;
    size_t                count;
};

void ms_proc_tree_init(struct ms_proc_tree *tree);
void ms_proc_tree_destroy(struct ms_proc_tree *tree);

int ms_proc_tree_upsert(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick,
                        uint32_t ppid, uint64_t parent_start_tick,
                        const char *comm, const char *parent_comm);

const struct ms_proc_entry *ms_proc_tree_find(const struct ms_proc_tree *tree,
                                              uint32_t tgid, uint64_t start_tick);

const struct ms_proc_entry *ms_proc_tree_find_parent(const struct ms_proc_tree *tree,
                                                     uint32_t ppid, uint64_t parent_start_tick);

bool ms_proc_tree_remove(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick);
size_t ms_proc_tree_seed_from_proc(struct ms_proc_tree *tree);

static inline size_t ms_proc_tree_size(const struct ms_proc_tree *tree)
{
    return tree ? tree->count : 0;
}

#endif /* MINISENTINEL_PROC_TREE_H */
