#include "proc_tree.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void init_proc_key(struct ms_proc_key *key, uint32_t tgid, uint64_t start_tick)
{
    /* Zero padding bytes so uthash never hashes or compares uninitialized stack data. */
    memset(key, 0, sizeof(*key));
    key->start_tick = start_tick;
    key->tgid = tgid;
}

void ms_proc_tree_init(struct ms_proc_tree *tree)
{
    tree->head = NULL;
    tree->count = 0;
}

void ms_proc_tree_destroy(struct ms_proc_tree *tree)
{
    struct ms_proc_entry *cur, *tmp;

    HASH_ITER(hh, tree->head, cur, tmp) {
        HASH_DEL(tree->head, cur);
        free(cur);
    }
    tree->head = NULL;
    tree->count = 0;
}

int ms_proc_tree_upsert(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick,
                        uint32_t ppid, uint64_t parent_start_tick,
                        const char *comm, const char *parent_comm)
{
    struct ms_proc_key key;
    struct ms_proc_entry *entry = NULL;

    if (!tree || tgid == 0)
        return -1;

    init_proc_key(&key, tgid, start_tick);
    HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
    if (!entry) {
        entry = calloc(1, sizeof(*entry));
        if (!entry)
            return -1;
        entry->key = key;
        HASH_ADD(hh, tree->head, key, sizeof(entry->key), entry);
        tree->count++;
    }

    entry->ppid = ppid;
    entry->parent_start_tick = parent_start_tick;
    snprintf(entry->comm, sizeof(entry->comm), "%s", comm ? comm : "");
    snprintf(entry->parent_comm, sizeof(entry->parent_comm), "%s", parent_comm ? parent_comm : "");
    return 0;
}

const struct ms_proc_entry *ms_proc_tree_find(const struct ms_proc_tree *tree,
                                              uint32_t tgid, uint64_t start_tick)
{
    struct ms_proc_key key;
    struct ms_proc_entry *entry = NULL;

    if (!tree || tgid == 0)
        return NULL;

    init_proc_key(&key, tgid, start_tick);
    HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
    return entry;
}

const struct ms_proc_entry *ms_proc_tree_find_parent(const struct ms_proc_tree *tree,
                                                     uint32_t ppid, uint64_t parent_start_tick)
{
    const struct ms_proc_entry *entry = ms_proc_tree_find(tree, ppid, parent_start_tick);

    /* Fall back to tick-0 entries seeded from /proc before BPF probes attached. */
    if (!entry && parent_start_tick != 0)
        entry = ms_proc_tree_find(tree, ppid, 0);
    return entry;
}

bool ms_proc_tree_remove(struct ms_proc_tree *tree, uint32_t tgid, uint64_t start_tick)
{
    struct ms_proc_key key;
    struct ms_proc_entry *entry = NULL;

    if (!tree || tgid == 0)
        return false;

    init_proc_key(&key, tgid, start_tick);
    HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
    if (!entry && start_tick != 0) {
        init_proc_key(&key, tgid, 0);
        HASH_FIND(hh, tree->head, &key, sizeof(key), entry);
    }
    if (!entry)
        return false;

    HASH_DEL(tree->head, entry);
    free(entry);
    tree->count--;
    return true;
}

static bool parse_proc_stat(const char *path, char *comm, size_t comm_sz, uint32_t *ppid)
{
    FILE *fp = fopen(path, "r");
    char buf[1024], *lparen, *rparen, state = 0;
    long ppid_val = 0;
    bool ok;

    if (!fp)
        return false;
    ok = fgets(buf, sizeof(buf), fp) != NULL;
    fclose(fp);
    if (!ok)
        return false;

    /* Match last ')' since comm can contain spaces or parentheses. */
    lparen = strchr(buf, '(');
    rparen = strrchr(buf, ')');
    if (!lparen || !rparen || rparen <= lparen)
        return false;

    size_t len = (size_t)(rparen - (lparen + 1));
    if (len >= comm_sz)
        len = comm_sz - 1;
    memcpy(comm, lparen + 1, len);
    comm[len] = '\0';

    if (sscanf(rparen + 1, " %c %ld", &state, &ppid_val) != 2)
        return false;
    *ppid = (ppid_val > 0) ? (uint32_t)ppid_val : 0;
    return true;
}

size_t ms_proc_tree_seed_from_proc(struct ms_proc_tree *tree)
{
    DIR *dir = tree ? opendir("/proc") : NULL;
    struct dirent *ent;
    size_t seeded = 0;

    if (!dir)
        return 0;

    while ((ent = readdir(dir)) != NULL) {
        char *end = NULL, stat_path[128], comm[MS_COMM_LEN];
        unsigned long pid = strtoul(ent->d_name, &end, 10);
        uint32_t ppid = 0;

        if (!ent->d_name[0] || *end != '\0' || pid == 0 || pid > UINT32_MAX)
            continue;

        snprintf(stat_path, sizeof(stat_path), "/proc/%lu/stat", pid);
        if (parse_proc_stat(stat_path, comm, sizeof(comm), &ppid) &&
            ms_proc_tree_upsert(tree, (uint32_t)pid, 0, ppid, 0, comm, "") == 0)
            seeded++;
    }

    closedir(dir);
    return seeded;
}
