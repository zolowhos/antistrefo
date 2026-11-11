// re_pdb_find.c - search the paths a PDB is allowed to come from.
// Module: feature (C11).
// Owns: --pdb, the RSDS path, the sibling file, and pdb.search_paths.
// Depends: re_pdb.h, re_path. One-shot callers get not_found; this file does not ask.
#include "features/pdb/re_pdb.h"

#include "utils/mem/re_buf.h"
#include "utils/sys/re_path.h"

#include <string.h>

static void identity(const re_image_t *im, const uint8_t **guid, uint32_t *age, bool *check) {
    *guid = NULL;
    *age = 0;
    *check = false;
    if (!im || !im->pdb.present)
        return;
    *guid = im->pdb.guid;
    *age = im->pdb.age;
    *check = true;
}

static char *pdb_leaf(re_arena_t *a, const char *bin) {
    const char *base = re_path_basename_ptr(bin);
    size_t n = re_str(base).n;
    size_t dot = n;
    size_t i;
    char *out;
    for (i = 0; i < n; i++) {
        if (base[i] == '.')
            dot = i;
    }
    out = (char *)re_arena_alloc(a, dot + 5u);
    if (!out)
        return NULL;
    if (dot)
        memcpy(out, base, dot);
    memcpy(out + dot, ".pdb", 4u);
    out[dot + 4u] = '\0';
    return out;
}

static re_err_code_t open_path(const char *path, const uint8_t *guid, uint32_t age, bool check,
                               bool force, re_image_t *im, re_arena_t *a, re_pdb_t *out,
                               bool *opened) {
    re_file_t f;
    re_err_code_t e;
    *opened = false;
    if (!path || !path[0])
        return RE_E_NOTFOUND;
    e = re_file_open(path, a, &f);
    if (e != RE_OK)
        return e;
    *opened = true;
    e = re_pdb_read(f.whole, guid, age, check, force, im, a, out);
    re_file_close(&f);
    return e;
}

static re_err_code_t search_dirs(const re_pdb_where_t *w, const char *leaf, const uint8_t *guid,
                                 uint32_t age, bool check, re_image_t *im, re_arena_t *a,
                                 re_pdb_t *out, bool *opened) {
    size_t i;
    if (!w->cfg)
        return RE_E_NOTFOUND;
    for (i = 0; i < RE_VEC_LEN(&w->cfg->search_paths); i++) {
        re_str_t sp = RE_VEC_AT(&w->cfg->search_paths, re_str_t, i);
        char *dir = re_arena_strndup(a, sp.p, sp.n);
        char *cand = re_path_join(a, dir, leaf);
        re_err_code_t e = open_path(cand, guid, age, check, w->force, im, a, out, opened);
        if (*opened)
            return e;
    }
    return RE_E_NOTFOUND;
}

static void not_found(const re_pdb_where_t *w, re_pdb_t *out) {
    re_pdb_init(out);
    if (w->interactive && w->cfg && w->cfg->pdb_ask)
        out->status = RE_PDB_ASK;
    else
        out->status = RE_PDB_NOT_FOUND;
}

re_err_code_t re_pdb_load(const re_pdb_where_t *where, re_image_t *im, re_arena_t *a,
                          re_pdb_t *out) {
    const uint8_t *guid = NULL;
    uint32_t age = 0;
    bool check = false;
    bool opened = false;
    re_err_code_t e;
    re_pdb_init(out);
    if (!where || !a) {
        out->status = RE_PDB_NOT_FOUND;
        return RE_E_NOTFOUND;
    }
    identity(im, &guid, &age, &check);
    if (where->explicit_path) {
        e = open_path(where->explicit_path, guid, age, check, where->force, im, a, out, &opened);
        if (!opened)
            not_found(where, out);
        return opened ? e : RE_E_NOTFOUND;
    }
    if (im && im->pdb.present && im->pdb.path.p) {
        char *p = re_arena_strndup(a, im->pdb.path.p, im->pdb.path.n);
        e = open_path(p, guid, age, check, where->force, im, a, out, &opened);
        if (opened)
            return e;
    }
    if (where->binary_path) {
        char *leaf = pdb_leaf(a, where->binary_path);
        char *dir = re_path_dirname(a, where->binary_path);
        e = open_path(re_path_join(a, dir, leaf), guid, age, check, where->force, im, a, out,
                      &opened);
        if (opened)
            return e;
        e = search_dirs(where, leaf, guid, age, check, im, a, out, &opened);
        if (opened)
            return e;
    }
    not_found(where, out);
    return RE_E_NOTFOUND;
}
