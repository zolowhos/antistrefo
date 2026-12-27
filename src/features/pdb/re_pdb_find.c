// re_pdb_find.c - search the paths a PDB is allowed to come from.
// Module: feature (C11).
// Owns: the RSDS path, the files beside the binary, and the local symbol folders.
// Depends: re_pdb.h, re_path. A path that leaves this machine is never opened.
#include "features/pdb/re_pdb.h"

#include "utils/mem/re_buf.h"
#include "utils/sys/re_path.h"
#include "utils/text/re_strbuf.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    const re_pdb_where_t *w;
    re_image_t *im;
    re_arena_t *a;
    re_pdb_t *out;
    const uint8_t *guid;
    uint32_t age;
    bool check;
    re_pdb_status_t seen;
    const char *bin_leaf;
    const char *pdb_leaf;
    const char *store_leaf;
} hunt_t;

static void identity(hunt_t *h) {
    if (!h->im || !h->im->pdb.present)
        return;
    h->guid = h->im->pdb.guid;
    h->age = h->im->pdb.age;
    h->check = true;
}

static char *with_pdb_ext(re_arena_t *a, const char *bin) {
    const char *base = re_path_basename_ptr(bin);
    size_t n = re_str(base).n;
    size_t dot = n;
    re_strbuf_t b;
    for (size_t i = 0; i < n; i++) {
        if (base[i] == '.')
            dot = i;
    }
    re_strbuf_init(&b, a);
    if (!re_strbuf_append(&b, base, dot) || !re_strbuf_puts(&b, ".pdb"))
        return NULL;
    return re_strbuf_detach(&b);
}

static bool is_local(const char *p) {
#if defined(_WIN32)
    return re_path_is_abs(p) && !re_path_is_sep(p[0]);
#else
    return re_path_is_abs(p) && p[0] == RE_PATH_SEP && p[1] != RE_PATH_SEP;
#endif
}

static const char *stated_leaf(const hunt_t *h) {
    re_str_t leaf;
    if (!h->check || !h->im->pdb.path.p)
        return NULL;
    leaf = re_str(re_path_basename_ptr(h->im->pdb.path.p));
    if (leaf.n == 0 || re_str_find_cstr(leaf, ":", 0) >= 0 || re_str_eq_cstr(leaf, ".") ||
        re_str_eq_cstr(leaf, ".."))
        return NULL;
    return leaf.p;
}

static char *store_leaf(const hunt_t *h) {
    const uint8_t *g = h->guid;
    re_strbuf_t b;
    if (!g || !h->pdb_leaf)
        return NULL;
    re_strbuf_init(&b, h->a);
    if (!re_strbuf_appendf(&b, "%s/%02X%02X%02X%02X%02X%02X%02X%02X", h->pdb_leaf, g[3], g[2], g[1],
                           g[0], g[5], g[4], g[7], g[6]))
        return NULL;
    for (int i = 8; i < 16; i++) {
        if (!re_strbuf_appendf(&b, "%02X", g[i]))
            return NULL;
    }
    if (!re_strbuf_appendf(&b, "%X/%s", h->age, h->pdb_leaf))
        return NULL;
    return re_strbuf_detach(&b);
}

static bool try_path(hunt_t *h, const char *path) {
    re_file_t f;
    re_err_code_t e;
    if (!path || !path[0] || re_file_open(path, h->a, &f) != RE_OK)
        return false;
    e = h->w->names_only
            ? re_pdb_read_names(f.whole, h->guid, h->age, h->check, h->w->force, h->im, h->a,
                                h->out)
            : re_pdb_read(f.whole, h->guid, h->age, h->check, h->w->force, h->im, h->a, h->out);
    re_file_close(&f);
    if (e != RE_OK && h->seen != RE_PDB_MISMATCH)
        h->seen = h->out->status;
    return e == RE_OK;
}

static bool try_dir(hunt_t *h, const char *dir) {
    if (!dir)
        return false;
    if (h->store_leaf && try_path(h, re_path_join(h->a, dir, h->store_leaf)))
        return true;
    if (h->pdb_leaf && try_path(h, re_path_join(h->a, dir, h->pdb_leaf)))
        return true;
    return h->bin_leaf && try_path(h, re_path_join(h->a, dir, h->bin_leaf));
}

static bool try_config(hunt_t *h) {
    const re_config_t *cfg = h->w->cfg;
    for (size_t i = 0; cfg && i < RE_VEC_LEN(&cfg->search_paths); i++) {
        re_str_t sp = RE_VEC_AT(&cfg->search_paths, re_str_t, i);
        if (try_dir(h, re_arena_strndup(h->a, sp.p, sp.n)))
            return true;
    }
    return false;
}

static bool try_symbol_path(hunt_t *h) {
    const char *env = getenv("_NT_SYMBOL_PATH");
    re_str_t s = re_str(env ? env : "");
    size_t from = 0;
    for (size_t i = 0; i <= s.n; i++) {
        const char *dir;
        if (i < s.n && s.p[i] != ';' && s.p[i] != '*')
            continue;
        dir = re_arena_strndup(h->a, s.p + from, i - from);
        from = i + 1u;
        if (dir && is_local(dir) && try_dir(h, dir))
            return true;
    }
    return false;
}

static bool try_default(hunt_t *h, const char *var, const char *tail) {
    const char *root = getenv(var);
    re_strbuf_t b;
    if (!root || !root[0])
        return false;
    re_strbuf_init(&b, h->a);
    if (!re_strbuf_puts(&b, root) || !re_strbuf_puts(&b, tail))
        return false;
    root = re_strbuf_detach(&b);
    return is_local(root) && try_dir(h, root);
}

static bool hunt(hunt_t *h) {
    const re_pdb_where_t *w = h->w;
    if (w->explicit_path)
        return try_path(h, w->explicit_path);
    if (h->check && h->im->pdb.path.p && is_local(h->im->pdb.path.p) &&
        try_path(h, h->im->pdb.path.p))
        return true;
    if (!w->binary_path)
        return false;
    h->bin_leaf = with_pdb_ext(h->a, w->binary_path);
    h->pdb_leaf = stated_leaf(h);
    h->store_leaf = store_leaf(h);
    return try_dir(h, re_path_dirname(h->a, w->binary_path)) || try_config(h) ||
           (h->check && (try_symbol_path(h) || try_default(h, "SystemDrive", "/symbols") ||
                         try_default(h, "ProgramData", "/Dbg/sym")));
}

re_err_code_t re_pdb_load(const re_pdb_where_t *where, re_image_t *im, re_arena_t *a,
                          re_pdb_t *out) {
    hunt_t h;
    re_pdb_init(out);
    if (!where || !a) {
        out->status = RE_PDB_NOT_FOUND;
        return RE_E_NOTFOUND;
    }
    memset(&h, 0, sizeof(h));
    h.w = where;
    h.im = im;
    h.a = a;
    h.out = out;
    identity(&h);
    if (hunt(&h))
        return RE_OK;
    re_pdb_init(out);
    out->status = h.seen;
    if (h.seen != RE_PDB_NONE)
        return RE_E_MALFORMED;
    out->status =
        where->interactive && where->cfg && where->cfg->pdb_ask ? RE_PDB_ASK : RE_PDB_NOT_FOUND;
    return RE_E_NOTFOUND;
}
