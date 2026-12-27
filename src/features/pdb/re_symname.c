// re_symname.c - put stated names on the functions the scan found.
// Module: feature (C11).
// Owns: which symbols may name a function, and which existing names they replace.
// Depends: re_symname.h, re_seeds, re_demangle, re_config. The caller's image stays as it is.
#include "features/pdb/re_symname.h"

#include "features/code/re_seeds.h"
#include "features/lib/re_demangle.h"
#include "features/pe/re_coff.h"
#include "utils/sys/re_config.h"

#include <string.h>

typedef struct {
    re_fscan_t *scan;
    re_arena_t *a;
    re_arena_t scratch;
    const char *module;
} namer_t;

static void open_namer(namer_t *w, re_fscan_t *scan, re_arena_t *a, const char *module) {
    w->scan = scan;
    w->a = a;
    w->module = module;
    re_arena_init(&w->scratch, 0);
}

static re_str_t readable(namer_t *w, re_str_t name) {
    re_str_t text;
    char *kept;
    if (name.p[0] != '?')
        return name;
    re_arena_reset(&w->scratch);
    if (!re_demangle_msvc_name(&w->scratch, name.p, name.n, &text))
        return name;
    kept = re_arena_strndup(w->a, text.p, text.n);
    return kept ? re_strn(kept, text.n) : name;
}

static size_t put_name(namer_t *w, uint64_t va, re_str_t name) {
    re_fscan_t *scan = w->scan;
    long idx = va && name.n ? re_func_index_of(scan, va) : -1;
    re_func_t *f;
    if (idx < 0)
        return 0;
    f = RE_VEC_PTR(&scan->funcs, re_func_t, (size_t)idx);
    if (f->va != va || (f->name.n && !re_name_is_seed(f->module)))
        return 0;
    f->name = readable(w, name);
    f->module = re_str(w->module);
    return 1;
}

static bool own_symbols(const re_image_t *im, re_arena_t *a, re_image_t *out) {
    if (!im || im->kind != RE_IMAGE_PE)
        return false;
    *out = *im;
    re_vec_init(&out->symbols, sizeof(re_image_sym_t));
    memset(&out->pdb, 0, sizeof(out->pdb));
    re_coff_apply(out, a);
    return true;
}

static size_t name_symbols(const re_image_t *im, re_fscan_t *scan, re_arena_t *a) {
    namer_t w;
    size_t named = 0;
    open_namer(&w, scan, a, "");
    for (size_t i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->kind == 1u)
            named += put_name(&w, s->va, s->name);
    }
    re_arena_free(&w.scratch);
    return named;
}

size_t re_symname_image(const re_image_t *im, re_fscan_t *scan, re_arena_t *a) {
    re_image_t own;
    return own_symbols(im, a, &own) ? name_symbols(&own, scan, a) : 0;
}

size_t re_symname_pdb(const re_pdb_t *pdb, re_fscan_t *scan, re_arena_t *a) {
    namer_t w;
    size_t named = 0;
    if (pdb->status != RE_PDB_OK)
        return 0;
    open_namer(&w, scan, a, RE_SYMNAME_MODULE_PDB);
    for (size_t i = 0; i < RE_VEC_LEN(&pdb->publics); i++) {
        const re_pdb_pub_t *s = RE_VEC_PTR(&pdb->publics, re_pdb_pub_t, i);
        named += put_name(&w, s->va, s->name);
    }
    for (size_t i = 0; i < RE_VEC_LEN(&pdb->procs); i++) {
        const re_pdb_proc_t *s = RE_VEC_PTR(&pdb->procs, re_pdb_proc_t, i);
        named += put_name(&w, s->va, s->name);
    }
    re_arena_free(&w.scratch);
    return named;
}

size_t re_symname_apply(const re_image_t *im, const char *path, re_fscan_t *scan, re_arena_t *a) {
    char cpath[1024];
    re_image_t own;
    re_pdb_t pdb;
    re_pdb_where_t where;
    re_config_t cfg;
    size_t named;
    if (!RE_VEC_LEN(&scan->funcs) || !own_symbols(im, a, &own))
        return 0;
    named = name_symbols(&own, scan, a);
    if (!path || !own.pdb.present)
        return named;
    memset(&where, 0, sizeof(where));
    re_config_init(&cfg);
    if (re_config_default_path(cpath, sizeof(cpath)))
        re_config_load(&cfg, cpath, a);
    where.binary_path = path;
    where.cfg = &cfg;
    where.names_only = true;
    re_pdb_load(&where, &own, a, &pdb);
    return named + re_symname_pdb(&pdb, scan, a);
}
