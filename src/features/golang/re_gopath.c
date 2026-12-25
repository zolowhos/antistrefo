// re_gopath.c - names from the pclntab, and the function starts those names are.
// Module: feature (C11).
// Owns: the scan the analysis pass calls, and the seed of missing starts.
// Depends: re_gopath.h, re_golay, re_pcln, re_goname, re_func. A refused table
//           leaves the caller's vector unchanged.
#include "features/golang/re_gopath.h"

#include "features/golang/abi/re_goname.h"
#include "features/golang/pcln/re_golay.h"
#include "features/golang/pcln/re_pcln.h"

#include <string.h>

static void fill_info(const re_go_head_t *h, size_t n, size_t named, bool trunc, uint64_t text,
                      re_goinfo_t *info) {
    if (!info)
        return;
    info->version = h->names_only ? 0u : h->ver;
    info->ptr_size = h->ptr;
    info->n_funcs = n;
    info->n_named = named;
    info->text_start = text;
    info->truncated = trunc;
    info->magic = h->magic;
    info->quantum = h->quantum;
    info->names_only = h->names_only;
    info->types_unavailable = h->names_only || h->ver == 12u;
    info->pcln_off = h->at;
}

bool re_gopath_scan(re_span_t img, uint64_t text_start, uint64_t text_end, uint64_t entry_va,
                    re_arena_t *a, re_vec_t *out, re_goinfo_t *info) {
    re_go_head_t h;
    re_vec_t funcs;
    size_t i;
    size_t named = 0;
    size_t keep = out ? out->len : 0;
    bool trunc = false;
    if (info)
        memset(info, 0, sizeof(*info));
    if (!out || !a || !re_span_valid(img) || text_end <= text_start)
        return false;
    if (!re_golay_find(img, &h))
        return false;
    re_vec_init(&funcs, sizeof(re_gofunc_t));
    if (!re_pcln_read(img, &h, text_start, text_end, entry_va, a, &funcs, NULL)) {
        re_vec_truncate(out, keep);
        return false;
    }
    for (i = 0; i < RE_VEC_LEN(&funcs); i++) {
        const re_gofunc_t *fn = RE_VEC_PTR(&funcs, re_gofunc_t, i);
        re_gosym_t s;
        re_go_name_t nm;
        if (RE_VEC_LEN(out) >= RE_GO_MAX) {
            trunc = true;
            break;
        }
        re_go_name_split(fn->name, &nm);
        s.va = fn->va;
        s.name = fn->name;
        s.flags = nm.flags;
        if (!RE_VEC_PUSH(out, a, s)) {
            re_vec_truncate(out, keep);
            return false;
        }
        if (s.name.n)
            named++;
    }
    fill_info(&h, RE_VEC_LEN(&funcs), named, trunc, text_start, info);
    return true;
}

static int go_cmp_va(const void *a, const void *b, void *ctx) {
    const re_func_t *fa = a;
    const re_func_t *fb = b;
    (void)ctx;
    if (fa->va < fb->va)
        return -1;
    if (fa->va > fb->va)
        return 1;
    return 0;
}

static bool already(const re_fscan_t *scan, size_t n, uint64_t va) {
    size_t i = 0;
    while (i < n && RE_VEC_PTR(&scan->funcs, re_func_t, i)->va < va)
        i++;
    return i < n && RE_VEC_PTR(&scan->funcs, re_func_t, i)->va == va;
}

bool re_go_seed(re_fscan_t *scan, const re_vec_t *syms, uint64_t text_end, re_arena_t *a) {
    size_t orig;
    size_t i;
    if (!scan || !syms || !a)
        return false;
    orig = RE_VEC_LEN(&scan->funcs);
    for (i = 0; i < RE_VEC_LEN(syms); i++) {
        const re_gosym_t *g = RE_VEC_PTR(syms, re_gosym_t, i);
        const re_gosym_t *nx =
            i + 1u < RE_VEC_LEN(syms) ? RE_VEC_PTR(syms, re_gosym_t, i + 1u) : NULL;
        re_func_t f;
        uint64_t end;
        if (already(scan, orig, g->va))
            continue;
        memset(&f, 0, sizeof(f));
        f.va = g->va;
        f.name = g->name;
        f.module = re_str("go");
        end = nx && nx->va > g->va ? nx->va : text_end;
        if (end <= g->va)
            end = g->va + 1u;
        f.size = end - g->va > 0xffffffffu ? 0xffffffffu : (uint32_t)(end - g->va);
        if (!RE_VEC_PUSH(&scan->funcs, a, f))
            return false;
    }
    re_vec_sort(&scan->funcs, go_cmp_va, NULL);
    for (i = 0; i + 1u < RE_VEC_LEN(&scan->funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&scan->funcs, re_func_t, i);
        re_func_t *n = RE_VEC_PTR(&scan->funcs, re_func_t, i + 1u);
        if (n->va > f->va && f->va + f->size > n->va)
            f->size = (uint32_t)(n->va - f->va);
    }
    re_func_link(scan);
    return true;
}
