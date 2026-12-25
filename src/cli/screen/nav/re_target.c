// re_target.c - resolves addresses and names against the open analysis.
// Module: cli (C11).
// Owns: re_target.h.
// Depends: re_target.h, re_image, re_func, re_xref. Nothing here changes the analysis.
#include "cli/screen/nav/re_target.h"

#include "utils/text/re_hex.h"

#include <stdio.h>
#include <string.h>

long re_target_func(const re_fscan_t *scan, uint64_t va) {
    size_t lo = 0, hi = RE_VEC_LEN(&scan->funcs);
    while (lo < hi) { // the first function past va
        size_t mid = lo + (hi - lo) / 2;
        if (re_func_at(scan, mid)->va <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo && re_func_at(scan, lo - 1)->va == va)
        return (long)lo - 1;
    // Usually the one before it. A few more, because a shared tail makes bodies overlap.
    for (size_t back = 0; back < 16u && back < lo; back++) {
        const re_func_t *f = re_func_at(scan, lo - 1 - back);
        if (va < f->va + f->size)
            return (long)(lo - 1 - back);
    }
    return -1;
}

bool re_target_range(const re_analysis_t *an, uint64_t va, uint64_t *lo, uint64_t *hi,
                     char name[16]) {
    const re_image_t *im = &an->image;
    uint64_t first = UINT64_MAX, off = 0;
    for (uint16_t i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        uint64_t n = s ? (s->virt_n > s->raw_n ? s->virt_n : s->raw_n) : 0;
        if (!s || !s->va)
            continue;
        first = s->va < first ? s->va : first;
        if (va < s->va || va - s->va >= n)
            continue;
        *lo = s->va;
        *hi = s->va + n;
        memcpy(name, s->name, sizeof(s->name));
        name[15] = '\0';
        return true;
    }
    if (va < im->base || va >= first || first == UINT64_MAX || !re_image_va2off(im, va, &off))
        return false;
    *lo = im->base;
    *hi = first;
    memcpy(name, "headers", 8);
    return true;
}

re_target_t re_target_of(const re_analysis_t *an, uint64_t va) {
    re_target_t t = {va, -1, NULL, (uint8_t)RE_TGT_NONE};
    uint64_t lo, hi;
    char name[16];
    if (!va || !re_target_range(an, va, &lo, &hi, name))
        return t;
    t.imp = re_image_import_slot(&an->image, va);
    if (t.imp) {
        t.kind = (uint8_t)RE_TGT_IMPORT;
        return t;
    }
    t.func = an->has_code ? re_target_func(&an->scan, va) : -1;
    if (t.func < 0)
        t.kind = (uint8_t)RE_TGT_DATA;
    else if (re_func_at(&an->scan, (size_t)t.func)->va == va)
        t.kind = (uint8_t)RE_TGT_FUNC;
    else
        t.kind = (uint8_t)RE_TGT_CODE;
    return t;
}

static void put_name(char out[RE_TARGET_NAME], re_str_t s) {
    size_t n = s.n < RE_TARGET_NAME - 1u ? s.n : RE_TARGET_NAME - 1u;
    for (size_t i = 0; i < n; i++)
        out[i] = s.p[i] >= 0x20 && s.p[i] < 0x7f ? s.p[i] : '?';
    if (n < s.n)
        out[n - 1] = out[n - 2] = '.';
    out[n] = '\0';
}

void re_target_name(const re_analysis_t *an, uint64_t va, char out[RE_TARGET_NAME]) {
    re_target_t t = re_target_of(an, va);
    const char *pre = "unk_";
    if (t.kind == (uint8_t)RE_TGT_IMPORT) {
        if (t.imp->name.n)
            put_name(out, t.imp->name);
        else
            snprintf(out, RE_TARGET_NAME, "%.*s_%u", (int)(t.imp->dll.n < 40u ? t.imp->dll.n : 40u),
                     t.imp->dll.p ? t.imp->dll.p : "", (unsigned)t.imp->ordinal);
        return;
    }
    if (t.kind == (uint8_t)RE_TGT_FUNC) {
        const re_func_t *f = re_func_at(&an->scan, (size_t)t.func);
        if (f->name.n) {
            put_name(out, f->name);
            return;
        }
        pre = "sub_";
    } else if (t.kind == (uint8_t)RE_TGT_CODE) {
        pre = "loc_";
    } else if (t.kind == (uint8_t)RE_TGT_DATA) {
        const re_image_exp_t *x = re_image_export_at(&an->image, va);
        if (x && x->name.n) {
            put_name(out, x->name);
            return;
        }
        if (re_algo_label(&an->tables, va, out, RE_TARGET_NAME))
            return;
    }
    snprintf(out, RE_TARGET_NAME, "%s%llX", pre, (unsigned long long)va);
}

typedef struct cand {
    uint64_t va;
    const struct cand *next;
} cand_t;

static void add_name(re_nameidx_t *x, re_str_t name, uint64_t va) {
    if (!name.n || !va)
        return;
    cand_t *c = (cand_t *)re_arena_alloc(&x->arena, sizeof(*c));
    re_map_ent_t *e = re_map_find(&x->map, name.p, name.n, re_hash_str(name.p, name.n));
    if (!c)
        return;
    c->va = va;
    c->next = e ? (const cand_t *)e->val : NULL;
    for (const cand_t *k = c->next; k; k = k->next)
        if (k->va == va)
            return;
    if (e)
        e->val = c;
    else
        re_map_put(&x->map, name.p, name.n, c);
}

void re_nameidx_free(re_nameidx_t *x) {
    if (x->ready)
        re_arena_free(&x->arena);
    x->ready = false;
}

void re_nameidx_build(re_nameidx_t *x, const re_analysis_t *an) {
    re_nameidx_free(x);
    re_arena_init(&x->arena, 1u << 18);
    re_map_init(&x->map, &x->arena, 0);
    x->ready = true;
    for (size_t i = 0; an->has_code && i < RE_VEC_LEN(&an->scan.funcs); i++)
        add_name(x, re_func_at(&an->scan, i)->name, re_func_at(&an->scan, i)->va);
    for (size_t i = 0; i < RE_VEC_LEN(&an->image.imports); i++) {
        const re_image_imp_t *m = RE_VEC_PTR(&an->image.imports, re_image_imp_t, i);
        add_name(x, m->name, m->slot);
    }
    for (size_t i = 0; i < RE_VEC_LEN(&an->image.exports); i++) {
        const re_image_exp_t *e = RE_VEC_PTR(&an->image.exports, re_image_exp_t, i);
        if (!an->has_pe || !re_pe_export_forwarder(&an->pe, (uint32_t)(e->va - an->image.base)).n)
            add_name(x, e->name, e->va);
    }
    for (size_t i = 0; i < RE_VEC_LEN(&an->tables); i++) {
        char label[RE_TARGET_NAME];
        uint64_t va = RE_VEC_PTR(&an->tables, re_algo_hit_t, i)->va;
        size_t n = re_algo_label(&an->tables, va, label, sizeof(label));
        add_name(x, re_strn(re_arena_strndup(&x->arena, label, n), n), va);
    }
}

// The number in a name made from an address, when that is all the name is.
static bool made_name(const char *s, size_t n, uint64_t *va) {
    static const char *const kPre[] = {"sub_",  "loc_",   "unk_",   "off_",    "byte_",
                                       "word_", "dword_", "qword_", "xmmword_"};
    re_str_t t = re_strn(s, n);
    for (size_t i = 0; i < sizeof(kPre) / sizeof(kPre[0]); i++) {
        size_t at = re_str(kPre[i]).n;
        uint64_t v = 0;
        if (!re_str_starts_cstr(t, kPre[i]) || n == at || n - at > 16u)
            continue;
        for (; at < n && re_hex_val(s[at]) >= 0; at++)
            v = (v << 4) | (uint64_t)re_hex_val(s[at]);
        if (at < n)
            return false;
        *va = v;
        return true;
    }
    return false;
}

static bool refers(const re_analysis_t *an, const re_func_t *in, uint64_t va) {
    size_t n = re_xref_to_count(&an->xs, va);
    for (size_t i = 0; i < n; i++) {
        const re_xref_t *r = re_xref_to_at(&an->xs, va, i);
        if (r && r->from >= in->va && r->from < in->va + in->size)
            return true;
    }
    return false;
}

bool re_nameidx_find(const re_nameidx_t *x, const re_analysis_t *an, const re_func_t *in,
                     const char *s, size_t n, uint64_t *va) {
    static const char kImp[] = "__imp_";
    const cand_t *c, *only = NULL;
    size_t hits = 0;
    bool slot = false;
    if (made_name(s, n, va))
        return re_target_of(an, *va).kind != (uint8_t)RE_TGT_NONE;
    if (!x->ready)
        return false;
    c = (const cand_t *)re_map_get(&x->map, s, n);
    if (!c && n > sizeof(kImp) - 1u && !memcmp(s, kImp, sizeof(kImp) - 1u)) {
        slot = true;
        c = (const cand_t *)re_map_get(&x->map, s + sizeof(kImp) - 1u, n - (sizeof(kImp) - 1u));
    }
    for (const cand_t *k = c; k; k = k->next)
        if (!slot || re_image_import_slot(&an->image, k->va))
            only = k, hits++;
    if (hits > 1 && in) {
        hits = 0;
        for (const cand_t *k = c; k; k = k->next)
            if ((!slot || re_image_import_slot(&an->image, k->va)) && refers(an, in, k->va))
                only = k, hits++;
    }
    if (hits != 1)
        return false;
    *va = only->va;
    return true;
}

bool re_target_parse(const re_nameidx_t *x, const re_analysis_t *an, const char *s, uint64_t *va) {
    re_str_t t = re_str_trim(re_str(s ? s : ""));
    uint64_t v = 0;
    size_t i = re_str_istarts_cstr(t, "0x") ? 2u : 0u;
    if (!t.n)
        return false;
    if (re_nameidx_find(x, an, NULL, t.p, t.n, va))
        return true;
    if (i == t.n || t.n - i > 16u)
        return false;
    for (; i < t.n && re_hex_val(t.p[i]) >= 0; i++)
        v = (v << 4) | (uint64_t)re_hex_val(t.p[i]);
    if (i < t.n)
        return false;
    if (re_target_of(an, v).kind == (uint8_t)RE_TGT_NONE)
        v += an->image.base;
    if (re_target_of(an, v).kind == (uint8_t)RE_TGT_NONE)
        return false;
    *va = v;
    return true;
}
