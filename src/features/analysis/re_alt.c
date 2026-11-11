// re_alt.c - load, save, and apply user function renames from .alt sidecars.
// Module: feature (C11).
// Owns: the RVA-keyed map and the line format "0xRVA=name".
// Depends: re_alt.h, re_buf, re_hex, re_strbuf. No heap outside the arena.
#include "features/analysis/re_alt.h"

#include "utils/mem/re_buf.h"
#include "utils/text/re_hex.h"

#include <stdio.h>
#include <string.h>

static int cmp_ent(const void *pa, const void *pb, void *ctx) {
    const re_alt_ent_t *a = (const re_alt_ent_t *)pa;
    const re_alt_ent_t *b = (const re_alt_ent_t *)pb;
    (void)ctx;
    if (a->rva != b->rva)
        return a->rva < b->rva ? -1 : 1;
    if (a->kind != b->kind)
        return a->kind < b->kind ? -1 : 1;
    if (a->aux != b->aux)
        return a->aux < b->aux ? -1 : 1;
    return 0;
}

void re_alt_init(re_alt_t *m, re_arena_t *a) {
    memset(m, 0, sizeof(*m));
    m->arena = a;
    re_vec_init(&m->ents, sizeof(re_alt_ent_t));
}

char *re_alt_sidecar(re_arena_t *a, const char *bin_path) {
    re_str_t p = re_str(bin_path);
    char *out;
    if (!a || !p.n)
        return NULL;
    out = (char *)re_arena_alloc(a, p.n + 5u);
    if (!out)
        return NULL;
    memcpy(out, p.p, p.n);
    memcpy(out + p.n, ".alt", 5);
    return out;
}

static bool name_ok(re_str_t n) {
    if (n.n == 0 || n.n > RE_ALT_NAME_MAX)
        return false;
    for (size_t i = 0; i < n.n; i++) {
        unsigned char c = (unsigned char)n.p[i];
        if (c < 0x20u || c == 0x7fu || c == '=')
            return false;
    }
    return true;
}

static bool parse_u32(re_str_t s, uint32_t *out) {
    uint64_t acc = 0;
    uint64_t mul = 10;
    size_t i = 0;
    if (s.n > 2 && s.p[0] == '0' && (s.p[1] == 'x' || s.p[1] == 'X')) {
        mul = 16;
        i = 2;
    }
    if (i >= s.n)
        return false;
    for (; i < s.n; i++) {
        int d = re_hex_val(s.p[i]);
        if (d < 0 || (uint64_t)d >= mul)
            return false;
        acc = acc * mul + (uint64_t)d;
        if (acc > 0xffffffffull)
            return false;
    }
    *out = (uint32_t)acc;
    return true;
}

static long find_key(const re_alt_t *m, uint8_t kind, uint32_t rva, uint32_t aux) {
    re_alt_ent_t key;
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(&m->ents);
    memset(&key, 0, sizeof(key));
    key.kind = kind;
    key.rva = rva;
    key.aux = aux;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const re_alt_ent_t *e = RE_VEC_PTR(&m->ents, re_alt_ent_t, mid);
        int c = cmp_ent(&key, e, NULL);
        if (c < 0)
            hi = mid;
        else if (c > 0)
            lo = mid + 1;
        else
            return (long)mid;
    }
    return -1;
}

const re_alt_ent_t *re_user_find(const re_alt_t *m, uint8_t kind, uint32_t rva, uint32_t aux) {
    long i = m ? find_key(m, kind, rva, aux) : -1;
    return i < 0 ? NULL : RE_VEC_PTR(&m->ents, re_alt_ent_t, (size_t)i);
}

const re_alt_ent_t *re_alt_find(const re_alt_t *m, uint32_t rva) {
    return re_user_find(m, RE_USER_RENAME, rva, 0);
}

static void erase_at(re_alt_t *m, size_t idx) {
    size_t n = RE_VEC_LEN(&m->ents);
    size_t esz = m->ents.esz;
    if (idx + 1u < n)
        memmove(m->ents.base + idx * esz, m->ents.base + (idx + 1u) * esz, (n - idx - 1u) * esz);
    m->ents.len = n - 1u;
}

static bool text_ok(re_str_t n, size_t cap) {
    if (n.n == 0 || n.n > cap)
        return false;
    for (size_t i = 0; i < n.n; i++) {
        unsigned char c = (unsigned char)n.p[i];
        if (c < 0x20u || c == 0x7fu)
            return false;
    }
    return true;
}

static bool dup_text(re_alt_t *m, re_str_t n, re_str_t *out) {
    re_str_t t = re_str_trim(n);
    if (t.n == 0) {
        *out = t;
        return true;
    }
    t = re_strn(re_arena_strndup(m->arena, t.p, t.n), t.n);
    if (!t.p)
        return false;
    *out = t;
    return true;
}

bool re_user_set(re_alt_t *m, uint8_t kind, uint32_t rva, uint32_t aux, re_str_t name,
                 re_str_t extra) {
    long idx;
    re_alt_ent_t e;
    re_str_t nm;
    re_str_t ex;
    size_t cap = kind == RE_USER_RENAME ? RE_ALT_NAME_MAX : RE_USER_TEXT_MAX;
    if (!m || !m->arena || kind > RE_USER_COMMENT)
        return false;
    nm = re_str_trim(name);
    ex = re_str_trim(extra);
    idx = find_key(m, kind, rva, aux);
    if (nm.n == 0) {
        if (idx >= 0)
            erase_at(m, (size_t)idx);
        return true;
    }
    if (!text_ok(nm, cap) || (ex.n && !text_ok(ex, cap)))
        return false;
    if (kind == RE_USER_RENAME && !name_ok(nm))
        return false;
    memset(&e, 0, sizeof(e));
    e.kind = kind;
    e.rva = rva;
    e.aux = aux;
    if (!dup_text(m, nm, &e.name) || !dup_text(m, ex, &e.extra) || !e.name.p)
        return false;
    if (idx >= 0) {
        *RE_VEC_PTR(&m->ents, re_alt_ent_t, (size_t)idx) = e;
        return true;
    }
    if (RE_VEC_LEN(&m->ents) >= RE_ALT_MAX_ENTS)
        return false;
    if (!RE_VEC_PUSH(&m->ents, m->arena, e))
        return false;
    re_vec_sort(&m->ents, cmp_ent, NULL);
    return true;
}

bool re_alt_set(re_alt_t *m, uint32_t rva, re_str_t name) {
    return re_user_set(m, RE_USER_RENAME, rva, 0, name, re_str(""));
}

static bool parse_line(re_alt_t *m, re_str_t line) {
    size_t eq = 0;
    uint32_t rva = 0;
    line = re_str_trim(line);
    if (line.n == 0 || line.p[0] == '#')
        return true;
    while (eq < line.n && line.p[eq] != '=')
        eq++;
    if (eq >= line.n)
        return false;
    if (!parse_u32(re_str_trim(re_strn(line.p, eq)), &rva))
        return false;
    return re_alt_set(m, rva, re_str_trim(re_strn(line.p + eq + 1, line.n - eq - 1)));
}

bool re_alt_load(re_alt_t *m, const char *bin_path) {
    char *side;
    re_file_t f;
    re_str_t text;
    size_t i = 0;
    if (!m || !bin_path)
        return false;
    side = re_alt_sidecar(m->arena, bin_path);
    if (!side)
        return false;
    if (re_file_open(side, m->arena, &f) != RE_OK)
        return true;
    text = re_strn((const char *)f.whole.p, f.whole.n);
    while (i < text.n) {
        size_t start = i;
        while (i < text.n && text.p[i] != '\n' && text.p[i] != '\r')
            i++;
        if (!parse_line(m, re_strn(text.p + start, i - start))) {
            re_file_close(&f);
            return false;
        }
        if (i < text.n && text.p[i] == '\r')
            i++;
        if (i < text.n && text.p[i] == '\n')
            i++;
    }
    re_file_close(&f);
    return true;
}

bool re_alt_save(const re_alt_t *m, const char *bin_path) {
    char path[1024];
    FILE *fp;
    re_str_t p;
    if (!m || !bin_path)
        return false;
    p = re_str(bin_path);
    if (p.n + 4u >= sizeof(path))
        return false;
    memcpy(path, p.p, p.n);
    memcpy(path + p.n, ".alt", 5);
    fp = fopen(path, "wb");
    if (!fp)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&m->ents); i++) {
        const re_alt_ent_t *e = RE_VEC_PTR(&m->ents, re_alt_ent_t, i);
        if (fprintf(fp, "0x%x=%.*s\n", e->rva, (int)e->name.n, e->name.p) < 0) {
            fclose(fp);
            return false;
        }
    }
    return fclose(fp) == 0;
}

static bool kind_drops_text(uint8_t kind) {
    return kind == RE_USER_VARTYPE || kind == RE_USER_PROTO || kind == RE_USER_STRUCT ||
           kind == RE_USER_UNION || kind == RE_USER_ENUM;
}

bool re_user_text_stale(const re_alt_t *m, const re_xrefset_t *xs, uint64_t base,
                        const re_func_t *f) {
    size_t i;
    if (!m || !f)
        return false;
    for (i = 0; i < RE_VEC_LEN(&m->ents); i++) {
        const re_alt_ent_t *e = RE_VEC_PTR(&m->ents, re_alt_ent_t, i);
        size_t n;
        size_t k;
        if (!kind_drops_text(e->kind))
            continue;
        if (e->rva == f->rva)
            return true;
        if (e->kind != RE_USER_PROTO || !xs)
            continue;
        n = re_xref_to_count(xs, base + e->rva);
        for (k = 0; k < n; k++) {
            const re_xref_t *x = re_xref_to_at(xs, base + e->rva, k);
            if (x && x->from >= f->va && x->from < f->va + f->size)
                return true;
        }
    }
    return false;
}

size_t re_alt_apply(re_fscan_t *scan, const re_alt_t *m) {
    size_t n = 0;
    if (!scan || !m)
        return 0;
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&scan->funcs, re_func_t, i);
        const re_alt_ent_t *e = re_alt_find(m, f->rva);
        if (!e)
            continue;
        f->name = e->name;
        f->module = re_str("alt");
        n++;
    }
    return n;
}

static bool parse_addr_tok(re_str_t s, const re_pe_t *pe, uint64_t *va_out) {
    uint64_t acc = 0;
    uint64_t mul = 10;
    size_t i = 0;
    if (s.n > 2 && s.p[0] == '0' && (s.p[1] == 'x' || s.p[1] == 'X')) {
        mul = 16;
        i = 2;
    }
    if (i >= s.n)
        return false;
    for (; i < s.n; i++) {
        int d = re_hex_val(s.p[i]);
        if (d < 0 || (uint64_t)d >= mul)
            return false;
        acc = acc * mul + (uint64_t)d;
    }
    if (acc >= pe->image_base && (acc - pe->image_base) < pe->size_of_image)
        *va_out = acc;
    else
        *va_out = pe->image_base + acc;
    return true;
}

static void fmt_sub(char *dst, size_t cap, uint64_t va) {
    size_t n = 0;
    if (cap < 5)
        return;
    dst[n++] = 's';
    dst[n++] = 'u';
    dst[n++] = 'b';
    dst[n++] = '_';
    for (int i = 15; i >= 0 && n + 1 < cap; i--)
        dst[n++] = re_hex_nibble((uint8_t)((va >> (unsigned)(i * 4)) & 0xfu));
    dst[n] = '\0';
}

bool re_alt_resolve(const re_fscan_t *scan, const re_pe_t *pe, re_str_t target, uint32_t *rva_out) {
    uint64_t va = 0;
    long idx;
    target = re_str_trim(target);
    if (!scan || !pe || !rva_out || target.n == 0)
        return false;
    if (parse_addr_tok(target, pe, &va)) {
        idx = re_func_index_of(scan, va);
        if (idx >= 0) {
            *rva_out = re_func_at(scan, (size_t)idx)->rva;
            return true;
        }
        if (va >= pe->image_base) {
            *rva_out = (uint32_t)(va - pe->image_base);
            return true;
        }
    }
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        const re_func_t *f = re_func_at(scan, i);
        char syn[40];
        if (f->name.n && re_str_eq(f->name, target)) {
            *rva_out = f->rva;
            return true;
        }
        fmt_sub(syn, sizeof(syn), f->va);
        if (re_str_ieq_cstr(target, syn)) {
            *rva_out = f->rva;
            return true;
        }
    }
    return false;
}
