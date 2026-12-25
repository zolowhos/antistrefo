// re_algo.c - finds constant tables and says which functions use them.
// Module: feature (C11).
// Owns: the lookup of four bytes at every position, the table compare, and the report order.
// Depends: re_algo_priv.h, re_image, re_xref.
#include "features/algo/re_algo_priv.h"

#include <string.h>

#include "utils/text/re_str.h"

const char *re_algo_how_name(uint8_t how) {
    static const char *const kNames[] = {"table", "constants", "instructions"};
    return how < 3 ? kNames[how] : "unknown";
}

static int by_four(const void *x, const void *y, void *ctx) {
    const re_algo_key_t *a = x, *b = y;
    (void)ctx;
    if (a->four != b->four)
        return a->four < b->four ? -1 : 1;
    if (a->wide != b->wide) // the longer value first: a short one may be half of it
        return a->wide ? -1 : 1;
    if (a->row != b->row)
        return a->row < b->row ? -1 : 1;
    return (int)a->value - (int)b->value;
}

bool re_algo_index(re_algo_index_t *ix, re_vec_t *keys, re_arena_t *a) {
    re_vec_sort(keys, by_four, NULL);
    ix->n = RE_VEC_LEN(keys);
    ix->keys = RE_VEC_PTR(keys, re_algo_key_t, 0);
    ix->map = re_arena_calloc(a, 1, 65536 / 8);
    for (size_t i = 0; ix->map && i < ix->n; i++) {
        uint32_t h = re_algo_hash(ix->keys[i].four);
        ix->map[h >> 3] |= (uint8_t)(1u << (h & 7));
    }
    return ix->map != NULL;
}

size_t re_algo_find(const re_algo_index_t *ix, uint32_t four) {
    size_t lo = 0, hi = ix->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ix->keys[mid].four < four)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < ix->n && ix->keys[lo].four == four ? lo : ix->n;
}

// A table row found in the file. n is how much was compared, which settles which of two
// rows that start alike is the right one.
typedef struct {
    uint64_t va;
    uint16_t row;
    uint8_t n;
} found_t;

static int by_place(const void *x, const void *y, void *ctx) {
    const found_t *a = x, *b = y;
    (void)ctx;
    if (a->va != b->va)
        return a->va < b->va ? -1 : 1;
    if (a->n != b->n)
        return a->n > b->n ? -1 : 1;
    return (int)a->row - (int)b->row;
}

static void compare(const re_algo_index_t *ix, re_span_t s, size_t at, uint64_t va, re_arena_t *a,
                    re_vec_t *found) {
    uint32_t four = re_algo_le32(s.p + at);
    for (size_t k = re_algo_find(ix, four); k < ix->n && ix->keys[k].four == four; k++) {
        const re_algo_key_t *key = &ix->keys[k];
        const re_algo_table_t *t = &re_algo_known[key->row];
        if (at < (size_t)key->back + t->lead)
            continue;
        size_t from = at - key->back;
        if (from + t->n > s.n || memcmp(s.p + from, re_algo_bytes + t->at, t->n) != 0)
            continue;
        found_t f = {va + from - t->lead, key->row, t->n};
        RE_VEC_PUSH(found, a, f);
    }
}

static bool shown_elsewhere(const re_vec_t *found, const char *algo) {
    for (size_t i = 0; i < RE_VEC_LEN(found); i++) {
        const re_algo_table_t *t = &re_algo_known[RE_VEC_PTR(found, found_t, i)->row];
        if (!t->weak && re_str_eq_cstr(re_str(t->algo), algo))
            return true;
    }
    return false;
}

// Two rows can describe one table: a short table is the start of a longer one, and the
// values of one format can turn up inside another table of the same algorithm.
static void keep_best(re_vec_t *found, re_arena_t *a, re_vec_t *out) {
    uint64_t start = 0, end = 0;
    const char *algo = "";
    re_vec_sort(found, by_place, NULL);
    for (size_t i = 0; i < RE_VEC_LEN(found); i++) {
        const found_t *f = RE_VEC_PTR(found, found_t, i);
        const re_algo_table_t *t = &re_algo_known[f->row];
        if (end && (f->va == start || (f->va < end && re_str_eq_cstr(re_str(t->algo), algo))))
            continue;
        start = f->va;
        end = f->va + t->lead + t->n;
        algo = t->algo;
        if (t->weak && !shown_elsewhere(found, t->algo))
            continue;
        re_algo_hit_t hit = {t->algo, t->kind, t->what, f->va, t->size, 0, NULL, RE_ALGO_TABLE};
        RE_VEC_PUSH(out, a, hit);
    }
}

size_t re_algo_tables(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    re_vec_t keys, found;
    re_algo_index_t ix;
    re_vec_init(out, sizeof(re_algo_hit_t));
    re_vec_init(&keys, sizeof(re_algo_key_t));
    re_vec_init(&found, sizeof(found_t));
    for (size_t i = 0; i < re_algo_n_tables; i++) {
        const re_algo_table_t *t = &re_algo_known[i];
        re_algo_key_t k = {re_algo_le32(re_algo_bytes + t->at + t->key), (uint16_t)i, 0, t->key,
                           false};
        RE_VEC_PUSH(&keys, a, k);
    }
    if (!re_algo_index(&ix, &keys, a))
        return 0;
    for (uint16_t i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *sec = re_image_sec(im, i);
        re_span_t s = re_span_sub(im->bytes, sec->off, sec->raw_n);
        for (size_t at = 0; at + 4 <= s.n; at++) {
            if (re_algo_maybe(&ix, re_algo_le32(s.p + at)))
                compare(&ix, s, at, sec->va, a, &found);
        }
    }
    keep_best(&found, a, out);
    return RE_VEC_LEN(out);
}

// Append text as part of an identifier, up to a remark in brackets when plain is set.
static size_t put_word(const char *text, bool plain, char *out, size_t n, size_t cap) {
    for (size_t i = 0; text[i] && !(plain && text[i] == '(') && n + 1 < cap; i++) {
        char c = text[i];
        bool word = (c >= '0' && c <= '9') || (re_char_lower(c) >= 'a' && re_char_lower(c) <= 'z');
        if (word)
            out[n++] = c;
        else if (n && out[n - 1] != '_')
            out[n++] = '_';
    }
    return n;
}

size_t re_algo_label(const re_vec_t *tables, uint64_t va, char *out, size_t cap) {
    size_t lo = 0, hi = tables ? RE_VEC_LEN(tables) : 0, n = 0, end = hi;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_PTR(tables, re_algo_hit_t, mid)->va < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < end && RE_VEC_PTR(tables, re_algo_hit_t, lo)->va == va && cap) {
        const re_algo_hit_t *h = RE_VEC_PTR(tables, re_algo_hit_t, lo);
        n = put_word(h->algo, false, out, n, cap);
        if (n && out[n - 1] != '_' && n + 1 < cap)
            out[n++] = '_';
        n = put_word(h->what, true, out, n, cap);
        while (n && out[n - 1] == '_')
            n--;
        out[n] = '\0';
    }
    return n;
}

// The functions that reach into the table, each once.
static void users_of(re_algo_hit_t *hit, const re_fscan_t *scan, const re_xrefset_t *xs,
                     re_arena_t *a) {
    re_vec_t refs;
    re_vec_init(&refs, sizeof(uint32_t));
    size_t n = re_xref_into(xs, a, hit->va, hit->size, 0, &refs);
    uint32_t *funcs = n ? re_arena_calloc(a, n, sizeof(*funcs)) : NULL;
    for (size_t i = 0; funcs && i < n; i++) {
        const re_xref_t *r = RE_VEC_PTR(&xs->fwd, re_xref_t, RE_VEC_AT(&refs, uint32_t, i));
        long f = re_func_index_of(scan, r->from);
        bool known = f < 0;
        for (uint32_t k = 0; k < hit->n_funcs && !known; k++)
            known = funcs[k] == (uint32_t)f;
        if (!known)
            funcs[hit->n_funcs++] = (uint32_t)f;
    }
    hit->funcs = funcs;
}

void re_algo_push(re_arena_t *a, re_vec_t *out, re_algo_hit_t hit, uint32_t func) {
    // Two rules can tell the same thing in two ways. Functions come one after the other.
    for (size_t i = RE_VEC_LEN(out); i-- > 0;) {
        const re_algo_hit_t *h = RE_VEC_PTR(out, re_algo_hit_t, i);
        if (h->how != hit.how || h->n_funcs != 1 || h->funcs[0] != func)
            break;
        if (re_str_eq_cstr(re_str(h->algo), hit.algo) && re_str_eq_cstr(re_str(h->what), hit.what))
            return;
    }
    uint32_t *one = re_arena_alloc(a, sizeof(*one));
    if (!one)
        return;
    *one = func;
    hit.funcs = one;
    hit.n_funcs = 1;
    RE_VEC_PUSH(out, a, hit);
}

int re_algo_by_func(const void *x, const void *y, void *ctx) {
    const re_algo_seen_t *a = x, *b = y;
    (void)ctx;
    if (a->func != b->func)
        return a->func < b->func ? -1 : 1;
    if (a->rule != b->rule)
        return a->rule < b->rule ? -1 : 1;
    if (a->va != b->va)
        return a->va < b->va ? -1 : 1;
    return (int)a->value - (int)b->value;
}

uint64_t re_algo_decoded(const re_code_t *code, const re_func_t *f, const re_algo_seen_t *s,
                         size_t n, uint64_t *first) {
    uint64_t mask = 0, at = f->va;
    for (size_t i = 0; i < n && at < f->va + f->size;) {
        re_insn_t in;
        size_t len = re_code_insn(code, at, &in) && in.size ? in.size : 1;
        while (i < n && s[i].va < at + len) {
            if (len > 1 && s[i].va >= at + s[i].after && s[i].va + s[i].len <= at + len &&
                (!s[i].op || (RE_INSN_MAP(&in) > 1u && RE_INSN_OPCODE(&in) == s[i].op))) {
                *first = mask ? *first : at;
                mask |= 1ull << s[i].value;
            }
            i++;
        }
        at += len;
    }
    return mask;
}

static int by_algo(const void *x, const void *y, void *ctx) {
    const re_algo_hit_t *a = x, *b = y;
    (void)ctx;
    int c = re_str_icmp(re_str(a->algo), re_str(b->algo));
    if (c)
        return c;
    if (a->va != b->va)
        return a->va < b->va ? -1 : 1;
    return re_str_icmp(re_str(a->what), re_str(b->what));
}

size_t re_algo_scan(const re_code_t *code, const re_fscan_t *scan, const re_xrefset_t *xs,
                    re_arena_t *a, re_vec_t *out) {
    re_algo_tables(code->image, a, out);
    for (size_t i = 0; i < RE_VEC_LEN(out); i++)
        users_of(RE_VEC_PTR(out, re_algo_hit_t, i), scan, xs, a);
    re_algo_values_in(code, scan, a, out);
    re_algo_insns_in(code, scan, a, out);
    re_vec_sort(out, by_algo, NULL);
    return RE_VEC_LEN(out);
}
