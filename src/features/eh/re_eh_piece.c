// re_eh_piece.c - the pieces of one image: collected, given a parent, numbered.
// Module: feature (C11).
// Owns: the 64-bit unwind walk, and which function a shared table belongs to.
// Depends: re_eh_piece.h, re_eh_table.h. The 32-bit walk is re_eh_x86.c.
#include "features/eh/re_eh_piece.h"

#include "features/eh/re_eh_priv.h"
#include "features/eh/re_eh_table.h"

// A piece nested deeper than this is a table that points at itself.
#define EHP_DEPTH 16

static int cmp_u64(uint64_t a, uint64_t b) {
    return a < b ? -1 : a > b ? 1 : 0;
}

static int by_va(const void *pa, const void *pb, void *ctx) {
    const re_eh_piece_t *a = (const re_eh_piece_t *)pa;
    const re_eh_piece_t *b = (const re_eh_piece_t *)pb;
    int d = cmp_u64(a->va, b->va);
    (void)ctx;
    return d ? d : cmp_u64(a->parent, b->parent);
}

static int by_parent(const void *pa, const void *pb, void *ctx) {
    const re_eh_piece_t *a = (const re_eh_piece_t *)pa;
    const re_eh_piece_t *b = (const re_eh_piece_t *)pb;
    int d = cmp_u64(a->parent, b->parent);
    if (!d)
        d = (int)a->kind - (int)b->kind;
    return d ? d : by_va(pa, pb, ctx);
}

static re_eh_piece_t *find(const re_vec_t *v, uint64_t va) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(v);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (RE_VEC_PTR(v, re_eh_piece_t, mid)->va < va)
            lo = mid + 1u;
        else
            hi = mid;
    }
    if (lo < RE_VEC_LEN(v) && RE_VEC_PTR(v, re_eh_piece_t, lo)->va == va)
        return RE_VEC_PTR(v, re_eh_piece_t, lo);
    return NULL;
}

// A C++ table is shared: a function and each of its catch bodies point at the same one,
// so the walk meets every piece once per user. The user that is no piece itself is the
// function; without one, some other piece, which leads there.
static bool merge(const re_vec_t *raw, re_arena_t *a, re_vec_t *out) {
    size_t len = RE_VEC_LEN(raw);
    for (size_t i = 0; i < len;) {
        re_eh_piece_t p = RE_VEC_AT(raw, re_eh_piece_t, i);
        uint64_t other = 0;
        uint64_t owner = 0;
        for (; i < len && RE_VEC_PTR(raw, re_eh_piece_t, i)->va == p.va; i++) {
            uint64_t up = RE_VEC_PTR(raw, re_eh_piece_t, i)->parent;
            if (!owner && !find(raw, up))
                owner = up;
            else if (!other && up != p.va)
                other = up;
        }
        p.parent = owner ? owner : other;
        if (p.parent && !RE_VEC_PUSH(out, a, p))
            return false;
    }
    return true;
}

// A piece can have pieces: a catch body with a try of its own has its own table. All of
// them are named after the function, so each climbs to a parent that is not a piece.
static void climb(re_vec_t *v) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++) {
        re_eh_piece_t *p = RE_VEC_PTR(v, re_eh_piece_t, i);
        const re_eh_piece_t *up = find(v, p->parent);
        for (int k = 0; up && k < EHP_DEPTH; k++) {
            p->parent = up->parent;
            up = find(v, p->parent);
        }
    }
}

static void number(re_vec_t *v) {
    re_vec_sort(v, by_parent, NULL);
    for (size_t i = 1; i < RE_VEC_LEN(v); i++) {
        const re_eh_piece_t *b = RE_VEC_PTR(v, re_eh_piece_t, i - 1u);
        re_eh_piece_t *p = RE_VEC_PTR(v, re_eh_piece_t, i);
        if (p->parent == b->parent && p->kind == b->kind)
            p->ordinal = b->ordinal + 1u;
    }
    re_vec_sort(v, by_va, NULL);
}

// The language data behind one unwind entry says what it is only by its own contents:
// the address of a C++ table, or a scope table where it stands.
static void x64_entry(re_eh_tab_t *t, const re_pe_t *pe, const re_pe_unwind_t *u) {
    uint64_t off = 0;
    uint32_t info = 0;
    if (!re_eh_pe_data(t->im, u->unwind, &off) || !re_rd32(t->im->bytes, off, &info))
        return;
    t->parent = pe->image_base + re_pe_unwind_fn_begin(u);
    if (re_eh_tab_magic(t, t->im->base + info))
        (void)re_eh_tab_cxx(t, t->im->base + info);
    else if (!re_eh_tab_cxx4(t, t->im->base + info))
        (void)re_eh_tab_seh(t, off);
}

bool re_eh_pieces(const re_code_t *c, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out) {
    const re_pe_t *pe = re_code_pe(c);
    re_eh_tab_t t;
    re_vec_t raw;
    re_vec_init(out, sizeof(re_eh_piece_t));
    if (!pe)
        return true;
    re_vec_init(&raw, sizeof(re_eh_piece_t));
    t.code = c;
    t.im = c->image;
    t.a = a;
    t.out = &raw;
    t.parent = 0;
    t.wide = pe->pe32plus;
    if (t.wide) {
        for (size_t i = 0; i < RE_VEC_LEN(&pe->unwind); i++)
            x64_entry(&t, pe, RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i));
    } else if (scan) {
        re_eh_x86_pieces(&t, scan);
    }
    re_vec_sort(&raw, by_va, NULL);
    if (!merge(&raw, a, out))
        return false;
    climb(out);
    number(out);
    return true;
}

const char *re_ehp_name(uint8_t kind) {
    static const char *const kName[RE_EHP_KINDS] = {"catch", "dtor",   "filt",
                                                    "fin",   "except", "ehhandler"};
    return kind < RE_EHP_KINDS ? kName[kind] : "eh";
}
