// re_func_stated.c - functions the exception table states and every walk ran across.
// Module: feature (C11).
// Owns: re_walk_stated, which walks each of them again and hands it its own transfers.
// Depends: re_func_priv.h, re_pe. Takes only ranges behind one another, so it stays linear.
#include "features/code/re_func_priv.h"

#include "features/pe/re_pe.h"

static bool is_known(const re_vec_t *funcs, uint64_t va) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(funcs);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_PTR(funcs, re_func_t, mid)->va < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < RE_VEC_LEN(funcs) && RE_VEC_PTR(funcs, re_func_t, lo)->va == va;
}

// Walk one function whose bytes other records claimed, as if they were free. The claims are
// put back after it, or a later pass would take what this walk stepped over for a gap.
static void walk_again(walk_t *w, uint64_t start, uint64_t end) {
    re_code_t *c = w->code;
    uint64_t lo, hi;
    uint64_t *was;
    re_func_t f;
    if (!re_code_index(c, start, &lo) || !re_code_index(c, end - 1u, &hi) ||
        hi - lo != end - 1u - start || hi >= c->n_code)
        return; // it leaves the section it starts in
    was = (uint64_t *)re_arena_memdup(w->a, c->bits + (lo >> 6), ((hi >> 6) - (lo >> 6) + 1u) * 8u);
    if (!was)
        return;
    for (uint64_t i = lo; i <= hi; i++)
        c->bits[i >> 6] &= ~((uint64_t)1 << (i & 63u));
    re_walk_func(w, start, &f);
    for (uint64_t i = lo >> 6; i <= hi >> 6; i++)
        c->bits[i] |= was[i - (lo >> 6)];
    if (f.n_insns)
        re_walk_keep(w, &f);
}

static int cmp_u64(const void *a, const void *b, void *ctx) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    (void)ctx;
    return x < y ? -1 : x > y;
}

static bool has_u64(const re_vec_t *v, uint64_t x) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(v);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_AT(v, uint64_t, mid) < x)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < RE_VEC_LEN(v) && RE_VEC_AT(v, uint64_t, lo) == x;
}

// One instruction makes one transfer. Those the new walks met belong to them now, so the
// records of the walks that ran across the same instructions go.
static void hand_over(walk_t *w, re_vec_t *edges, const re_vec_t *met) {
    re_vec_t from;
    size_t kept = 0;
    re_vec_init(&from, sizeof(uint64_t));
    for (size_t i = 0; i < RE_VEC_LEN(met); i++)
        re_walk_push(w->a, &from, RE_VEC_PTR(met, re_edge_t, i)->from);
    re_vec_sort(&from, cmp_u64, NULL);
    for (size_t i = 0; i < RE_VEC_LEN(edges); i++) {
        re_edge_t e = RE_VEC_AT(edges, re_edge_t, i);
        if (!has_u64(&from, e.from))
            RE_VEC_AT(edges, re_edge_t, kept++) = e;
    }
    re_vec_truncate(edges, kept);
    for (size_t i = 0; i < RE_VEC_LEN(met); i++)
        RE_VEC_PUSH(edges, w->a, RE_VEC_AT(met, re_edge_t, i));
}

size_t re_walk_stated(walk_t *w) {
    const re_pe_t *pe = re_code_pe(w->code);
    const re_pe_unwind_t *prev = NULL;
    re_vec_t *out = w->out, *edges = w->edges;
    re_vec_t fresh, met;
    uint64_t past = 0; // the end of the last one walked here
    if (!pe)
        return 0;
    re_vec_init(&fresh, sizeof(re_func_t));
    re_vec_init(&met, sizeof(re_edge_t));
    w->out = &fresh;
    w->edges = &met;
    for (size_t i = 0; i < RE_VEC_LEN(&pe->unwind) && !w->truncated; i++) {
        const re_pe_unwind_t *u = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        uint64_t start = w->code->base + u->begin;
        uint64_t end = w->code->base + re_pe_unwind_fn_end(u);
        if (re_walk_over_budget(w))
            break;
        if (w->code->lim.deep && !re_fdeep_trusted(w, u, prev))
            continue;
        prev = u;
        if (re_pe_unwind_is_part(u) || start < past || end <= start ||
            !re_code_in_code(w->code, start) || re_code_hostile(w->code, start) ||
            is_known(out, start))
            continue;
        walk_again(w, start, end);
        past = end;
    }
    w->out = out;
    w->edges = edges;
    for (size_t i = 0; i < RE_VEC_LEN(&fresh); i++)
        re_walk_keep(w, RE_VEC_PTR(&fresh, re_func_t, i));
    if (RE_VEC_LEN(&fresh))
        hand_over(w, edges, &met);
    return RE_VEC_LEN(&fresh);
}
