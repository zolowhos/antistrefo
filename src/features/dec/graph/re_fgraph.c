// re_fgraph.c - copies the decompiler core's graph into plain tables.
// Module: feature (C11).
// Owns: re_fgraph.h: which blocks are kept, the edge kinds, and how each block ends.
// Depends: re_dcx.h, the core this folder's parent owns. Adds no edge the core has not.
#include "features/dec/graph/re_fgraph.h"

#include "features/dec/core/re_dcx.h"

#include <string.h>

// The blocks nearest the entry first, so a cut graph is still one connected picture.
// place[b] becomes the kept index in address order, or DX_NONE.
static uint32_t pick(const dx_fn_t *x, uint32_t entry, uint32_t cap, uint32_t *place,
                     uint32_t *queue) {
    uint32_t n = 0, kept = 0;
    for (uint32_t b = 0; b < x->nreal; b++)
        place[b] = DX_NONE;
    place[entry] = 0;
    queue[n++] = entry;
    for (uint32_t at = 0; at < n; at++)
        for (uint32_t i = 0; i < dx_nsucc(x, queue[at]) && n < cap; i++) {
            uint32_t s = dx_succ(x, queue[at], i);
            if (s >= x->nreal || place[s] != DX_NONE)
                continue;
            place[s] = 0;
            queue[n++] = s;
        }
    for (uint32_t b = 0; b < x->nreal; b++)
        if (place[b] != DX_NONE)
            place[b] = kept++;
    return kept;
}

static uint8_t ending_of(const dx_fn_t *x, const dx_block_t *b) {
    const re_insn_t *last = RE_VEC_PTR(&x->insns, re_insn_t, b->i1 - 1u);
    if (b->term == DX_T_RET)
        return (uint8_t)RE_FG_END_RET;
    if (b->term != DX_T_EXIT)
        return (uint8_t)RE_FG_END_NONE;
    if (last->is_branch && !last->is_call)
        return (uint8_t)(last->has_target || last->has_mem ? RE_FG_END_LEAVE : RE_FG_END_UNKNOWN);
    return (uint8_t)RE_FG_END_HALT;
}

static uint8_t kind_of(const dx_block_t *b, uint32_t i) {
    if (b->term == DX_T_SWITCH)
        return (uint8_t)RE_FG_CASE;
    if (b->term == DX_T_COND)
        return (uint8_t)(i == 0 ? RE_FG_TAKEN : RE_FG_NOT);
    return (uint8_t)RE_FG_FLOW;
}

// Several table entries that reach one block are one edge that counts them, so a dense
// switch is as many lines as it has destinations.
static bool merge_case(re_fgraph_t *g, size_t first, uint32_t to) {
    for (size_t i = first; i < RE_VEC_LEN(&g->edges); i++) {
        re_fg_edge_t *e = RE_VEC_PTR(&g->edges, re_fg_edge_t, i);
        if (e->to == to && e->kind == (uint8_t)RE_FG_CASE) {
            e->n_case++;
            return true;
        }
    }
    return false;
}

// Whether successor i of b is the first one that reaches its block.
static bool first_to(const dx_fn_t *x, uint32_t b, uint32_t i) {
    for (uint32_t k = 0; k < i; k++)
        if (dx_succ(x, b, k) == dx_succ(x, b, i))
            return false;
    return true;
}

static bool add_edges(re_fgraph_t *g, const dx_fn_t *x, uint32_t b, const uint32_t *place,
                      re_arena_t *a) {
    const dx_block_t *src = &x->b[b];
    re_fg_block_t *out = RE_VEC_PTR(&g->blocks, re_fg_block_t, place[b]);
    size_t first = RE_VEC_LEN(&g->edges);
    for (uint32_t i = 0; i < dx_nsucc(x, b); i++) {
        uint32_t s = dx_succ(x, b, i);
        re_fg_edge_t e = {place[b], 0, 0, kind_of(src, i)};
        if (s >= x->nreal) // a hole in the table, or a branch that leaves the function
            continue;
        if (place[s] == DX_NONE) {
            out->lost += first_to(x, b, i);
            continue;
        }
        e.to = place[s];
        if (e.kind == (uint8_t)RE_FG_CASE && merge_case(g, first, e.to))
            continue;
        e.n_case = e.kind == (uint8_t)RE_FG_CASE;
        if (!RE_VEC_PUSH(&g->edges, a, e))
            return false;
    }
    return true;
}

static bool copy_out(re_fgraph_t *g, const dx_fn_t *x, const uint32_t *place, re_arena_t *a) {
    for (uint32_t b = 0; b < x->nreal; b++) {
        const dx_block_t *src = &x->b[b];
        re_fg_block_t out = {src->va, src->end, src->i0, src->i1 - src->i0, 0, 0};
        if (place[b] == DX_NONE)
            continue;
        out.ending = ending_of(x, src);
        if (!RE_VEC_PUSH(&g->blocks, a, out))
            return false;
    }
    for (uint32_t b = 0; b < x->nreal; b++)
        if (place[b] != DX_NONE && !add_edges(g, x, b, place, a))
            return false;
    return true;
}

bool re_fgraph_build(const re_decomp_t *d, const re_func_t *f, size_t max_blocks, re_arena_t *a,
                     re_fgraph_t *out) {
    dx_fn_t x;
    dx_cache_t cache;
    uint32_t cap = max_blocks ? (uint32_t)max_blocks : RE_FGRAPH_MAX;
    memset(out, 0, sizeof(*out));
    re_vec_init(&out->insns, sizeof(re_insn_t));
    re_vec_init(&out->blocks, sizeof(re_fg_block_t));
    re_vec_init(&out->edges, sizeof(re_fg_edge_t));
    if (!d || !d->code || !d->code->dis || !f)
        return false;
    dx_init(&x, &cache, d, f);
    x.a = a;
    if (!dx_build(&x))
        return false;
    uint32_t entry = dx_block_at(&x, f->va);
    uint32_t *place = (uint32_t *)re_arena_alloc(a, 2u * (size_t)x.nreal * sizeof(uint32_t));
    if (entry == DX_NONE || !place)
        return false;
    uint32_t kept = pick(&x, entry, cap, place, place + x.nreal);
    if (!copy_out(out, &x, place, a))
        return false;
    out->insns = x.insns;
    out->entry = place[entry];
    out->n_all = x.nreal;
    out->truncated = kept < x.nreal;
    return true;
}

long re_fgraph_block_of(const re_fgraph_t *g, uint64_t va) {
    size_t lo = 0, hi = RE_VEC_LEN(&g->blocks);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        const re_fg_block_t *b = RE_VEC_PTR(&g->blocks, re_fg_block_t, mid);
        if (va < b->va)
            hi = mid;
        else if (va >= b->end)
            lo = mid + 1;
        else
            return (long)mid;
    }
    return -1;
}
