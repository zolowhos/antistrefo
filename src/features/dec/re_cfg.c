// re_cfg.c - the decompiler's blocks as a graph a reader can follow.
// Module: feature (C11).
// Owns: terminator classification, and the edge list.
// Depends: re_cfg.h, re_dcx (the walk and the block boundaries), re_jtable, re_vec.
#include "features/dec/re_cfg.h"

#include "features/dec/core/re_dcx.h"

#include <string.h>

const char *re_cfg_term_name(uint8_t term) {
    static const char *const kNames[] = {"fall",     "call", "cond",    "jump", "ret",
                                         "indirect", "cut",  "unknown", NULL};
    return term < 8 ? kNames[term] : "unknown";
}

const char *re_cfg_edge_name(uint8_t kind) {
    static const char *const kNames[] = {"fall", "taken", "tail", "case"};
    return kind < 4 ? kNames[kind] : "fall";
}

// Index of the block whose bytes hold va, or -1 when none does. A branch into the middle
// of a block is reported against the block that contains it rather than dropped, because
// an edge that exists but resolves to the wrong block is still a real edge and hiding it
// would lose a path. An address outside every block is no block's, however near one is.
static int32_t block_of(const dx_fn_t *x, uint64_t va) {
    uint32_t lo = 0;
    uint32_t hi = x->nreal;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (x->b[mid].va <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo && va < x->b[lo - 1].end ? (int32_t)(lo - 1) : -1;
}

// How a block stops, read off the last instruction of it. is_return is checked
// before is_branch because a ret is not a branch, and a call before both because
// a call ends a block in the walk even though control returns to the next one.
static uint8_t classify(const re_insn_t *last, bool *has_target, uint64_t *target) {
    *has_target = false;
    *target = 0;
    if (!last)
        return RE_CFG_TERM_UNKNOWN;
    if (last->is_return)
        return RE_CFG_TERM_RET;
    if (last->is_call)
        return RE_CFG_TERM_CALL;
    if (last->is_branch) {
        if (!last->is_conditional && !last->has_target)
            return RE_CFG_TERM_INDIRECT;
        if (last->is_conditional && !last->has_target)
            return RE_CFG_TERM_UNKNOWN;
        *has_target = true;
        *target = last->target;
        return last->is_conditional ? RE_CFG_TERM_COND : RE_CFG_TERM_JUMP;
    }
    // Not a terminator, so either another block starts here or the walk stopped short.
    // Only the caller knows where the blocks start, so the weaker claim is made.
    return RE_CFG_TERM_CUT;
}

static void add_edge(re_cfg_t *o, re_arena_t *a, uint32_t from, int32_t to, uint8_t kind) {
    re_cfg_edge_t e;
    e.from = from;
    e.to = to;
    e.kind = kind;
    // A tail call has no destination by definition, so it is not an unresolved
    // edge. Counting it as one would report a known outcome as a failure.
    if (to < 0 && kind != RE_CFG_EDGE_TAIL)
        o->n_unresolved++;
    RE_VEC_PUSH(&o->edges, a, e);
}

// One edge per block the table reaches, in table order, however many entries name it. An
// entry that is not the start of a block here is a hole: the entry count is where the
// table stopped looking like one, and a table runs on into whatever the compiler put
// after it, so such an entry is no evidence of a path.
static void link_cases(re_cfg_t *o, const dx_fn_t *x, uint32_t from, uint64_t at, re_arena_t *a) {
    const re_jtable_t *t = dx_table_at(x, at);
    uint8_t *seen = t ? (uint8_t *)re_arena_calloc(x->a, x->nreal, 1) : NULL;
    for (uint32_t i = 0; seen && i < t->count; i++) {
        uint32_t to = dx_block_at(x, re_jtable_target(x->code, t, i));
        if (to == DX_NONE || seen[to])
            continue;
        seen[to] = 1;
        add_edge(o, a, from, (int32_t)to, RE_CFG_EDGE_CASE);
    }
}

// The successors of block k, whose last instruction is last. A branch that leaves the
// function is a tail call rather than an edge to a block that does not exist. A block
// goes on into the one at its end when its last instruction lets control through. When
// nothing was decoded there, a conditional branch still has that second way out, so it
// is listed as unresolved; any other block just ends, and its terminator says how.
static void link_block(re_cfg_t *o, const dx_fn_t *x, uint32_t k, const re_insn_t *last,
                       re_arena_t *a) {
    re_cfg_block_t *b = RE_VEC_PTR(&o->blocks, re_cfg_block_t, k);
    int32_t next = block_of(x, x->b[k].end);
    if (b->has_target)
        add_edge(o, a, k, b->external ? -1 : block_of(x, b->target),
                 b->external ? RE_CFG_EDGE_TAIL : RE_CFG_EDGE_TAKEN);
    if (b->term == RE_CFG_TERM_INDIRECT)
        link_cases(o, x, k, last->addr, a);
    if (last->is_conditional || (next >= 0 && !dx_ends_block(x, last))) {
        add_edge(o, a, k, next, RE_CFG_EDGE_FALL);
        if (b->term == RE_CFG_TERM_CUT)
            b->term = RE_CFG_TERM_FALL;
    }
}

// Every block, then every edge, since an edge may name a block that comes later. Returns
// false when the arena ran out, and then the graph holds what was built so far.
static bool fill(re_cfg_t *o, const dx_fn_t *x, re_arena_t *a) {
    const re_func_t *f = x->f;
    for (uint32_t k = 0; k < x->nreal; k++) {
        const dx_block_t *p = &x->b[k];
        re_cfg_block_t b;
        b.va = p->va;
        b.size = (uint32_t)(p->end - p->va);
        b.n_insns = p->i1 - p->i0;
        b.term = classify(RE_VEC_PTR(&x->insns, re_insn_t, p->i1 - 1), &b.has_target, &b.target);
        b.external = b.has_target && (b.target < f->va || b.target >= f->va + f->size);
        if (!RE_VEC_PUSH(&o->blocks, a, b))
            return false;
    }
    for (uint32_t k = 0; k < x->nreal; k++) {
        link_block(o, x, k, RE_VEC_PTR(&x->insns, re_insn_t, x->b[k].i1 - 1), a);
        uint8_t term = RE_VEC_AT(&o->blocks, re_cfg_block_t, k).term;
        if (term == RE_CFG_TERM_UNKNOWN || term == RE_CFG_TERM_CUT)
            o->n_unknown++;
    }
    return true;
}

bool re_cfg_build(const re_decomp_t *d, const re_func_t *f, re_cfg_t *out) {
    dx_fn_t x;
    dx_cache_t cache;
    re_decomp_t in;
    re_arena_t work;
    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    re_vec_init(&out->blocks, sizeof(re_cfg_block_t));
    re_vec_init(&out->edges, sizeof(re_cfg_edge_t));
    if (!d || !d->code || !d->arena || !f)
        return false;
    // Looking into callees takes far more memory than the graph does, and none of it
    // outlives this call.
    re_arena_init(&work, RE_ARENA_DEFAULT_BLOCK);
    in = *d;
    in.arena = &work;
    dx_init(&x, &cache, &in, f);
    // A scan that stopped at its instruction ceiling only guessed where f ends, unless the
    // unwind table states it.
    if (dx_cut(&x))
        out->truncated = !fill(out, &x, d->arena) ||
                         (f->flags & (RE_FUNC_TRUNC | RE_FUNC_UNWIND)) == RE_FUNC_TRUNC;
    re_arena_free(&work);
    return RE_VEC_LEN(&out->blocks) > 0;
}

size_t re_cfg_first_edge(const re_cfg_t *g, size_t from) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(&g->edges);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_AT(&g->edges, re_cfg_edge_t, mid).from < from)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
