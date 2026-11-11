// re_hl_cfg.c - an uncapped CFG and its dominator tree.
// Module: feature (C11).
// Owns: successors, predecessors, the visited bitmap, and immediate dominators.
// Depends: re_hl.h. The bitmap is one byte per block. No block cap.
#include "features/hl/re_hl.h"

#include <string.h>

static bool push_u(re_vec_t *v, re_arena_t *a, uint32_t x) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++) {
        if (RE_VEC_AT(v, uint32_t, i) == x)
            return true;
    }
    return RE_VEC_PUSH(v, a, x);
}

static bool add_succ(re_hl_cfg_t *g, re_arena_t *a, uint32_t from, uint32_t to) {
    if (to >= g->n)
        return true;
    return push_u(&g->blk[from].succ, a, to);
}

static bool term(const re_ir_func_t *f, re_hl_cfg_t *g, re_arena_t *a, uint32_t bi) {
    const re_ir_block_t *b = &f->blocks[bi];
    const re_ir_op_t *op;
    if (!b->n_ops)
        return bi + 1u < g->n ? add_succ(g, a, bi, bi + 1u) : true;
    op = &b->ops[b->n_ops - 1u];
    if (op->op == RE_OP_BRANCH)
        return add_succ(g, a, bi, op->extra);
    if (op->op == RE_OP_CBRANCH) {
        if (!add_succ(g, a, bi, op->extra))
            return false;
        return bi + 1u < g->n ? add_succ(g, a, bi, bi + 1u) : true;
    }
    if (op->op == RE_OP_RETURN)
        return true;
    return bi + 1u < g->n ? add_succ(g, a, bi, bi + 1u) : true;
}

static bool invert(re_hl_cfg_t *g, re_arena_t *a) {
    for (uint32_t i = 0; i < g->n; i++) {
        for (size_t s = 0; s < RE_VEC_LEN(&g->blk[i].succ); s++) {
            uint32_t to = RE_VEC_AT(&g->blk[i].succ, uint32_t, s);
            if (!push_u(&g->blk[to].pred, a, i))
                return false;
        }
    }
    return true;
}

typedef struct {
    uint32_t b;
    uint32_t i;
} fr_t;

static bool walk(re_hl_cfg_t *g, re_arena_t *a) {
    fr_t *st = (fr_t *)re_arena_alloc(a, (size_t)g->n * sizeof(fr_t));
    uint32_t *post = (uint32_t *)re_arena_alloc(a, (size_t)g->n * sizeof(uint32_t));
    uint32_t sp = 0;
    uint32_t np = 0;
    if (!st || !post || !g->n)
        return false;
    g->seen[0] = 1;
    st[sp].b = 0;
    st[sp].i = 0;
    sp++;
    while (sp) {
        fr_t *fr = &st[sp - 1u];
        re_vec_t *suc = &g->blk[fr->b].succ;
        if (fr->i < RE_VEC_LEN(suc)) {
            uint32_t s = RE_VEC_AT(suc, uint32_t, fr->i);
            fr->i++;
            if (!g->seen[s]) {
                g->seen[s] = 1;
                st[sp].b = s;
                st[sp].i = 0;
                sp++;
            }
        } else {
            post[np++] = fr->b;
            sp--;
        }
    }
    g->n_rpo = np;
    for (uint32_t i = 0; i < np; i++)
        g->rpo[i] = post[np - 1u - i];
    return true;
}

static uint32_t meet(const re_hl_cfg_t *g, const uint32_t *idx, uint32_t a, uint32_t b) {
    while (a != b) {
        while (idx[a] > idx[b])
            a = g->idom[a];
        while (idx[b] > idx[a])
            b = g->idom[b];
    }
    return a;
}

static uint32_t first_pred(const re_hl_cfg_t *g, uint32_t b) {
    for (size_t i = 0; i < RE_VEC_LEN(&g->blk[b].pred); i++) {
        uint32_t p = RE_VEC_AT(&g->blk[b].pred, uint32_t, i);
        if (g->idom[p] != g->n)
            return p;
    }
    return g->n;
}

static bool idom(re_hl_cfg_t *g, re_arena_t *a) {
    uint32_t *idx = (uint32_t *)re_arena_alloc(a, (size_t)g->n * sizeof(uint32_t));
    bool changed = true;
    uint32_t guard = 0;
    if (!idx)
        return false;
    for (uint32_t i = 0; i < g->n; i++) {
        g->idom[i] = g->n;
        idx[i] = g->n;
    }
    for (uint32_t i = 0; i < g->n_rpo; i++)
        idx[g->rpo[i]] = i;
    g->idom[g->rpo[0]] = g->rpo[0];
    while (changed && guard++ < g->n * g->n) {
        changed = false;
        for (uint32_t i = 1; i < g->n_rpo; i++) {
            uint32_t b = g->rpo[i];
            uint32_t n = first_pred(g, b);
            if (n == g->n)
                continue;
            for (size_t p = 0; p < RE_VEC_LEN(&g->blk[b].pred); p++) {
                uint32_t q = RE_VEC_AT(&g->blk[b].pred, uint32_t, p);
                if (q != n && g->idom[q] != g->n)
                    n = meet(g, idx, n, q);
            }
            if (g->idom[b] != n) {
                g->idom[b] = n;
                changed = true;
            }
        }
    }
    return guard <= g->n * g->n;
}

bool re_hl_cfg(const re_ir_func_t *f, re_hl_cfg_t *out, re_arena_t *a) {
    memset(out, 0, sizeof(*out));
    if (!f || !f->n_blocks)
        return false;
    out->n = (uint32_t)f->n_blocks;
    out->blk = (re_hl_blk_t *)re_arena_calloc(a, out->n, sizeof(re_hl_blk_t));
    out->seen = (uint8_t *)re_arena_calloc(a, out->n, 1);
    out->rpo = (uint32_t *)re_arena_alloc(a, (size_t)out->n * sizeof(uint32_t));
    out->idom = (uint32_t *)re_arena_alloc(a, (size_t)out->n * sizeof(uint32_t));
    if (!out->blk || !out->seen || !out->rpo || !out->idom)
        return false;
    for (uint32_t i = 0; i < out->n; i++) {
        re_vec_init(&out->blk[i].succ, sizeof(uint32_t));
        re_vec_init(&out->blk[i].pred, sizeof(uint32_t));
        if (!term(f, out, a, i))
            return false;
    }
    return invert(out, a) && walk(out, a) && idom(out, a);
}
