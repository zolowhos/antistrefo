// re_hl_ssa.c - dominance frontiers and phi nodes for one function.
// Module: feature (C11).
// Owns: phis for registers, flags, stack slots, and the memory token.
// Depends: re_hl.h. A phi that does not fit its inputs is an error, not a drop.
#include "features/hl/re_hl.h"

#include <string.h>

typedef struct {
    uint16_t space;
    uint16_t offset;
    uint16_t size;
    re_vec_t defs; // uint32_t block index
} hl_var_t;

static bool def_space(uint8_t space) {
    return space == RE_SPACE_REG || space == RE_SPACE_FLAG || space == RE_SPACE_STACK;
}

static hl_var_t *find_var(re_vec_t *vars, uint16_t space, uint16_t off) {
    for (size_t i = 0; i < RE_VEC_LEN(vars); i++) {
        hl_var_t *v = RE_VEC_PTR(vars, hl_var_t, i);
        if (v->space == space && v->offset == off)
            return v;
    }
    return NULL;
}

static bool note(re_vec_t *vars, re_arena_t *a, uint16_t space, uint16_t off, uint16_t sz,
                 uint32_t bi) {
    hl_var_t *v = find_var(vars, space, off);
    hl_var_t neu;
    uint32_t b = bi;
    if (!v) {
        memset(&neu, 0, sizeof(neu));
        neu.space = space;
        neu.offset = off;
        neu.size = sz;
        re_vec_init(&neu.defs, sizeof(uint32_t));
        if (!RE_VEC_PUSH(vars, a, neu))
            return false;
        v = find_var(vars, space, off);
    }
    for (size_t i = 0; i < RE_VEC_LEN(&v->defs); i++) {
        if (RE_VEC_AT(&v->defs, uint32_t, i) == bi)
            return true;
    }
    return RE_VEC_PUSH(&v->defs, a, b);
}

static bool collect(const re_ir_func_t *f, re_vec_t *vars, re_arena_t *a) {
    re_vec_init(vars, sizeof(hl_var_t));
    for (size_t bi = 0; bi < f->n_blocks; bi++) {
        const re_ir_block_t *b = &f->blocks[bi];
        for (size_t k = 0; k < b->n_ops; k++) {
            const re_ir_op_t *op = &b->ops[k];
            if (op->op == RE_OP_STORE || op->op == RE_OP_CALL || op->op == RE_OP_CALLIND) {
                if (!note(vars, a, RE_SPACE_HEAP, 0, 8, (uint32_t)bi))
                    return false;
            } else if (op->out.size && def_space(op->out.space)) {
                if (!note(vars, a, op->out.space, op->out.offset, op->out.size, (uint32_t)bi))
                    return false;
            }
        }
    }
    return true;
}

static bool insert_phi(re_ir_func_t *f, re_arena_t *a, uint32_t bi, const hl_var_t *v) {
    re_ir_block_t *b = &f->blocks[bi];
    re_ir_op_t phi = re_ir_mkop((re_ir_op_t){0});
    re_ir_op_t *nops;
    phi.op = RE_OP_MULTIEQUAL;
    phi.out = re_ir_vn((uint8_t)v->space, v->size, v->offset);
    nops = (re_ir_op_t *)re_arena_alloc(a, (b->n_ops + 1u) * sizeof(*nops));
    if (!nops)
        return false;
    nops[0] = phi;
    if (b->n_ops)
        memcpy(nops + 1, b->ops, b->n_ops * sizeof(*nops));
    b->ops = nops;
    b->n_ops++;
    b->cap_ops = b->n_ops;
    return true;
}

static bool in_defs(const hl_var_t *v, uint32_t b) {
    for (size_t i = 0; i < RE_VEC_LEN(&v->defs); i++) {
        if (RE_VEC_AT(&v->defs, uint32_t, i) == b)
            return true;
    }
    return false;
}

static bool place_var(re_ir_func_t *f, const re_hl_cfg_t *g, re_arena_t *a, hl_var_t *v,
                      re_vec_t *df) {
    uint8_t *has = (uint8_t *)re_arena_calloc(a, g->n, 1);
    re_vec_t work;
    if (!has)
        return false;
    re_vec_init(&work, sizeof(uint32_t));
    for (size_t i = 0; i < RE_VEC_LEN(&v->defs); i++) {
        uint32_t b = RE_VEC_AT(&v->defs, uint32_t, i);
        if (!RE_VEC_PUSH(&work, a, b))
            return false;
    }
    while (RE_VEC_LEN(&work)) {
        uint32_t b = RE_VEC_AT(&work, uint32_t, RE_VEC_LEN(&work) - 1u);
        re_vec_truncate(&work, RE_VEC_LEN(&work) - 1u);
        for (size_t i = 0; i < RE_VEC_LEN(&df[b]); i++) {
            uint32_t d = RE_VEC_AT(&df[b], uint32_t, i);
            if (has[d])
                continue;
            has[d] = 1;
            if (!insert_phi(f, a, d, v))
                return false;
            if (!in_defs(v, d) && !RE_VEC_PUSH(&work, a, d))
                return false;
        }
    }
    return true;
}

static bool push_dup(re_vec_t *v, re_arena_t *a, uint32_t x) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++) {
        if (RE_VEC_AT(v, uint32_t, i) == x)
            return true;
    }
    return RE_VEC_PUSH(v, a, x);
}

static bool build_df(const re_hl_cfg_t *g, re_arena_t *a, re_vec_t *df) {
    for (uint32_t b = 0; b < g->n; b++) {
        re_vec_init(&df[b], sizeof(uint32_t));
        if (RE_VEC_LEN(&g->blk[b].pred) < 2u)
            continue;
        for (size_t p = 0; p < RE_VEC_LEN(&g->blk[b].pred); p++) {
            uint32_t runner = RE_VEC_AT(&g->blk[b].pred, uint32_t, p);
            while (runner != g->idom[b] && runner < g->n) {
                uint32_t dest = b;
                if (!push_dup(&df[runner], a, dest))
                    return false;
                if (g->idom[runner] == runner)
                    break;
                runner = g->idom[runner];
            }
        }
    }
    return true;
}

static re_ir_op_t *reach_in(re_ir_func_t *f, uint32_t bi, uint16_t space, uint16_t off) {
    re_ir_block_t *b = &f->blocks[bi];
    size_t k = b->n_ops;
    while (k) {
        re_ir_op_t *op = &b->ops[--k];
        if (op->op == RE_OP_STORE && space == RE_SPACE_HEAP && off == 0)
            return op;
        if (op->out.size && op->out.space == space && op->out.offset == off)
            return op;
    }
    return NULL;
}

static re_varnode_t def_val(const re_ir_op_t *op) {
    if ((op->op == RE_OP_VAR || op->op == RE_OP_SETCC || op->op == RE_OP_CAST) && op->in[0].size)
        return op->in[0];
    if (op->op == RE_OP_STORE && op->in[1].size)
        return op->in[1];
    return op->out;
}

static re_ir_op_t *reach(re_ir_func_t *f, const re_hl_cfg_t *g, uint32_t b, uint16_t space,
                         uint16_t off) {
    while (b < g->n) {
        re_ir_op_t *op = reach_in(f, b, space, off);
        if (op)
            return op;
        if (g->idom[b] == b || g->idom[b] >= g->n)
            return NULL;
        b = g->idom[b];
    }
    return NULL;
}

static bool fill_block(re_ir_func_t *f, const re_hl_cfg_t *g, uint32_t bi) {
    re_ir_block_t *b = &f->blocks[bi];
    size_t npred = RE_VEC_LEN(&g->blk[bi].pred);
    for (size_t k = 0; k < b->n_ops; k++) {
        re_ir_op_t *op = &b->ops[k];
        if (op->op != RE_OP_MULTIEQUAL)
            break;
        if (npred > 4u)
            return false;
        op->extra = (uint32_t)npred;
        for (size_t p = 0; p < npred; p++) {
            uint32_t pred = RE_VEC_AT(&g->blk[bi].pred, uint32_t, p);
            re_ir_op_t *def = reach(f, g, pred, op->out.space, op->out.offset);
            if (!def)
                return false;
            op->in[p] = def_val(def);
        }
    }
    return true;
}

bool re_hl_ssa(re_ir_func_t *f, re_arena_t *a) {
    re_hl_cfg_t g;
    re_vec_t vars;
    re_vec_t *df;
    if (!re_hl_cfg(f, &g, a))
        return false;
    df = (re_vec_t *)re_arena_calloc(a, g.n, sizeof(re_vec_t));
    if (!df || !collect(f, &vars, a) || !build_df(&g, a, df))
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&vars); i++) {
        hl_var_t *v = RE_VEC_PTR(&vars, hl_var_t, i);
        if (RE_VEC_LEN(&v->defs) < 2u)
            continue;
        if (!place_var(f, &g, a, v, df))
            return false;
    }
    for (uint32_t b = 0; b < g.n; b++) {
        if (!fill_block(f, &g, b))
            return false;
    }
    return true;
}
