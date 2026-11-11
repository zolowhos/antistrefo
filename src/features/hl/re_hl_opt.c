// re_hl_opt.c - constant and copy propagation, DCE, and power-of-two strength reduction.
// Module: feature (C11).
// Owns: the local opts that run after SSA. Dead code is removed, not commented out.
// Depends: re_hl.h and re_bits. A multiply or divide by a power of two becomes a shift.
#include "features/hl/re_hl.h"

#include "utils/mem/re_bits.h"

#include <string.h>

static uint32_t def_count(const re_ir_func_t *f, uint8_t space, uint16_t off) {
    uint32_t n = 0;
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->out.size && op->out.space == space && op->out.offset == off)
                n++;
        }
    }
    return n;
}

static void rewrite_uses(re_ir_func_t *f, re_varnode_t from, re_varnode_t to) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            re_ir_op_t *op = &f->blocks[b].ops[k];
            for (int i = 0; i < 4; i++) {
                if (op->in[i].size && op->in[i].space == from.space &&
                    op->in[i].offset == from.offset)
                    op->in[i] = to;
            }
        }
    }
}

static void copy_prop(re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op != RE_OP_VAR || !op->out.size || !op->in[0].size)
                continue;
            if (def_count(f, op->out.space, op->out.offset) != 1u)
                continue;
            rewrite_uses(f, op->out, op->in[0]);
        }
    }
}

static re_ir_op_t *mut_const(re_ir_func_t *f, uint16_t off) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op == RE_OP_CONST && op->out.space == RE_SPACE_CONST && op->out.offset == off)
                return op;
        }
    }
    return NULL;
}

static bool pow2_shift(re_ir_func_t *f, re_ir_op_t *op) {
    re_op_kind_t kind = op->op;
    re_ir_op_t *c;
    uint64_t v;
    if (kind != RE_OP_INTMUL && kind != RE_OP_INTDIV && kind != RE_OP_INTUDIV)
        return false;
    if (op->in[1].space != RE_SPACE_CONST)
        return false;
    if (def_count(f, RE_SPACE_CONST, op->in[1].offset) != 1u)
        return false;
    c = mut_const(f, op->in[1].offset);
    if (!c)
        return false;
    v = (uint64_t)c->const_val;
    if (v < 2u || re_bits_popcount(v) != 1u)
        return false;
    c->const_val = (int64_t)re_bits_ctz64(v);
    op->op = kind == RE_OP_INTMUL ? RE_OP_INTSHL : RE_OP_INTSHR;
    return true;
}

static bool used(const re_ir_func_t *f, uint8_t space, uint16_t off) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            for (int i = 0; i < 4; i++) {
                if (op->in[i].size && op->in[i].space == space && op->in[i].offset == off)
                    return true;
            }
        }
    }
    return false;
}

static bool prune_block(re_ir_func_t *f, re_arena_t *a, re_ir_block_t *b) {
    re_ir_op_t *nops;
    size_t n = 0;
    bool drop = false;
    for (size_t k = 0; k < b->n_ops; k++) {
        re_ir_op_t *op = &b->ops[k];
        if (op->out.size && !used(f, op->out.space, op->out.offset))
            drop = true;
        else
            n++;
    }
    if (!drop)
        return false;
    nops = n ? (re_ir_op_t *)re_arena_alloc(a, n * sizeof(*nops)) : NULL;
    if (n && !nops)
        return false;
    n = 0;
    for (size_t k = 0; k < b->n_ops; k++) {
        re_ir_op_t *op = &b->ops[k];
        if (op->out.size && !used(f, op->out.space, op->out.offset))
            continue;
        nops[n++] = *op;
    }
    b->ops = nops;
    b->n_ops = n;
    b->cap_ops = n;
    return true;
}

bool re_hl_opt(re_ir_func_t *f, re_arena_t *a) {
    bool changed = true;
    uint32_t guard = 0;
    if (!f)
        return false;
    copy_prop(f);
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++)
            pow2_shift(f, &f->blocks[b].ops[k]);
    }
    while (changed && guard++ < 32u) {
        changed = false;
        for (size_t b = 0; b < f->n_blocks; b++) {
            if (prune_block(f, a, &f->blocks[b]))
                changed = true;
        }
    }
    return true;
}
