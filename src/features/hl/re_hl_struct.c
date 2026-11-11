// re_hl_struct.c - loops and switches recovered from the CFG.
// Module: feature (C11).
// Owns: the region list. A back edge is a loop. A compare chain is a switch.
// Depends: re_hl.h. A branch that is neither becomes a goto, and only then.
#include "features/hl/re_hl.h"

#include <string.h>

static const re_ir_op_t *last_op(const re_ir_block_t *b) {
    if (!b->n_ops)
        return NULL;
    return &b->ops[b->n_ops - 1u];
}

static bool push_rg(re_vec_t *regions, re_arena_t *a, re_hl_region_t rg) {
    return RE_VEC_PUSH(regions, a, rg);
}

static bool add_loops(const re_ir_func_t *f, uint8_t *used, re_vec_t *regions, re_arena_t *a) {
    for (size_t i = 0; i < f->n_blocks; i++) {
        const re_ir_op_t *op = last_op(&f->blocks[i]);
        const re_ir_op_t *hdr;
        re_hl_region_t rg;
        if (!op || (op->op != RE_OP_BRANCH && op->op != RE_OP_CBRANCH))
            continue;
        if (op->extra >= i)
            continue;
        hdr = last_op(&f->blocks[op->extra]);
        if (!hdr || hdr->op != RE_OP_CBRANCH)
            continue;
        memset(&rg, 0, sizeof(rg));
        rg.kind = RE_HL_RG_LOOP;
        rg.cond = hdr->const_val;
        if (!push_rg(regions, a, rg))
            return false;
        used[i] = 1;
        used[op->extra] = 1;
    }
    return true;
}

static bool take_chain(const re_ir_func_t *f, size_t i, re_hl_region_t *rg) {
    size_t k = i;
    memset(rg, 0, sizeof(*rg));
    while (k < f->n_blocks && rg->n_cases < 4u) {
        const re_ir_op_t *op = last_op(&f->blocks[k]);
        if (!op || op->op != RE_OP_CBRANCH)
            break;
        rg->cases[rg->n_cases++] = op->const_val;
        if (k + 1u >= f->n_blocks)
            break;
        k++;
        if (k == i)
            break;
    }
    if (rg->n_cases < 2u)
        return false;
    rg->kind = RE_HL_RG_SWITCH;
    return true;
}

static bool add_rest(const re_ir_func_t *f, uint8_t *used, re_vec_t *regions, re_arena_t *a) {
    for (size_t i = 0; i < f->n_blocks; i++) {
        re_hl_region_t rg;
        const re_ir_op_t *op;
        if (used[i])
            continue;
        if (!take_chain(f, i, &rg)) {
            op = last_op(&f->blocks[i]);
            if (!op || (op->op != RE_OP_BRANCH && op->op != RE_OP_CBRANCH))
                continue;
            memset(&rg, 0, sizeof(rg));
            rg.kind = RE_HL_RG_GOTO;
            if (!push_rg(regions, a, rg))
                return false;
            used[i] = 1;
            continue;
        }
        if (!push_rg(regions, a, rg))
            return false;
        for (uint32_t n = 0; n < rg.n_cases && i + n < f->n_blocks; n++)
            used[i + n] = 1;
        i += rg.n_cases - 1u;
    }
    return true;
}

bool re_hl_structure(const re_ir_func_t *f, re_vec_t *regions, re_arena_t *a) {
    uint8_t *used;
    if (!f || !regions)
        return false;
    re_vec_init(regions, sizeof(re_hl_region_t));
    used = (uint8_t *)re_arena_calloc(a, f->n_blocks ? f->n_blocks : 1u, 1);
    if (!used)
        return false;
    return add_loops(f, used, regions, a) && add_rest(f, used, regions, a);
}
