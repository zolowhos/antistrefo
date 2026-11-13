// re_dcx_canary.c - drop a stack canary when the TLS compare and its fail edge match.
// Module: feature (C11).
// Owns: the cookie load, the compare, and the noreturn side of that compare.
// Depends: re_dcx.h. A partial match is left in the graph. No binary-specific names.
#include "features/dec/core/re_dcx.h"

#include "utils/text/re_str.h"

static bool chk_name(re_str_t n) {
    static const char *const k[] = {"__stack_chk_fail", "__stack_chk_fail_local",
                                    "__report_gsfailure"};
    for (size_t i = 0; i < sizeof(k) / sizeof(k[0]); i++)
        if (re_str_eq_cstr(n, k[i]))
            return true;
    return false;
}

static bool call_is_chk(const dx_fn_t *x, const re_insn_t *in) {
    const re_xref_t *xr;
    long i;
    const re_func_t *g;
    if (!in->is_call || !in->has_target)
        return false;
    xr = x->d->xrefs ? re_xref_from_at(x->d->xrefs, in->addr, 0) : NULL;
    if (xr && xr->name.n && chk_name(xr->name))
        return true;
    i = x->d->scan ? re_func_index_of(x->d->scan, in->target) : -1;
    g = i >= 0 ? re_func_at(x->d->scan, (size_t)i) : NULL;
    return g && g->va == in->target && g->name.n && chk_name(g->name);
}

static bool fail_block(const dx_fn_t *x, uint32_t b) {
    const dx_block_t *blk;
    const re_insn_t *in;
    if (b >= x->nreal)
        return false;
    blk = &x->b[b];
    if (!blk->i1 || blk->i1 <= blk->i0)
        return false;
    in = RE_VEC_PTR(&x->insns, re_insn_t, blk->i1 - 1);
    return call_is_chk(x, in);
}

static bool is_tls(const re_varnode_t *v) {
    return v->space == RE_SPACE_IOP && v->offset == 0x28;
}

static bool op_tls(const re_ir_op_t *op) {
    return is_tls(&op->out) || is_tls(&op->in[0]) || is_tls(&op->in[1]) || is_tls(&op->in[2]);
}

// True when this block both reads the cookie and branches to the noreturn side.
static bool guard_block(const dx_fn_t *x, uint32_t b) {
    const dx_block_t *blk = &x->b[b];
    const re_ir_block_t *ir = blk->ir;
    bool saw = false;
    if (blk->term != DX_T_COND || !fail_block(x, blk->succ[0]) || !ir)
        return false;
    for (size_t k = 0; k < ir->n_ops; k++)
        if (op_tls(&ir->ops[k]))
            saw = true;
    return saw;
}

static void nop_tls(re_ir_block_t *blk) {
    uint16_t uq[8];
    uint8_t nu = 0;
    uint32_t regs = 0;
    for (size_t k = 0; k < blk->n_ops; k++) {
        re_ir_op_t *op = &blk->ops[k];
        bool hit = op_tls(op) || op->op == RE_OP_CBRANCH;
        for (uint8_t i = 0; !hit && i < nu; i++)
            hit = op->in[0].space == RE_SPACE_UNIQUE && op->in[0].offset == uq[i];
        if (!hit && op->in[0].space == RE_SPACE_REG && op->in[0].offset < 16 &&
            (regs & (1u << op->in[0].offset)) &&
            (op->op == RE_OP_STORE || op->op == RE_OP_INTSUB))
            hit = true;
        if (!hit)
            continue;
        if (op->out.space == RE_SPACE_UNIQUE && nu < 8)
            uq[nu++] = op->out.offset;
        if (op->out.space == RE_SPACE_REG && op->out.offset < 16)
            regs |= 1u << op->out.offset;
        op->op = RE_OP_NOP;
    }
}

void dx_drop_canary(dx_fn_t *x) {
    for (uint32_t b = 0; b < x->nreal; b++) {
        if (!guard_block(x, b) || !x->b[b].ir)
            continue;
        nop_tls(x->b[b].ir);
        if (x->nreal && x->b[0].ir)
            nop_tls(x->b[0].ir);
    }
}
