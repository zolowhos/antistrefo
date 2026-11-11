// test_hl.c - SSA phis on a diamond, a flag phi, and DCE of a dead add.
// Module: test (C11).
// Owns: one hand-built function and the pins on its phi operands.
// Depends: re_test.h and re_hl. A missing phi fails the operand pin.
#include "re_test.h"

#include "features/hl/re_hl.h"

int re_test_count = 0;
int re_test_fail = 0;

static bool emit(re_ir_func_t *f, re_arena_t *a, re_ir_op_t op) {
    return re_ir_emit(f, a, op) != NULL;
}

static re_ir_op_t mk(re_op_kind_t k) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    o.op = k;
    return o;
}

static bool cst(re_ir_func_t *f, re_arena_t *a, uint16_t off, int64_t v, uint16_t sz) {
    re_ir_op_t o = mk(RE_OP_CONST);
    o.out = re_ir_vn(RE_SPACE_CONST, sz, off);
    o.const_val = v;
    o.extra = RE_CONST_OPERAND;
    return emit(f, a, o);
}

static bool arm(re_ir_func_t *f, re_arena_t *a, uint64_t at, uint16_t cv, uint16_t fv,
                uint32_t jump) {
    re_ir_op_t o;
    if (!re_ir_block_begin(f, a, at, 1) || !cst(f, a, cv, cv, 8))
        return false;
    o = mk(RE_OP_VAR);
    o.out = re_ir_vn(RE_SPACE_REG, 8, 0);
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 8, cv);
    if (!emit(f, a, o) || !cst(f, a, fv, fv, 1))
        return false;
    o = mk(RE_OP_VAR);
    o.out = re_ir_vn(RE_SPACE_FLAG, 1, RE_FLAG_ZF);
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 1, fv);
    if (!emit(f, a, o))
        return false;
    if (!jump)
        return true;
    o = mk(RE_OP_BRANCH);
    o.extra = jump;
    return emit(f, a, o);
}

static bool entry(re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o;
    if (!re_ir_block_begin(f, a, 1, 1) || !cst(f, a, 7, 1, 8) || !cst(f, a, 8, 2, 8))
        return false;
    o = mk(RE_OP_INTADD);
    o.out = re_ir_vn(RE_SPACE_REG, 8, 3);
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 8, 7);
    o.in[1] = re_ir_vn(RE_SPACE_CONST, 8, 8);
    if (!emit(f, a, o) || !cst(f, a, 9, 3, 8) || !cst(f, a, 10, 4, 8))
        return false;
    o = mk(RE_OP_INTADD);
    o.out = re_ir_vn(RE_SPACE_REG, 8, 4);
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 8, 9);
    o.in[1] = re_ir_vn(RE_SPACE_CONST, 8, 10);
    if (!emit(f, a, o))
        return false;
    o = mk(RE_OP_CBRANCH);
    o.extra = 1;
    return emit(f, a, o);
}

static bool join(re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o;
    if (!re_ir_block_begin(f, a, 4, 1))
        return false;
    o = mk(RE_OP_SETCC);
    o.out = re_ir_vn(RE_SPACE_REG, 1, 2);
    o.in[0] = re_ir_vn(RE_SPACE_FLAG, 1, RE_FLAG_ZF);
    o.extra = RE_CC_JE;
    if (!emit(f, a, o))
        return false;
    o = mk(RE_OP_RETURN);
    o.in[0] = re_ir_vn(RE_SPACE_REG, 8, 0);
    o.in[1] = re_ir_vn(RE_SPACE_REG, 8, 4);
    o.in[2] = re_ir_vn(RE_SPACE_REG, 1, 2);
    return emit(f, a, o);
}

static const re_ir_op_t *phi_of(const re_ir_func_t *f, uint8_t space, uint16_t off) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op == RE_OP_MULTIEQUAL && op->out.space == space && op->out.offset == off)
                return op;
        }
    }
    return NULL;
}

static void check_pins(const re_ir_func_t *f) {
    const re_ir_op_t *p = phi_of(f, RE_SPACE_REG, 0);
    const re_ir_op_t *live = NULL;
    uint32_t nadd = 0;
    RE_CHECK(p && p->in[0].offset == 1u && p->in[1].offset == 2u);
    p = phi_of(f, RE_SPACE_FLAG, RE_FLAG_ZF);
    RE_CHECK(p && p->in[0].offset == 3u && p->in[1].offset == 4u);
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op != RE_OP_INTADD)
                continue;
            nadd++;
            if (op->in[0].offset == 9u)
                live = op;
        }
    }
    RE_CHECK_EQ_U(nadd, 1u);
    RE_CHECK(live && live->in[1].offset == 10u);
}

int main(void) {
    re_arena_t a;
    re_ir_func_t f;
    re_arena_init(&a, 1u << 20);
    re_ir_func_init(&f);
    RE_CHECK(entry(&f, &a));
    RE_CHECK(arm(&f, &a, 2, 1, 3, 3));
    RE_CHECK(arm(&f, &a, 3, 2, 4, 0));
    RE_CHECK(join(&f, &a));
    RE_CHECK(re_hl_ssa(&f, &a));
    RE_CHECK(re_hl_opt(&f, &a));
    check_pins(&f);
    re_arena_free(&a);
    return re_test_report("hl");
}
