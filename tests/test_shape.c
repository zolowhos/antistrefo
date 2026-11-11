// test_shape.c - a rotated while and a jump chain recovered as loop and switch.
// Module: test (C11).
// Owns: the condition pin and the case-label pin. A goto in their place fails.
// Depends: re_test.h and re_hl. The condition value is 7. The cases are 1 and 2.
#include "re_test.h"

#include "features/hl/re_hl.h"

int re_test_count = 0;
int re_test_fail = 0;

static bool emit(re_ir_func_t *f, re_arena_t *a, re_ir_op_t op) {
    return re_ir_emit(f, a, op) != NULL;
}

static bool op_br(re_ir_func_t *f, re_arena_t *a, re_op_kind_t k, uint32_t to, int64_t cond) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    o.op = k;
    o.extra = to;
    o.const_val = cond;
    return emit(f, a, o);
}

static bool build_loop(re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    if (!re_ir_block_begin(f, a, 1, 1) || !op_br(f, a, RE_OP_CBRANCH, 1, 7))
        return false;
    if (!re_ir_block_begin(f, a, 2, 1) || !op_br(f, a, RE_OP_BRANCH, 0, 0))
        return false;
    if (!re_ir_block_begin(f, a, 3, 1))
        return false;
    o.op = RE_OP_RETURN;
    return emit(f, a, o);
}

static bool build_switch(re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    if (!re_ir_block_begin(f, a, 1, 1) || !op_br(f, a, RE_OP_CBRANCH, 3, 1))
        return false;
    if (!re_ir_block_begin(f, a, 2, 1) || !op_br(f, a, RE_OP_CBRANCH, 4, 2))
        return false;
    for (int i = 0; i < 3; i++) {
        if (!re_ir_block_begin(f, a, (uint64_t)(3 + i), 1))
            return false;
        o.op = RE_OP_RETURN;
        if (!emit(f, a, o))
            return false;
    }
    return true;
}

static const re_hl_region_t *find_rg(const re_vec_t *v, uint8_t kind) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++) {
        const re_hl_region_t *r = RE_VEC_PTR(v, re_hl_region_t, i);
        if (r->kind == kind)
            return r;
    }
    return NULL;
}

static bool has_goto(const re_vec_t *v) {
    return find_rg(v, RE_HL_RG_GOTO) != NULL;
}

int main(void) {
    re_arena_t a;
    re_ir_func_t loop;
    re_ir_func_t sw;
    re_vec_t regs;
    const re_hl_region_t *r;
    re_arena_init(&a, 1u << 20);
    re_ir_func_init(&loop);
    re_ir_func_init(&sw);
    RE_CHECK(build_loop(&loop, &a));
    RE_CHECK(re_hl_structure(&loop, &regs, &a));
    r = find_rg(&regs, RE_HL_RG_LOOP);
    RE_CHECK(r && r->cond == 7);
    RE_CHECK(!has_goto(&regs));
    RE_CHECK(build_switch(&sw, &a));
    RE_CHECK(re_hl_structure(&sw, &regs, &a));
    r = find_rg(&regs, RE_HL_RG_SWITCH);
    RE_CHECK(r && r->n_cases == 2u && r->cases[0] == 1 && r->cases[1] == 2);
    re_arena_free(&a);
    return re_test_report("shape");
}
