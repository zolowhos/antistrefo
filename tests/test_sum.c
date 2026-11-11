// test_sum.c - a callee that returns its first argument, and the caller that uses it.
// Module: test (C11).
// Owns: two functions and the pin on the caller's returned value.
// Depends: re_test.h and re_hl. A dropped summary leaves the call result in place.
#include "re_test.h"

#include "features/hl/re_hl.h"

int re_test_count = 0;
int re_test_fail = 0;

static bool emit(re_ir_func_t *f, re_arena_t *a, re_ir_op_t op) {
    return re_ir_emit(f, a, op) != NULL;
}

static bool build_callee(re_ir_func_t *f, re_arena_t *a) {
    re_varnode_t *p = (re_varnode_t *)re_arena_alloc(a, sizeof(*p));
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    if (!p || !re_ir_block_begin(f, a, 0x1000, 1))
        return false;
    *p = re_ir_vn(RE_SPACE_REG, 8, 1);
    f->params = p;
    f->n_params = 1;
    f->entry = 0x1000;
    o.op = RE_OP_RETURN;
    o.in[0] = *p;
    return emit(f, a, o);
}

static bool build_caller(re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    if (!re_ir_block_begin(f, a, 0x2000, 1))
        return false;
    f->entry = 0x2000;
    o.op = RE_OP_CONST;
    o.out = re_ir_vn(RE_SPACE_CONST, 8, 5);
    o.const_val = 42;
    o.extra = RE_CONST_OPERAND;
    if (!emit(f, a, o))
        return false;
    o = re_ir_mkop((re_ir_op_t){0});
    o.op = RE_OP_CALL;
    o.const_val = 0x1000;
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 8, 5);
    o.out = re_ir_vn(RE_SPACE_REG, 8, 0);
    if (!emit(f, a, o))
        return false;
    o = re_ir_mkop((re_ir_op_t){0});
    o.op = RE_OP_RETURN;
    o.in[0] = re_ir_vn(RE_SPACE_REG, 8, 0);
    return emit(f, a, o);
}

static const re_ir_op_t *ret_of(const re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            if (f->blocks[b].ops[k].op == RE_OP_RETURN)
                return &f->blocks[b].ops[k];
        }
    }
    return NULL;
}

int main(void) {
    re_arena_t a;
    re_ir_func_t callee;
    re_ir_func_t caller;
    re_hl_cache_t cache;
    re_ir_func_t *fns[2];
    const re_ir_op_t *ret;
    re_arena_init(&a, 1u << 20);
    re_ir_func_init(&callee);
    re_ir_func_init(&caller);
    re_hl_cache_init(&cache);
    fns[0] = &caller;
    fns[1] = &callee;
    RE_CHECK(build_callee(&callee, &a));
    RE_CHECK(build_caller(&caller, &a));
    RE_CHECK(re_hl_sums(fns, 2, &cache, &a));
    RE_CHECK_EQ_U(RE_VEC_LEN(&cache.items), 2u);
    RE_CHECK(re_hl_sums(fns, 2, &cache, &a));
    RE_CHECK_EQ_U(RE_VEC_LEN(&cache.items), 2u);
    ret = ret_of(&caller);
    RE_CHECK(ret && ret->in[0].space == RE_SPACE_CONST && ret->in[0].offset == 5u);
    re_arena_free(&a);
    return re_test_report("sum");
}
