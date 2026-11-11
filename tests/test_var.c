// test_var.c - one variable for a phi web, and one slot per stack offset.
// Module: test (C11).
// Owns: two linked phis and two stack slots. A split web fails the id pin.
// Depends: re_test.h and re_hl. An offset nobody addresses has no variable.
#include "re_test.h"

#include "features/hl/re_hl.h"

int re_test_count = 0;
int re_test_fail = 0;

static bool emit(re_ir_func_t *f, re_arena_t *a, re_ir_op_t op) {
    return re_ir_emit(f, a, op) != NULL;
}

static bool phi(re_ir_func_t *f, re_arena_t *a, uint16_t out, uint16_t a0, uint16_t a1) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    o.op = RE_OP_MULTIEQUAL;
    o.out = re_ir_vn(RE_SPACE_UNIQUE, 8, out);
    o.in[0] = re_ir_vn(RE_SPACE_UNIQUE, 8, a0);
    o.in[1] = re_ir_vn(RE_SPACE_UNIQUE, 8, a1);
    return emit(f, a, o);
}

static bool slot(re_ir_func_t *f, re_arena_t *a, uint16_t off) {
    re_ir_op_t o = re_ir_mkop((re_ir_op_t){0});
    o.op = RE_OP_VAR;
    o.out = re_ir_vn(RE_SPACE_STACK, 8, off);
    o.in[0] = re_ir_vn(RE_SPACE_CONST, 8, off);
    return emit(f, a, o);
}

static uint32_t id_of(const re_vec_t *names, uint8_t space, uint16_t off) {
    for (size_t i = 0; i < RE_VEC_LEN(names); i++) {
        const re_hl_name_t *n = RE_VEC_PTR(names, re_hl_name_t, i);
        if (n->space == space && n->offset == off)
            return n->id;
    }
    return UINT32_MAX;
}

static bool any_phi(const re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            if (f->blocks[b].ops[k].op == RE_OP_MULTIEQUAL)
                return true;
        }
    }
    return false;
}

int main(void) {
    re_arena_t a;
    re_ir_func_t f;
    re_vec_t names;
    uint32_t web;
    re_arena_init(&a, 1u << 20);
    re_ir_func_init(&f);
    RE_CHECK(re_ir_block_begin(&f, &a, 1, 1) != NULL);
    RE_CHECK(phi(&f, &a, 1, 10, 11));
    RE_CHECK(phi(&f, &a, 2, 1, 12));
    RE_CHECK(slot(&f, &a, 8));
    RE_CHECK(slot(&f, &a, 16));
    RE_CHECK(re_hl_leave(&f, &names, &a));
    web = id_of(&names, RE_SPACE_UNIQUE, 1);
    RE_CHECK(web != UINT32_MAX && web == id_of(&names, RE_SPACE_UNIQUE, 2));
    RE_CHECK(web == id_of(&names, RE_SPACE_UNIQUE, 10));
    RE_CHECK(id_of(&names, RE_SPACE_STACK, 8) != id_of(&names, RE_SPACE_STACK, 16));
    RE_CHECK(id_of(&names, RE_SPACE_STACK, 24) == UINT32_MAX);
    RE_CHECK(!any_phi(&f));
    re_arena_free(&a);
    return re_test_report("var");
}
