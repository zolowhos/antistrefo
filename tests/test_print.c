// test_print.c - printed text has a local, a field, and a call, and matches the IR.
// Module: test (C11).
// Owns: the three name pins and the return and store comparison.
// Depends: re_test.h and re_hl. A dropped field removes the "->" from the text.
#include "re_test.h"

#include "features/hl/re_hl.h"

#include <string.h>

int re_test_count = 0;
int re_test_fail = 0;

int main(void) {
    re_arena_t a;
    re_ir_func_t f;
    re_strbuf_t buf;
    re_vec_t toks;
    re_hl_node_t nodes[5];
    re_ir_op_t op;
    const char *text;
    memset(nodes, 0, sizeof(nodes));
    nodes[0].kind = RE_HL_AST_LOCAL;
    nodes[0].a = "local_x";
    nodes[0].addr = 0x10;
    nodes[1].kind = RE_HL_AST_FIELD;
    nodes[1].a = "obj";
    nodes[1].b = "x";
    nodes[1].addr = 0x20;
    nodes[2].kind = RE_HL_AST_CALL;
    nodes[2].a = "foo";
    nodes[2].addr = 0x30;
    nodes[3].kind = RE_HL_AST_RET;
    nodes[3].val = 42;
    nodes[4].kind = RE_HL_AST_STORE;
    nodes[4].addr = 16;
    nodes[4].val = 7;
    re_arena_init(&a, 1u << 20);
    re_strbuf_init(&buf, &a);
    re_ir_func_init(&f);
    RE_CHECK(re_ir_block_begin(&f, &a, 1, 1) != NULL);
    op = re_ir_mkop((re_ir_op_t){0});
    op.op = RE_OP_RETURN;
    op.const_val = 42;
    RE_CHECK(re_ir_emit(&f, &a, op) != NULL);
    op = re_ir_mkop((re_ir_op_t){0});
    op.op = RE_OP_STORE;
    op.extra = 16;
    op.const_val = 7;
    RE_CHECK(re_ir_emit(&f, &a, op) != NULL);
    RE_CHECK(re_hl_print(nodes, 5, &buf, &toks, &a));
    text = buf.p;
    RE_CHECK(text && strstr(text, "local_x") && strstr(text, "obj->x") && strstr(text, "foo()"));
    RE_CHECK(RE_VEC_LEN(&toks) == 3u);
    RE_CHECK(RE_VEC_AT(&toks, re_hl_tok_t, 0).addr == 0x10);
    RE_CHECK(re_hl_agree(&f, text));
    re_arena_free(&a);
    return re_test_report("print");
}
