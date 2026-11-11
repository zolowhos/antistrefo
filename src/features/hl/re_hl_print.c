// re_hl_print.c - print an AST with a token map, and match it to the IR.
// Module: feature (C11).
// Owns: the text, the tokens, and the return and store comparison.
// Depends: re_hl.h and re_strbuf. A dropped field is a missing "->" in the text.
#include "features/hl/re_hl.h"

#include "utils/text/re_strbuf.h"

#include <string.h>

static bool put_s(re_strbuf_t *b, const char *s) {
    return s ? re_strbuf_puts(b, s) : true;
}

static bool put_u(re_strbuf_t *b, uint64_t v) {
    char tmp[32];
    uint32_t n = 0;
    char rev[32];
    if (v == 0)
        return re_strbuf_putc(b, '0');
    while (v && n < sizeof(rev)) {
        rev[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    for (uint32_t i = 0; i < n; i++)
        tmp[i] = rev[n - 1u - i];
    return re_strbuf_append(b, tmp, n);
}

static bool tok(re_vec_t *toks, re_arena_t *a, re_strbuf_t *b, uint8_t kind, uint32_t n,
                uint64_t addr) {
    re_hl_tok_t t;
    memset(&t, 0, sizeof(t));
    t.off = (uint32_t)b->len;
    t.n = n;
    t.kind = kind;
    t.addr = addr;
    return RE_VEC_PUSH(toks, a, t);
}

static uint32_t slen(const char *s) {
    uint32_t n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

static bool one(const re_hl_node_t *nd, re_strbuf_t *b, re_vec_t *toks, re_arena_t *a) {
    if (nd->kind == RE_HL_AST_LOCAL)
        return tok(toks, a, b, nd->kind, slen(nd->a), nd->addr) && put_s(b, nd->a) &&
               re_strbuf_putc(b, '\n');
    if (nd->kind == RE_HL_AST_FIELD)
        return put_s(b, nd->a) && re_strbuf_puts(b, "->") &&
               tok(toks, a, b, nd->kind, slen(nd->b), nd->addr) && put_s(b, nd->b) &&
               re_strbuf_putc(b, '\n');
    if (nd->kind == RE_HL_AST_CALL)
        return tok(toks, a, b, nd->kind, slen(nd->a), nd->addr) && put_s(b, nd->a) &&
               re_strbuf_puts(b, "()\n");
    if (nd->kind == RE_HL_AST_RET)
        return re_strbuf_puts(b, "return ") && put_u(b, (uint64_t)nd->val) &&
               re_strbuf_putc(b, '\n');
    if (nd->kind == RE_HL_AST_STORE)
        return re_strbuf_puts(b, "store ") && put_u(b, nd->addr) && re_strbuf_putc(b, ' ') &&
               put_u(b, (uint64_t)nd->val) && re_strbuf_putc(b, '\n');
    return false;
}

bool re_hl_print(const re_hl_node_t *nodes, size_t n, re_strbuf_t *out, re_vec_t *toks,
                 re_arena_t *a) {
    if (!nodes || !out || !toks)
        return false;
    re_vec_init(toks, sizeof(re_hl_tok_t));
    for (size_t i = 0; i < n; i++) {
        if (!one(&nodes[i], out, toks, a))
            return false;
    }
    return re_strbuf_putc(out, 0);
}

static bool parse_u(const char *s, const char **end, uint64_t *out) {
    uint64_t v = 0;
    const char *p = s;
    if (!p || *p < '0' || *p > '9')
        return false;
    while (*p >= '0' && *p <= '9') {
        v = v * 10u + (uint64_t)(*p - '0');
        p++;
    }
    *out = v;
    *end = p;
    return true;
}

static const char *find_s(const char *t, const char *lit) {
    uint32_t n = slen(lit);
    if (!t)
        return NULL;
    for (; *t; t++) {
        uint32_t i = 0;
        while (i < n && t[i] == lit[i])
            i++;
        if (i == n)
            return t + n;
    }
    return NULL;
}

bool re_hl_agree(const re_ir_func_t *f, const char *text) {
    int64_t want_ret = 0;
    uint64_t want_addr = 0;
    uint64_t want_val = 0;
    bool saw_ret = false;
    bool saw_st = false;
    const char *p;
    uint64_t got = 0;
    for (size_t b = 0; b < f->n_blocks && !(saw_ret && saw_st); b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op == RE_OP_RETURN) {
                want_ret = op->const_val;
                saw_ret = true;
            }
            if (op->op == RE_OP_STORE) {
                want_addr = op->extra;
                want_val = (uint64_t)op->const_val;
                saw_st = true;
            }
        }
    }
    p = find_s(text, "return ");
    if (!saw_ret || !p || !parse_u(p, &p, &got) || got != (uint64_t)want_ret)
        return false;
    p = find_s(text, "store ");
    if (!saw_st || !p || !parse_u(p, &p, &got) || got != want_addr)
        return false;
    if (*p != ' ' || !parse_u(p + 1, &p, &got) || got != want_val)
        return false;
    return true;
}
