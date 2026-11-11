// re_hl_sum.c - bottom-up callee summaries reused inside one process.
// Module: feature (C11).
// Owns: the cache, the call order, and folding a call that returns its argument.
// Depends: re_hl.h. Summaries stay in the cache. They are not a sidecar section.
#include "features/hl/re_hl.h"

#include <string.h>

void re_hl_cache_init(re_hl_cache_t *c) {
    re_vec_init(&c->items, sizeof(re_hl_sum_t));
}

static re_hl_sum_t *find_sum(re_hl_cache_t *c, uint64_t entry) {
    for (size_t i = 0; i < RE_VEC_LEN(&c->items); i++) {
        re_hl_sum_t *s = RE_VEC_PTR(&c->items, re_hl_sum_t, i);
        if (s->entry == entry)
            return s;
    }
    return NULL;
}

static bool calls_entry(const re_ir_func_t *f, uint64_t entry) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op == RE_OP_CALL && (uint64_t)op->const_val == entry)
                return true;
        }
    }
    return false;
}

static void order_all(re_ir_func_t **fns, size_t n, uint8_t *seen, uint32_t *post, uint32_t *np,
                      uint32_t *stack, uint32_t *at) {
    for (size_t start = 0; start < n; start++) {
        uint32_t sp = 0;
        if (!fns[start] || seen[start])
            continue;
        seen[start] = 1;
        stack[sp] = (uint32_t)start;
        at[sp] = 0;
        sp++;
        while (sp) {
            uint32_t i = stack[sp - 1u];
            uint32_t j = at[sp - 1u];
            int child = -1;
            while (j < n) {
                uint32_t c = j++;
                if (c != i && fns[c] && !seen[c] && calls_entry(fns[i], fns[c]->entry)) {
                    child = (int)c;
                    break;
                }
            }
            at[sp - 1u] = j;
            if (child >= 0) {
                seen[child] = 1;
                stack[sp] = (uint32_t)child;
                at[sp] = 0;
                sp++;
            } else {
                seen[i] = 2;
                post[(*np)++] = i;
                sp--;
            }
        }
    }
}

static bool has_return(const re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            if (f->blocks[b].ops[k].op == RE_OP_RETURN)
                return true;
        }
    }
    return false;
}

static uint16_t preserved_mask(const re_ir_func_t *f) {
    uint16_t w = 0;
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->out.space == RE_SPACE_REG && op->out.offset < 16u)
                w = (uint16_t)(w | (uint16_t)(1u << op->out.offset));
        }
    }
    return (uint16_t)~w;
}

static bool arg_returned(const re_ir_func_t *f, uint16_t *arg) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op != RE_OP_RETURN || !op->in[0].size)
                continue;
            for (size_t i = 0; i < f->n_params; i++) {
                if (op->in[0].space == f->params[i].space &&
                    op->in[0].offset == f->params[i].offset) {
                    *arg = (uint16_t)i;
                    return true;
                }
            }
        }
    }
    return false;
}

static void replace_uses(re_ir_func_t *f, re_varnode_t from, re_varnode_t to) {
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

static void apply_fn(re_ir_func_t *f, re_hl_cache_t *c) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            re_ir_op_t *op = &f->blocks[b].ops[k];
            re_hl_sum_t *s;
            if (op->op != RE_OP_CALL || !op->out.size)
                continue;
            s = find_sum(c, (uint64_t)op->const_val);
            if (!s || !s->returns_arg || s->arg >= 4u || !op->in[s->arg].size)
                continue;
            replace_uses(f, op->out, op->in[s->arg]);
        }
    }
}

static bool record(re_ir_func_t *f, re_hl_cache_t *c, re_arena_t *a) {
    re_hl_sum_t s;
    uint16_t arg = 0;
    if (find_sum(c, f->entry))
        return true;
    memset(&s, 0, sizeof(s));
    s.entry = f->entry;
    s.noreturn = !has_return(f);
    s.preserved = preserved_mask(f);
    s.returns_arg = arg_returned(f, &arg);
    s.arg = arg;
    return RE_VEC_PUSH(&c->items, a, s);
}

bool re_hl_sums(re_ir_func_t **fns, size_t n, re_hl_cache_t *c, re_arena_t *a) {
    size_t bytes = n ? n : 1u;
    uint8_t *seen = (uint8_t *)re_arena_calloc(a, bytes, 1);
    uint32_t *post = (uint32_t *)re_arena_alloc(a, bytes * sizeof(uint32_t));
    uint32_t *stack = (uint32_t *)re_arena_alloc(a, bytes * sizeof(uint32_t));
    uint32_t *at = (uint32_t *)re_arena_alloc(a, bytes * sizeof(uint32_t));
    uint32_t np = 0;
    if (!fns || !c || !seen || !post || !stack || !at)
        return false;
    order_all(fns, n, seen, post, &np, stack, at);
    for (uint32_t i = 0; i < np; i++) {
        re_ir_func_t *f = fns[post[i]];
        apply_fn(f, c);
        if (!record(f, c, a))
            return false;
    }
    return true;
}
