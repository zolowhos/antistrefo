// re_hl_var.c - phi webs and stack slots turned into variables.
// Module: feature (C11).
// Owns: the union of a phi web, and deleting the phi ops once the names exist.
// Depends: re_hl.h. Two stack offsets stay two variables. A missing slot is not invented.
#include "features/hl/re_hl.h"

#include <string.h>

typedef struct {
    uint8_t space;
    uint16_t offset;
    uint32_t parent;
} cell_t;

static uint32_t intern(re_vec_t *cells, re_arena_t *a, uint8_t space, uint16_t off) {
    cell_t c;
    for (size_t i = 0; i < RE_VEC_LEN(cells); i++) {
        cell_t *e = RE_VEC_PTR(cells, cell_t, i);
        if (e->space == space && e->offset == off)
            return (uint32_t)i;
    }
    memset(&c, 0, sizeof(c));
    c.space = space;
    c.offset = off;
    c.parent = (uint32_t)RE_VEC_LEN(cells);
    if (!RE_VEC_PUSH(cells, a, c))
        return UINT32_MAX;
    return c.parent;
}

static uint32_t find_c(re_vec_t *cells, uint32_t i) {
    uint32_t p = RE_VEC_AT(cells, cell_t, i).parent;
    if (p == i)
        return i;
    p = find_c(cells, p);
    RE_VEC_PTR(cells, cell_t, i)->parent = p;
    return p;
}

static bool same_slot(const cell_t *a, const cell_t *b) {
    return a->space == RE_SPACE_STACK && b->space == RE_SPACE_STACK && a->offset != b->offset;
}

static void unite(re_vec_t *cells, uint32_t a, uint32_t b) {
    cell_t *ca;
    cell_t *cb;
    a = find_c(cells, a);
    b = find_c(cells, b);
    if (a == b)
        return;
    ca = RE_VEC_PTR(cells, cell_t, a);
    cb = RE_VEC_PTR(cells, cell_t, b);
    if (same_slot(ca, cb))
        return;
    cb->parent = a;
}

static bool note_vn(re_vec_t *cells, re_arena_t *a, re_varnode_t v, uint32_t *out) {
    if (!v.size)
        return true;
    *out = intern(cells, a, v.space, v.offset);
    return *out != UINT32_MAX;
}

static bool add_phi(re_vec_t *cells, re_arena_t *a, const re_ir_op_t *op) {
    uint32_t root = 0;
    if (!op->out.size || !note_vn(cells, a, op->out, &root))
        return false;
    for (int i = 0; i < 4; i++) {
        uint32_t in = 0;
        if (!op->in[i].size)
            continue;
        if (!note_vn(cells, a, op->in[i], &in))
            return false;
        unite(cells, root, in);
    }
    return true;
}

static bool add_stack(re_vec_t *cells, re_arena_t *a, const re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            uint32_t id = 0;
            if (op->out.space == RE_SPACE_STACK && !note_vn(cells, a, op->out, &id))
                return false;
            for (int i = 0; i < 4; i++) {
                if (op->in[i].space == RE_SPACE_STACK && !note_vn(cells, a, op->in[i], &id))
                    return false;
            }
        }
    }
    return true;
}

static bool publish(re_vec_t *cells, re_vec_t *names, re_arena_t *a) {
    uint32_t *id = (uint32_t *)re_arena_alloc(a, (RE_VEC_LEN(cells) + 1u) * sizeof(uint32_t));
    uint32_t next = 0;
    if (!id)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(cells); i++) {
        uint32_t root = find_c(cells, (uint32_t)i);
        if (root == i)
            id[i] = next++;
    }
    for (size_t i = 0; i < RE_VEC_LEN(cells); i++) {
        cell_t *e = RE_VEC_PTR(cells, cell_t, i);
        re_hl_name_t name;
        memset(&name, 0, sizeof(name));
        name.space = e->space;
        name.offset = e->offset;
        name.id = id[find_c(cells, (uint32_t)i)];
        if (!RE_VEC_PUSH(names, a, name))
            return false;
    }
    return true;
}

static void drop_phis(re_ir_func_t *f) {
    for (size_t b = 0; b < f->n_blocks; b++) {
        re_ir_block_t *blk = &f->blocks[b];
        size_t n = 0;
        for (size_t k = 0; k < blk->n_ops; k++) {
            if (blk->ops[k].op == RE_OP_MULTIEQUAL)
                continue;
            blk->ops[n++] = blk->ops[k];
        }
        blk->n_ops = n;
    }
}

bool re_hl_leave(re_ir_func_t *f, re_vec_t *names, re_arena_t *a) {
    re_vec_t cells;
    if (!f || !names)
        return false;
    re_vec_init(&cells, sizeof(cell_t));
    re_vec_init(names, sizeof(re_hl_name_t));
    for (size_t b = 0; b < f->n_blocks; b++) {
        for (size_t k = 0; k < f->blocks[b].n_ops; k++) {
            const re_ir_op_t *op = &f->blocks[b].ops[k];
            if (op->op == RE_OP_MULTIEQUAL && !add_phi(&cells, a, op))
                return false;
        }
    }
    if (!add_stack(&cells, a, f) || !publish(&cells, names, a))
        return false;
    drop_phis(f);
    return true;
}
