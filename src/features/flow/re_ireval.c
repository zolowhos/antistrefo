// re_ireval.c - executes one function's IR with a step budget and a memory sandbox.
// Module: feature (C11).
// Owns: the register file, the overlay, and the per op arithmetic.
// Depends: re_ireval.h, re_code. A value is known only when every input was known.
#include "features/flow/re_ireval.h"

#include <string.h>

#define EV_SLOT 256u

typedef struct {
    re_ireval_t *e;
    const re_code_t *c;
    uint64_t pc;
    uint64_t cval[EV_SLOT];
    uint64_t uval[EV_SLOT];
    bool cknown[EV_SLOT];
    bool uknown[EV_SLOT];
    uint64_t a, b, cbit, res;
    uint16_t bits;
    bool taken; // a conditional branch decided its direction
    bool go;    // the direction it decided
} ev_t;

static bool reg_of(const re_varnode_t *v, unsigned *r) {
    if (v->space != RE_SPACE_REG || v->offset >= 16u)
        return false;
    *r = v->offset;
    return true;
}

static bool value_of(const ev_t *x, const re_varnode_t *v, const re_ir_op_t *op, uint64_t *dst) {
    unsigned r;
    (void)op;
    if (v->space == RE_SPACE_CONST) {
        if (v->offset >= EV_SLOT || !x->cknown[v->offset])
            return false;
        *dst = x->cval[v->offset];
        return true;
    }
    if (v->space == RE_SPACE_UNIQUE) {
        if (v->offset >= EV_SLOT || !x->uknown[v->offset])
            return false;
        *dst = x->uval[v->offset];
        return true;
    }
    if (v->space == RE_SPACE_FLAG) {
        if (v->offset >= RE_FLAG_COUNT || !x->e->flag_known[v->offset])
            return false;
        *dst = x->e->flags[v->offset];
        return true;
    }
    if (v->space == RE_SPACE_REG && v->offset >= 128u && v->offset < 144u) {
        unsigned i = v->offset - 128u;
        if (!x->e->xmm_known[i])
            return false;
        *dst = x->e->xmm[i][0];
        return true;
    }
    if (!reg_of(v, &r) || !x->e->known[r])
        return false;
    *dst = x->e->regs[r];
    return true;
}

static void set_reg(ev_t *x, const re_varnode_t *v, uint64_t val, bool known) {
    unsigned r;
    uint64_t mask;
    if (!reg_of(v, &r))
        return;
    mask = v->size >= 8u ? ~0ull : ((1ull << (v->size * 8u)) - 1u);
    x->e->known[r] = known;
    if (known)
        x->e->regs[r] = v->size >= 4u ? (val & mask) : ((x->e->regs[r] & ~mask) | (val & mask));
}

static void set_dest(ev_t *x, const re_varnode_t *v, uint64_t val, bool known) {
    if (v->space == RE_SPACE_UNIQUE && v->offset < EV_SLOT) {
        x->uknown[v->offset] = known;
        if (known)
            x->uval[v->offset] = val;
        return;
    }
    if (v->space == RE_SPACE_FLAG && v->offset < RE_FLAG_COUNT) {
        x->e->flag_known[v->offset] = known;
        if (known)
            x->e->flags[v->offset] = val & 1u;
        return;
    }
    if (v->space == RE_SPACE_REG && v->offset >= 128u && v->offset < 144u) {
        unsigned i = v->offset - 128u;
        x->e->xmm_known[i] = known;
        if (known) {
            x->e->xmm[i][0] = val;
            x->e->xmm[i][1] = 0;
        }
        return;
    }
    set_reg(x, v, val, known);
}

static uint64_t bin(re_op_kind_t op, uint64_t lhs, uint64_t rhs, uint16_t bits) {
    uint64_t mask = bits >= 64u ? ~0ull : ((1ull << bits) - 1u);
    lhs &= mask;
    rhs &= mask;
    switch (op) {
        case RE_OP_INTADD:
            return (lhs + rhs) & mask;
        case RE_OP_INTSUB:
            return (lhs - rhs) & mask;
        case RE_OP_INTMUL:
            return (lhs * rhs) & mask;
        case RE_OP_INTAND:
            return lhs & rhs;
        case RE_OP_INTOR:
            return lhs | rhs;
        case RE_OP_INTXOR:
            return lhs ^ rhs;
        case RE_OP_INTSHL:
            return rhs >= bits ? 0u : (lhs << rhs) & mask;
        case RE_OP_INTSHR:
            return rhs >= bits ? 0u : lhs >> rhs;
        case RE_OP_ROL:
            rhs &= bits - 1u;
            return bits ? ((lhs << rhs) | (lhs >> (bits - rhs))) & mask : lhs;
        case RE_OP_ROR:
            rhs &= bits - 1u;
            return bits ? ((lhs >> rhs) | (lhs << (bits - rhs))) & mask : lhs;
        default:
            return 0;
    }
}

static bool image_at(const re_code_t *c, uint64_t va, uint64_t *dst, uint16_t size) {
    uint64_t off = 0;
    re_span_t s;
    if (!re_code_offset(c, va, &off))
        return false;
    if (size > 8u || !re_rd(c->img, off, size, &s))
        return false;
    *dst = 0;
    for (uint16_t i = 0; i < size; i++) {
        uint8_t byte = 0;
        re_rd8(s, i, &byte);
        *dst |= (uint64_t)byte << (i * 8u);
    }
    return true;
}

// A store the run already made wins over the image, which is the copy on write.
static bool read_mem(ev_t *x, uint64_t va, uint64_t *dst, uint16_t size) {
    for (uint32_t i = 0; i < x->e->n_writes; i++) {
        if (x->e->waddr[i] == va && x->e->wsize[i] == size) {
            *dst = x->e->wval[i];
            return true;
        }
    }
    return image_at(x->c, va, dst, size);
}

static void write_mem(ev_t *x, uint64_t va, uint64_t val, uint16_t size) {
    for (uint32_t i = 0; i < x->e->n_writes; i++) {
        if (x->e->waddr[i] == va && x->e->wsize[i] == size) {
            x->e->wval[i] = val;
            return;
        }
    }
    if (x->e->n_writes >= RE_IR_WRITES) {
        x->e->stopped = true;
        return;
    }
    x->e->waddr[x->e->n_writes] = va;
    x->e->wval[x->e->n_writes] = val;
    x->e->wsize[x->e->n_writes] = (uint8_t)size;
    x->e->n_writes++;
}

static void do_load(ev_t *x, const re_ir_op_t *op) {
    uint64_t addr = 0;
    uint64_t val = 0;
    bool ok = value_of(x, &op->in[0], op, &addr) && read_mem(x, addr, &val, op->out.size);
    set_dest(x, &op->out, val, ok);
}

static void do_store(ev_t *x, const re_ir_op_t *op) {
    uint64_t addr = 0;
    uint64_t val = 0;
    const re_varnode_t *where = op->in[2].size != 0u ? &op->in[2] : &op->in[0];
    uint16_t sz =
        op->in[0].space == RE_SPACE_HEAP && op->in[0].size != 0u ? op->in[0].size : op->in[1].size;
    if (value_of(x, where, op, &addr) && value_of(x, &op->in[1], op, &val))
        write_mem(x, addr, val, sz ? sz : 8u);
}

static uint64_t mask_of(uint16_t bits) {
    return bits >= 64u ? ~0ull : ((1ull << bits) - 1u);
}

// lock xadd and lock cmpxchg: out := the old value at in0, then the update. The update
// is written only when every input is known, the rule a store follows. The inputs are
// all read before out is set, since out may be the register cmpxchg takes its new value
// from.
static void do_atomic(ev_t *x, const re_ir_op_t *op) {
    uint64_t addr = 0, old = 0, b = 0, c = 0, m = mask_of((uint16_t)(8u * op->out.size));
    bool ok = value_of(x, &op->in[0], op, &addr) && read_mem(x, addr, &old, op->out.size);
    bool kb = value_of(x, &op->in[1], op, &b);
    bool kc = op->op == RE_OP_CMPXCHG && value_of(x, &op->in[2], op, &c);
    set_dest(x, &op->out, old, ok);
    if (!ok || !kb)
        return;
    if (op->op == RE_OP_XADD)
        write_mem(x, addr, (old + b) & m, op->out.size);
    else if (kc && ((old ^ b) & m) == 0)
        write_mem(x, addr, c, op->out.size);
}

static void flag_set(ev_t *x, unsigned f, bool bit) {
    if (f >= RE_FLAG_COUNT)
        return;
    x->e->flags[f] = bit ? 1u : 0u;
    x->e->flag_known[f] = true;
}

static void flags_zs(ev_t *x, uint64_t res, uint16_t bits) {
    uint64_t mask = mask_of(bits);
    flag_set(x, RE_FLAG_ZF, (res & mask) == 0u);
    flag_set(x, RE_FLAG_SF, bits != 0u && ((res & mask) >> (bits - 1u)) != 0u);
}

static bool signed_of(uint64_t a, uint64_t b, uint64_t c, uint64_t res, uint16_t bits, bool sub) {
    int64_t sa;
    int64_t sb;
    int64_t sr;
    int64_t got;
    if (bits == 0u || bits > 64u)
        return false;
    if (bits == 64u) {
        uint64_t sign = 1ull << 63;
        return sub ? ((a ^ b) & (a ^ res) & sign) != 0u : ((~(a ^ b) & (a ^ res)) & sign) != 0u;
    }
    sa = (int64_t)(a << (64u - bits)) >> (64u - bits);
    sb = (int64_t)(b << (64u - bits)) >> (64u - bits);
    sr = sub ? sa - sb - (int64_t)c : sa + sb + (int64_t)c;
    got = (int64_t)(res << (64u - bits)) >> (64u - bits);
    return sr != got;
}

static void flags_arith(ev_t *x, bool sub) {
    uint16_t bits = x->bits;
    uint64_t mask = mask_of(bits);
    uint64_t a = x->a & mask;
    uint64_t b = x->b & mask;
    uint64_t c = x->cbit & 1u;
    uint64_t res = x->res & mask;
    bool cf;
    flags_zs(x, res, bits);
    if (bits == 0u)
        return;
    if (!sub)
        cf = bits >= 64u ? ((a + b) < a || (a + b + c) < (a + b)) : (a + b + c) > mask;
    else
        cf = a < b || (a - b) < c;
    flag_set(x, RE_FLAG_CF, cf);
    flag_set(x, RE_FLAG_OF, signed_of(a, b, c, res, bits, sub));
}

static uint64_t with_carry(re_op_kind_t op, uint64_t a, uint64_t b, uint64_t c, uint16_t bits) {
    uint64_t r = bin(op, a, b, bits);
    if (c == 0u)
        return r & mask_of(bits);
    if (op == RE_OP_INTADD)
        return (r + (c & 1u)) & mask_of(bits);
    return (r - (c & 1u)) & mask_of(bits);
}

static void do_bin(ev_t *x, const re_ir_op_t *op) {
    uint64_t a = 0;
    uint64_t b = 0;
    uint64_t c = 0;
    uint16_t bits = (uint16_t)(op->out.size * 8u);
    bool use_c = (op->op == RE_OP_INTADD || op->op == RE_OP_INTSUB) && op->in[2].size != 0u;
    bool ok = value_of(x, &op->in[0], op, &a) && value_of(x, &op->in[1], op, &b);
    if (use_c)
        ok = ok && value_of(x, &op->in[2], op, &c);
    if (!ok) {
        set_dest(x, &op->out, 0, false);
        return;
    }
    x->a = a;
    x->b = b;
    x->cbit = use_c ? (c & 1u) : 0u;
    x->bits = bits;
    x->res = with_carry(op->op, a, b, x->cbit, bits);
    set_dest(x, &op->out, x->res, true);
}

static void do_cmp(ev_t *x, const re_ir_op_t *op) {
    uint64_t a = 0;
    uint64_t b = 0;
    uint16_t bits;
    if (op->extra == RE_SETF_ADD || op->extra == RE_SETF_SUB) {
        flags_arith(x, op->extra == RE_SETF_SUB);
        return;
    }
    if (op->extra == RE_SETF_INCDEC) {
        flags_zs(x, x->res, x->bits);
        return;
    }
    if (!value_of(x, &op->in[0], op, &a) || !value_of(x, &op->in[1], op, &b))
        return;
    bits = op->in[0].size ? (uint16_t)(op->in[0].size * 8u) : 64u;
    if (op->extra == RE_SETF_TEST) {
        flags_zs(x, a & b, bits);
        flag_set(x, RE_FLAG_CF, false);
        flag_set(x, RE_FLAG_OF, false);
        return;
    }
    x->a = a;
    x->b = b;
    x->cbit = 0;
    x->bits = bits;
    x->res = (a - b) & mask_of(bits);
    flags_arith(x, true);
}

static void step_op(ev_t *x, const re_ir_op_t *op) {
    uint64_t v = 0;
    switch (op->op) {
        case RE_OP_CONST:
            if (op->out.space == RE_SPACE_CONST && op->out.offset < EV_SLOT) {
                x->cval[op->out.offset] = (uint64_t)op->const_val;
                x->cknown[op->out.offset] = true;
            }
            set_dest(x, &op->out, (uint64_t)op->const_val, true);
            break;
        case RE_OP_VAR:
        case RE_OP_FCAST: {
            // The copied value has to be read before it is passed. Argument order
            // would otherwise publish the zero that v still holds.
            bool known = value_of(x, &op->in[0], op, &v);
            set_dest(x, &op->out, v, known);
            break;
        }
        case RE_OP_CMP:
            do_cmp(x, op);
            break;
        case RE_OP_LOAD:
            do_load(x, op);
            break;
        case RE_OP_STORE:
            do_store(x, op);
            break;
        case RE_OP_XADD:
        case RE_OP_CMPXCHG:
            do_atomic(x, op);
            break;
        case RE_OP_INTADD:
        case RE_OP_INTSUB:
        case RE_OP_INTMUL:
        case RE_OP_INTAND:
        case RE_OP_INTOR:
        case RE_OP_INTXOR:
        case RE_OP_INTSHL:
        case RE_OP_INTSHR:
        case RE_OP_ROL:
        case RE_OP_ROR:
            do_bin(x, op);
            break;
        case RE_OP_BITNOT:
            set_dest(x, &op->out, value_of(x, &op->in[0], op, &v) ? ~v : 0u,
                     value_of(x, &op->in[0], op, &v));
            break;
        case RE_OP_NOP:
            break;
        default:
            if (op->out.space == RE_SPACE_REG)
                set_dest(x, &op->out, 0, false); // an op this evaluator does not model
            break;
    }
}

// One instruction: lower it, then run its ops. A transfer ends the straight run.
static bool step_insn(ev_t *x, const re_insn_t *in, re_arena_t *mem) {
    const re_disasm_t *dis = x->c->dis;
    re_ir_func_t ir;
    re_ir_func_init(&ir);
    if (!dis || !dis->lower || !re_ir_block_begin(&ir, mem, in->addr, in->size))
        return false;
    dis->lower(dis->ctx, in, &ir, mem);
    re_ir_block_end(&ir);
    if (ir.n_blocks)
        for (size_t k = 0; k < ir.blocks[0].n_ops; k++)
            step_op(x, &ir.blocks[0].ops[k]);
    return true;
}

bool re_ireval_run(const re_code_t *c, const re_func_t *fn, re_arena_t *mem, re_ireval_t *ev) {
    ev_t x;
    memset(ev, 0, sizeof(*ev));
    x.e = ev;
    x.c = c;
    x.pc = fn->va;
    x.taken = false;
    while (ev->steps < RE_IR_STEPS && !ev->stopped) {
        re_insn_t in;
        ev->steps++;
        if (!re_code_insn(c, x.pc, &in) || !in.size)
            break;
        if (!step_insn(&x, &in, mem))
            break;
        if (in.is_return || in.is_call)
            break;
        if (in.is_branch && in.is_conditional) {
            ev->stopped = true; // a branch needs the flags, which this run does not track
            break;
        }
        if (in.is_branch)
            break;
        x.pc += in.size;
    }
    return ev->steps > 1u;
}

bool re_ireval_bytes(const re_ireval_t *e, uint64_t va, uint8_t *dst, size_t n) {
    for (size_t i = 0; i < n; i++) {
        bool found = false;
        for (uint32_t w = 0; w < e->n_writes && !found; w++) {
            if (e->wsize[w] == 1u && e->waddr[w] == va + i) {
                dst[i] = (uint8_t)e->wval[w];
                found = true;
            }
        }
        if (!found)
            return false;
    }
    return n > 0;
}
