// re_x64_byte.c - lowers the byte forms whose operands are not what the register says.
// Module: feature (C11).
// Owns: the list of byte opcodes, byte logic, byte multiply and divide, ah to bh.
// Depends: re_x64_byte.h, re_x64_priv.h. Everything else about a byte form is the same as
//          at any other width, and stays in the files that lower those.
#include "features/disasm/lower/re_x64_byte.h"

#include "features/disasm/re_x64_priv.h"

// Each bit is one opcode of the one byte map from 0x80 on whose operands are bytes: the
// immediate group, test, xchg, mov, the string moves, mov of a number, the shifts, and the
// two unary groups.
static const uint32_t kByteOps[4] = {
    0x00000555u, // 80 82 84 86 88 8A
    0x00FF5555u, // A0 A2 A4 A6 A8 AA AC AE, B0 to B7
    0x00050041u, // C0 C6 D0 D2
    0x40400000u, // F6 FE
};

bool re_x64_byte_op(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned map = in->vex ? 2u : RE_INSN_MAP(in); // a vector form reuses the numbers
    if (map == 1u)
        return op == 0xB6u || op == 0xBEu || (op & 0xF0u) == 0x90u || op == 0xB0u || op == 0xC0u;
    if (map != 0u)
        return false;
    if (op < 0x40u)
        return (op & 1u) == 0u && (op & 7u) < 6u;
    return op >= 0x80u && ((kByteOps[(op - 0x80u) / 32u] >> (op & 31u)) & 1u) != 0u;
}

uint8_t re_x64_mem_size(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (re_x64_byte_op(in))
        return 1;
    if (RE_INSN_MAP(in) == 1u && (op == 0xB7u || op == 0xBFu))
        return 2;
    if (RE_INSN_MAP(in) == 0u && op == 0x63u) // movsxd reads the lower half
        return 4;
    return in->opsize ? in->opsize : 8;
}

static bool op3(re_ir_func_t *f, re_arena_t *a, re_op_kind_t kind, re_varnode_t out, re_varnode_t l,
                re_varnode_t r) {
    re_ir_op_t o = x64_lower_mk(kind);
    o.out = out;
    o.in[0] = l;
    o.in[1] = r;
    return x64_lower_push(f, a, o);
}

// l op a number.
static bool op_imm(re_ir_func_t *f, re_arena_t *a, re_op_kind_t kind, re_varnode_t out,
                   re_varnode_t l, int64_t n) {
    re_varnode_t k;
    return x64_lower_imm(f, a, n, &k) && op3(f, a, kind, out, l, k);
}

// v widened into a fresh temporary.
static bool widened(re_ir_func_t *f, re_arena_t *a, re_varnode_t v, uint16_t size, bool sgn,
                    re_varnode_t *out) {
    re_ir_op_t o = x64_lower_mk(RE_OP_CAST);
    o.out = *out = x64_lower_uniq(f, size);
    o.in[0] = v;
    o.const_val = v.size;
    o.extra = sgn ? RE_CAST_SIGNED : 0u;
    return x64_lower_push(f, a, o);
}

static bool is_high(const re_insn_t *in, unsigned r) {
    return !in->rex && r >= 4u && r < 8u;
}

bool x64_byte_logic(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, re_op_kind_t kind,
                    bool *done) {
    unsigned op = RE_INSN_OPCODE(in);
    bool acc = op < 0x40u && (op & 7u) == 4u;
    bool imm = acc || op >= 0x80u;
    bool to_reg = !imm && (op & 2u) != 0u;
    unsigned r = acc ? 0u : to_reg ? in->reg : in->rm;
    re_varnode_t dst = re_ir_vn(RE_SPACE_REG, 4, (uint16_t)r), low, src;
    low = re_ir_vn(RE_SPACE_REG, 1, (uint16_t)r);
    *done = false;
    if ((!acc && !to_reg && in->is_mem) || is_high(in, r))
        return true;
    if (kind == RE_OP_INTAND ? !imm || (in->imm & 0x80) == 0
                             : kind != RE_OP_INTOR && kind != RE_OP_INTXOR)
        return true;
    *done = true;
    if (imm) {
        int64_t n = kind == RE_OP_INTAND ? in->imm | ~(int64_t)0xFF : in->imm & 0xFF;
        return op_imm(f, a, kind, dst, dst, n) && x64_flags_result(f, a, RE_SETF_LOGIC, low);
    }
    if (!in->is_mem && in->reg == in->rm) // or of a register with itself only sets flags
        return x64_flags_result(f, a, RE_SETF_LOGIC, low);
    src = x64_lower_reg(in, in->reg);
    if (to_reg && !x64_ld_read_rm(f, a, in, 1, &src))
        return false;
    return widened(f, a, src, 4, false, &src) && op3(f, a, kind, dst, dst, src) &&
           x64_flags_result(f, a, RE_SETF_LOGIC, low);
}

bool x64_byte_muldiv(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in) {
    unsigned sel = in->reg & 7u;
    bool sgn = (sel & 1u) != 0u;
    re_varnode_t ax = re_ir_vn(RE_SPACE_REG, 2, 0), val, l, q, m, n;
    if (sel < 4u || !x64_ld_read_rm(f, a, in, 1, &val) || !widened(f, a, val, 2, sgn, &val))
        return false;
    if (sel < 6u)
        return widened(f, a, re_ir_vn(RE_SPACE_REG, 1, 0), 2, sgn, &l) &&
               op3(f, a, RE_OP_INTMUL, ax, l, val);
    l = x64_lower_uniq(f, 2);
    q = x64_lower_uniq(f, 2);
    m = x64_lower_uniq(f, 2);
    n = x64_lower_uniq(f, 2);
    // The quotient goes to al and the remainder to ah.
    return op3(f, a, RE_OP_VAR, l, ax, re_ir_vn(RE_SPACE_UNIQUE, 0, 0)) &&
           op3(f, a, sgn ? RE_OP_INTDIV : RE_OP_INTUDIV, q, l, val) &&
           op3(f, a, sgn ? RE_OP_INTMOD : RE_OP_INTUMOD, m, l, val) &&
           op_imm(f, a, RE_OP_INTSHL, n, m, 8) && op_imm(f, a, RE_OP_INTAND, q, q, 0xFF) &&
           op3(f, a, RE_OP_INTOR, ax, n, q);
}

static bool names_high(re_varnode_t v) {
    return v.space == RE_SPACE_REG && v.size == 1u && v.offset >= 4u && v.offset < 8u;
}

// The temporaries that stand for ah, ch, dh and bh within one instruction.
typedef struct {
    re_varnode_t now[4]; // size 0 until the register is read or written
    bool wrote[4];
} high_t;

static bool take_high(re_ir_func_t *f, re_arena_t *a, high_t *h, re_varnode_t *v) {
    unsigned r = v->offset - 4u;
    if (!h->now[r].size) {
        re_varnode_t t = x64_lower_uniq(f, 4), b = x64_lower_uniq(f, 1);
        re_ir_op_t o = x64_lower_mk(RE_OP_CAST);
        if (!op_imm(f, a, RE_OP_INTSHR, t, re_ir_vn(RE_SPACE_REG, 4, (uint16_t)r), 8))
            return false;
        o.out = b;
        o.in[0] = t;
        o.const_val = 4;
        if (!x64_lower_push(f, a, o))
            return false;
        h->now[r] = b;
    }
    *v = h->now[r];
    return true;
}

// The register with its second byte replaced.
static bool put_high(re_ir_func_t *f, re_arena_t *a, const high_t *h, unsigned r) {
    re_varnode_t reg = re_ir_vn(RE_SPACE_REG, 4, (uint16_t)r), wide, up, rest;
    if (!widened(f, a, h->now[r], 4, false, &wide))
        return false;
    up = x64_lower_uniq(f, 4);
    rest = x64_lower_uniq(f, 4);
    return op_imm(f, a, RE_OP_INTSHL, up, wide, 8) &&
           op_imm(f, a, RE_OP_INTAND, rest, reg, 0xFFFF00FF) &&
           op3(f, a, RE_OP_INTOR, reg, rest, up);
}

bool x64_byte_high(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, size_t first) {
    re_ir_block_t *b = f->n_blocks ? &f->blocks[f->n_blocks - 1] : NULL;
    size_t n = b ? b->n_ops - first : 0;
    re_ir_op_t *ops;
    high_t h = {0};
    bool any = false;
    if (!n || in->rex || in->vex || !re_x64_byte_op(in))
        return true;
    for (size_t k = first; k < b->n_ops; k++) {
        any = any || names_high(b->ops[k].out);
        for (unsigned i = 0; i < 4u; i++)
            any = any || names_high(b->ops[k].in[i]);
    }
    if (!any)
        return true;
    ops = (re_ir_op_t *)re_arena_memdup(a, b->ops + first, n * sizeof(*ops));
    if (!ops)
        return false;
    b->n_ops = first;
    for (size_t k = 0; k < n; k++) {
        for (unsigned i = 0; i < 4u; i++)
            if (names_high(ops[k].in[i]) && !take_high(f, a, &h, &ops[k].in[i]))
                return false;
        if (names_high(ops[k].out)) {
            unsigned r = ops[k].out.offset - 4u;
            ops[k].out = h.now[r] = x64_lower_uniq(f, 1);
            h.wrote[r] = true;
        }
        if (!x64_lower_push(f, a, ops[k]))
            return false;
    }
    for (unsigned r = 0; r < 4u; r++)
        if (h.wrote[r] && !put_high(f, a, &h, r))
            return false;
    return true;
}
