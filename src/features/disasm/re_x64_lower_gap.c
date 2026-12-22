// re_x64_lower_gap.c - string ops, cmpxchg, xadd, and explicit x87 the lowerer skips.
// Module: feature (C11).
// Owns: REP string moves, cmpxchg, xadd, and st(i) arithmetic named in the encoding.
// Depends: re_x64_priv.h. Called only after the existing lowerer returns false.
//           Implicit x87 stack rotation stays unlowered. No stack-depth tracking.
#include "features/disasm/re_x64_priv.h"

#include "features/dec/re_ir.h"

// Whether the prefixes in front of the opcode include b1 or b2. The record keeps no
// prefix flags of its own, so they are read back off the raw encoding.
static bool raw_prefix(const re_insn_t *in, uint8_t b1, uint8_t b2) {
    uint8_t n = in->size < sizeof(in->raw) ? in->size : (uint8_t)sizeof(in->raw);
    uint8_t i;
    for (i = 0; i < n; i++) {
        uint8_t b = in->raw[i];
        if (b == b1 || b == b2)
            return true;
        if ((b & 0xF0u) == 0x40u || b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65)
            continue;
        break;
    }
    return false;
}

static bool raw_rep(const re_insn_t *in) {
    return raw_prefix(in, 0xF2, 0xF3);
}

static uint16_t str_w(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (op == 0xA4 || op == 0xAA || op == 0xAC || op == 0xAE)
        return 1;
    return (uint16_t)in->opsize;
}

static bool str_count(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, re_varnode_t *out) {
    if (raw_rep(in)) {
        *out = re_ir_vn(RE_SPACE_REG, 8, 1);
        return true;
    }
    return x64_lower_imm(f, a, 1, out);
}

static bool lower_lods(re_ir_func_t *f, re_arena_t *a, uint16_t w) {
    re_ir_op_t o = x64_lower_mk(RE_OP_LOAD);
    o.out = re_ir_vn(RE_SPACE_REG, w, 0);
    o.in[0] = re_ir_vn(RE_SPACE_REG, 8, 6);
    return x64_lower_push(f, a, o);
}

static bool lower_scas(re_ir_func_t *f, re_arena_t *a, uint16_t w) {
    re_varnode_t mem = x64_lower_uniq(f, w);
    re_ir_op_t o = x64_lower_mk(RE_OP_LOAD);
    o.out = mem;
    o.in[0] = re_ir_vn(RE_SPACE_REG, 8, 7);
    if (!x64_lower_push(f, a, o))
        return false;
    o = x64_lower_mk(RE_OP_CMP);
    o.in[0] = re_ir_vn(RE_SPACE_REG, w, 0);
    o.in[1] = mem;
    o.out = re_ir_vn(RE_SPACE_FLAG, 1, RE_FLAG_ZF);
    o.extra = RE_SETF_CMP;
    return x64_lower_push(f, a, o);
}

static bool lower_string(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    unsigned op = RE_INSN_OPCODE(in);
    re_ir_op_t o;
    re_varnode_t n;
    uint16_t w = str_w(in);
    if (op == 0xAC)
        return lower_lods(f, a, w);
    if (op == 0xAE)
        return lower_scas(f, a, w);
    if (!str_count(f, a, in, &n))
        return false;
    o = x64_lower_mk(op == 0xAA || op == 0xAB ? RE_OP_MEMSET : RE_OP_MEMCPY);
    o.in[0] = re_ir_vn(RE_SPACE_REG, 8, 7);
    o.in[1] =
        op == 0xAA || op == 0xAB ? re_ir_vn(RE_SPACE_REG, w, 0) : re_ir_vn(RE_SPACE_REG, 8, 6);
    o.in[2] = n;
    o.out = re_ir_vn(RE_SPACE_REG, w, 7);
    return x64_lower_push(f, a, o);
}

// The byte forms that name ah through bh (no REX) are left unlifted: the register file
// here has no name for them, and printing the low byte of another register is wrong.
static bool high_byte(const re_insn_t *in, uint16_t sz) {
    return sz == 1 && !in->rex && (in->reg >= 4u || (!in->is_mem && in->rm >= 4u));
}

// A copy of a register into a fresh temporary, taken before the instruction writes it.
static bool keep(re_ir_func_t *f, re_arena_t *a, re_varnode_t reg, re_varnode_t *out) {
    re_ir_op_t o = x64_lower_mk(RE_OP_VAR);
    *out = x64_lower_uniq(f, reg.size);
    o.out = *out;
    o.in[0] = reg;
    return x64_lower_push(f, a, o);
}

// The old value of the r/m destination of the unlocked forms, with its address kept for
// the write back. A register destination has no address.
static bool rm_old(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a, uint16_t sz,
                   re_varnode_t *addr, re_varnode_t *old) {
    re_ir_op_t o = x64_lower_mk(in->is_mem ? RE_OP_LOAD : RE_OP_VAR);
    *addr = (re_varnode_t){0};
    if (in->is_mem && !x64_lower_addr(f, a, in, addr))
        return false;
    *old = x64_lower_uniq(f, sz);
    o.out = *old;
    o.in[0] = in->is_mem ? *addr : re_ir_vn(RE_SPACE_REG, sz, in->rm);
    return x64_lower_push(f, a, o);
}

// The new value into the r/m destination: a store through the address, or a copy.
static bool rm_put(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a, re_varnode_t addr,
                   re_varnode_t val) {
    re_ir_op_t o = x64_lower_mk(in->is_mem ? RE_OP_STORE : RE_OP_VAR);
    if (in->is_mem) {
        o.in[0] = re_ir_vn(RE_SPACE_HEAP, val.size, 0);
        o.in[1] = val;
        o.in[2] = addr;
    } else {
        o.out = re_ir_vn(RE_SPACE_REG, val.size, in->rm);
        o.in[0] = val;
    }
    return x64_lower_push(f, a, o);
}

// The locked memory form, both instructions: out := *in0, then the update, as one op
// the emitter prints as the intrinsic rather than a load and a store that hide the
// atomicity. cmpxchg passes the new value in in2.
static bool locked(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a, re_op_kind_t kind,
                   re_varnode_t out, re_varnode_t in1) {
    re_varnode_t addr;
    re_ir_op_t o = x64_lower_mk(kind);
    if (!x64_lower_addr(f, a, in, &addr))
        return false;
    o.out = out;
    o.in[0] = addr;
    o.in[1] = in1;
    if (kind == RE_OP_CMPXCHG)
        o.in[2] = re_ir_vn(RE_SPACE_REG, out.size, in->reg);
    return x64_lower_push(f, a, o);
}

static bool is_locked(const re_insn_t *in) {
    return in->is_mem && raw_prefix(in, 0xF0, 0xF0);
}

// cmpxchg compares the accumulator with the destination: equal, the destination takes
// the source; not, it keeps its value. Either way the accumulator ends up holding the
// old destination, and the flags are those of cmp accumulator, destination, which is
// what the retry loop around it branches on. The comparand is copied first because
// the accumulator is overwritten. Unlocked it is plain ops, with the new value picked
// before the accumulator is written, so a source of the accumulator reads it as it was.
static bool lower_cmpxchg(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    uint16_t sz = RE_INSN_OPCODE(in) == 0xB0 ? 1u : (uint16_t)in->opsize;
    re_varnode_t acc = re_ir_vn(RE_SPACE_REG, sz, 0), cmp, addr, old, pick;
    re_ir_op_t o = x64_lower_mk(RE_OP_SELECT);
    if (high_byte(in, sz) || !keep(f, a, acc, &cmp))
        return false;
    if (is_locked(in))
        return locked(in, f, a, RE_OP_CMPXCHG, acc, cmp) &&
               x64_flags_pair(f, a, RE_SETF_CMP, cmp, acc);
    if (!rm_old(in, f, a, sz, &addr, &old) || !x64_flags_pair(f, a, RE_SETF_CMP, cmp, old))
        return false;
    pick = x64_lower_uniq(f, sz);
    o.extra = RE_CC_JE;
    o.out = pick;
    o.in[0] = old;
    o.in[1] = re_ir_vn(RE_SPACE_REG, sz, in->reg);
    if (!x64_lower_push(f, a, o))
        return false;
    o = x64_lower_mk(RE_OP_VAR);
    o.out = acc;
    o.in[0] = old;
    return x64_lower_push(f, a, o) && rm_put(in, f, a, addr, pick);
}

// xadd. Locked on memory it is what InterlockedExchangeAdd and InterlockedIncrement
// compile to. Otherwise the old destination goes to the source register and the sum to
// the destination, as plain arithmetic; the source is written before the destination,
// so xadd eax, eax doubles eax the way the processor does. The addend is copied first
// because the source register is overwritten with the old value.
static bool lower_xadd(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    uint16_t sz = RE_INSN_OPCODE(in) == 0xC0 ? 1u : (uint16_t)in->opsize;
    re_varnode_t src = re_ir_vn(RE_SPACE_REG, sz, in->reg), add, addr, old, sum;
    re_ir_op_t o = x64_lower_mk(RE_OP_INTADD);
    if (high_byte(in, sz) || !keep(f, a, src, &add))
        return false;
    if (is_locked(in))
        return locked(in, f, a, RE_OP_XADD, src, add);
    if (!rm_old(in, f, a, sz, &addr, &old))
        return false;
    sum = x64_lower_uniq(f, sz);
    o.out = sum;
    o.in[0] = old;
    o.in[1] = add;
    if (!x64_lower_push(f, a, o))
        return false;
    o = x64_lower_mk(RE_OP_VAR);
    o.out = src;
    o.in[0] = old;
    if (!x64_lower_push(f, a, o) || !rm_put(in, f, a, addr, sum))
        return false;
    return x64_flags_result(f, a, RE_SETF_ADD, sum);
}

static re_op_kind_t x87_kind(unsigned grp) {
    if (grp == 0u)
        return RE_OP_FADD;
    if (grp == 1u)
        return RE_OP_FMUL;
    if (grp == 4u || grp == 5u)
        return RE_OP_FSUB;
    return RE_OP_FDIV;
}

static bool lower_x87(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    unsigned grp = in->reg & 7u;
    unsigned sti = 64u + (in->rm & 7u);
    re_ir_op_t o;
    if (grp == 2u || grp == 3u)
        return false;
    o = x64_lower_mk(x87_kind(grp));
    if (RE_INSN_OPCODE(in) == 0xD8) {
        o.out = re_ir_vn(RE_SPACE_REG, 8, 64);
        o.in[0] = o.out;
        o.in[1] = re_ir_vn(RE_SPACE_REG, 8, (uint16_t)sti);
    } else {
        o.out = re_ir_vn(RE_SPACE_REG, 8, (uint16_t)sti);
        o.in[0] = o.out;
        o.in[1] = re_ir_vn(RE_SPACE_REG, 8, 64);
    }
    if (grp == 5u || grp == 7u) {
        re_varnode_t t = o.in[0];
        o.in[0] = o.in[1];
        o.in[1] = t;
    }
    return x64_lower_push(f, a, o);
}

// fldz pushes +0.0. ST(0) is register 64. fld1 (D9 E8) is a different constant and
// stays unlifted until its value is pinned the same way.
static bool lower_fldz(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    re_ir_op_t o;
    if (RE_INSN_OPCODE(in) != 0xD9 || in->mod != 3)
        return false;
    if ((in->reg & 7u) != 5u || (in->rm & 7u) != 6u)
        return false;
    o = x64_lower_mk(RE_OP_CONST);
    o.out = re_ir_vn(RE_SPACE_REG, 8, 64);
    o.const_val = 0;
    return x64_lower_push(f, a, o);
}

// fstp to memory stores ST(0) and pops. D9 /3 is a float, DD /3 a double.
// fstp st(0) (DD D8) only discards the x87 top. No integer state changes.
static bool lower_fstp_mem(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    unsigned op = RE_INSN_OPCODE(in);
    uint16_t w;
    if (op == 0xDD && in->mod == 3 && (in->reg & 7u) == 3u && (in->rm & 7u) == 0u)
        return x64_ld_nop(f, a);
    if (in->mod == 3 || (in->reg & 7u) != 3u)
        return false;
    if (op != 0xD9 && op != 0xDD)
        return false;
    w = op == 0xD9 ? 4u : 8u;
    return x64_ld_store_rm(f, a, in, re_ir_vn(RE_SPACE_REG, w, 64));
}

bool x64_lower_gap(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned map = RE_INSN_MAP(in);
    if (!x64_lower_uniq_ok(f))
        return false;
    if (map == 0 &&
        (op == 0xA4 || op == 0xA5 || op == 0xAA || op == 0xAB || op == 0xAC || op == 0xAE))
        return lower_string(in, f, a);
    if (map == 1 && (op == 0xB0 || op == 0xB1))
        return lower_cmpxchg(in, f, a);
    if (map == 1 && (op == 0xC0 || op == 0xC1))
        return lower_xadd(in, f, a);
    if (map == 0 && lower_fldz(in, f, a))
        return true;
    if (map == 0 && lower_fstp_mem(in, f, a))
        return true;
    if (map == 0 && (op == 0xD8 || op == 0xDC) && in->mod == 3)
        return lower_x87(in, f, a);
    return false;
}
