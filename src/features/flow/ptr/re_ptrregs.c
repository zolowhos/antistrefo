// re_ptrregs.c - which known pointer each x64 register holds.
// Module: feature (C11).
// Owns: the effect of every instruction form that leaves some registers alone.
// Depends: re_ptrregs.h. A form that is not listed empties every register.
#include "features/flow/ptr/re_ptrregs.h"

#include <string.h>

#define RAX 0u
#define RCX 1u
#define RDX 2u
#define RBX 3u
#define VOLATILE_MASK 0x0F07u

static void drop(re_ptrregs_t *s, uint32_t mask) {
    s->live &= ~mask;
}

static uint32_t bit(unsigned reg) {
    return 1u << (reg & 15u);
}

static uint32_t rm_bit(const re_insn_t *in, bool byte) {
    if (in->is_mem)
        return 0;
    return bit(in->rm) | (byte ? bit(in->rm & 3u) : 0u);
}

static uint32_t reg_bit(const re_insn_t *in, bool byte) {
    return bit(in->reg) | (byte ? bit(in->reg & 3u) : 0u);
}

void re_ptrregs_clear(re_ptrregs_t *s) {
    s->live = 0;
}

void re_ptrregs_put(re_ptrregs_t *s, unsigned reg, const re_ptrval_t *v) {
    if (reg >= RE_PTR_REGS)
        return;
    drop(s, bit(reg));
    if (v->kind == RE_PTR_NONE)
        return;
    s->r[reg] = *v;
    s->live |= bit(reg);
}

re_ptrval_t re_ptrregs_get(const re_ptrregs_t *s, unsigned reg) {
    re_ptrval_t none;
    memset(&none, 0, sizeof(none));
    return reg < RE_PTR_REGS && (s->live & bit(reg)) ? s->r[reg] : none;
}

void re_ptrregs_call(re_ptrregs_t *s) {
    drop(s, VOLATILE_MASK);
}

static void move(re_ptrregs_t *s, const re_insn_t *in, unsigned dst, unsigned src) {
    re_ptrval_t v = re_ptrregs_get(s, in->opsize == 8 ? src : RE_PTR_REGS);
    re_ptrregs_put(s, dst, &v);
}

static uint32_t arith(const re_insn_t *in, unsigned op) {
    bool byte = (op & 1u) == 0;
    if (op >= 0x38u)
        return 0;
    if ((op & 7u) >= 4u)
        return bit(RAX);
    return (op & 7u) < 2u ? rm_bit(in, byte) : reg_bit(in, byte);
}

static uint32_t short_form(const re_insn_t *in, unsigned op) {
    uint32_t low = bit((op & 7u) | ((in->rex & 1u) << 3));
    if (op >= 0x50u && op <= 0x57u)
        return 0;
    if (op >= 0x91u && op <= 0x97u)
        return low | bit(RAX);
    if (op >= 0xB0u && op <= 0xB7u)
        return low | bit(op & 3u);
    if (op == 0x90u)
        return in->rex & 1u ? low | bit(RAX) : 0u;
    return low;
}

static uint32_t group(const re_insn_t *in, unsigned op) {
    unsigned digit = ((unsigned)in->modrm >> 3) & 7u;
    if (op == 0xF6u || op == 0xF7u) {
        if (digit < 2u)
            return 0;
        return digit < 4u ? rm_bit(in, op == 0xF6u) : bit(RAX) | bit(RDX);
    }
    if (digit < 2u)
        return rm_bit(in, op == 0xFEu);
    return op == 0xFFu && digit == 6u ? 0u : ~0u;
}

static uint32_t one_byte(const re_insn_t *in, unsigned op) {
    if (op < 0x40u && (op & 7u) < 6u)
        return arith(in, op);
    if ((op >= 0x50u && op <= 0x5Fu) || (op >= 0x90u && op <= 0x97u) ||
        (op >= 0xB0u && op <= 0xBFu))
        return short_form(in, op);
    if (op >= 0x70u && op <= 0x7Fu)
        return 0;
    if ((op >= 0x80u && op <= 0x83u) || (op >= 0xD0u && op <= 0xD3u) || op == 0xC0u || op == 0xC1u)
        return rm_bit(in, op == 0x80u || op == 0xC0u || op == 0xD0u || op == 0xD2u);
    if (op == 0x88u || op == 0xC6u || op == 0xC7u)
        return in->modrm == 0xF8u ? ~0u : rm_bit(in, op != 0xC7u);
    if (op == 0x63u || op == 0x69u || op == 0x6Bu || op == 0x8Au)
        return reg_bit(in, op == 0x8Au);
    if (op == 0x68u || op == 0x6Au || op == 0x84u || op == 0x85u || op == 0xA8u || op == 0xA9u)
        return 0;
    if (op == 0x86u || op == 0x87u)
        return rm_bit(in, op == 0x86u) | reg_bit(in, op == 0x86u);
    if (op == 0x98u || op == 0x99u)
        return bit(RAX) | bit(RDX);
    if (op == 0xF6u || op == 0xF7u || op == 0xFEu || op == 0xFFu)
        return group(in, op);
    return ~0u;
}

static uint32_t two_byte(const re_insn_t *in, unsigned op) {
    if (in->vex && op >= 0x90u && op <= 0x9Fu)
        return ~0u;
    if (op == 0x1Eu && in->pfx == 2u && in->modrm != 0xFAu)
        return ~0u;
    if ((op >= 0x10u && op <= 0x1Fu) || op == 0x28u || op == 0x29u || op == 0x2Au || op == 0x2Bu ||
        op == 0x2Eu || op == 0x2Fu || op == 0x0Du || op == 0xA3u)
        return 0;
    if ((op >= 0x51u && op <= 0x77u) || op == 0x7Cu || op == 0x7Du || op == 0x7Fu ||
        (op >= 0x80u && op <= 0x8Fu))
        return 0;
    if (op == 0xC2u || op == 0xC4u || op == 0xC6u || (op >= 0xD0u && op != 0xD7u && op != 0xFFu))
        return 0;
    if (op == 0x7Eu)
        return in->pfx == 2u ? 0u : rm_bit(in, false);
    if (op == 0x2Cu || op == 0x2Du || op == 0x50u || op == 0xC5u || op == 0xD7u ||
        (op >= 0x40u && op <= 0x4Fu) || op == 0xAFu || op == 0xB6u || op == 0xB7u ||
        (op >= 0xBCu && op <= 0xBFu) || (op == 0xB8u && in->pfx == 2u))
        return reg_bit(in, false);
    if (op >= 0x90u && op <= 0x9Fu)
        return rm_bit(in, true);
    if (op == 0xA4u || op == 0xA5u || op == 0xABu || op == 0xACu || op == 0xADu || op == 0xB3u ||
        op == 0xBAu || op == 0xBBu)
        return rm_bit(in, false);
    if (op == 0xB0u || op == 0xB1u)
        return bit(RAX) | rm_bit(in, op == 0xB0u);
    if (op == 0xC0u || op == 0xC1u)
        return rm_bit(in, op == 0xC0u) | reg_bit(in, op == 0xC0u);
    if (op >= 0xC8u && op <= 0xCFu)
        return bit((op & 7u) | ((in->rex & 1u) << 3));
    if (op == 0xA2u)
        return bit(RAX) | bit(RCX) | bit(RDX) | bit(RBX);
    if (op == 0x31u)
        return bit(RAX) | bit(RDX);
    return ~0u;
}

void re_ptrregs_step(re_ptrregs_t *s, const re_insn_t *in) {
    unsigned map = RE_INSN_MAP(in);
    unsigned op = RE_INSN_OPCODE(in);
    uint32_t gone = ~0u;
    if (!s->live)
        return;
    if (map == 0u && op == 0x8Bu) {
        move(s, in, in->reg, in->is_mem ? RE_PTR_REGS : in->rm);
        return;
    }
    if (map == 0u && op == 0x89u) {
        if (!in->is_mem)
            move(s, in, in->rm, in->reg);
        return;
    }
    if (map == 0u && op == 0x8Du)
        gone = bit(in->reg);
    else if (map == 0u)
        gone = one_byte(in, op);
    else if (map == 1u)
        gone = two_byte(in, op);
    else if (map == 2u && op < 0xE0u)
        gone = 0;
    else if (map == 3u && op < 0xF0u && !(op >= 0x14u && op <= 0x17u) &&
             !(op >= 0x60u && op <= 0x63u))
        gone = 0;
    drop(s, gone);
}
