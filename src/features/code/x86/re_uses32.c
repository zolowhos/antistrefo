// re_uses32.c - the general registers a 32-bit x86 instruction reads and writes.
// Module: feature (C11).
// Owns: the read and write masks, one opcode family at a time.
// Depends: re_uses32.h. An opcode it does not know reads both operands and writes the
//           first, which is what most of the rest do.
#include "features/code/x86/re_uses32.h"

#include <stdbool.h>

#define A (1u << 0)
#define C (1u << 1)
#define D (1u << 2)
#define B (1u << 3)

typedef struct {
    uint32_t reg; // the ModRM reg operand as a mask
    uint32_t rm;  // the ModRM rm operand as a mask, 0 when it is memory
    uint32_t rd;
    uint32_t wr;
} use_t;

// ah, ch, dh and bh are parts of the first four registers.
static uint32_t mask(unsigned r, bool byte) {
    return 1u << (byte ? r & 3u : r & 7u);
}

// The eight arithmetic operations. A register subtracted from or xored with itself is a
// constant, and sbb with itself reads only the carry.
static void alu(use_t *u, unsigned op, unsigned form) {
    bool same = u->reg == u->rm && (op == 3u || op == 5u || op == 6u);
    if (form >= 4u) {
        u->rd |= A;
        u->wr |= op == 7u ? 0u : A;
        return;
    }
    if (!same)
        u->rd |= u->reg | u->rm;
    if (op != 7u)
        u->wr |= form < 2u ? u->rm : u->reg;
}

// The same operations against a constant: or with -1 and and with 0 only write.
static void alu_imm(use_t *u, const re_insn_t *in, unsigned digit) {
    if (!((digit == 1u && in->imm == -1) || (digit == 4u && in->imm == 0)))
        u->rd |= u->rm;
    if (digit != 7u)
        u->wr |= u->rm;
}

static void unary(use_t *u, unsigned op, unsigned digit) {
    if (op >= 0xFEu) { // inc, dec, call, jmp, push
        u->rd |= digit == 6u ? 0u : u->rm;
        u->wr |= digit < 2u ? u->rm : 0u;
        return;
    }
    u->rd |= u->rm;
    if (digit == 2u || digit == 3u)
        u->wr |= u->rm;
    if (digit >= 4u) { // mul, imul, div, idiv
        u->rd |= A | (digit >= 6u && op == 0xF7u ? D : 0u);
        u->wr |= A | (op == 0xF7u ? D : 0u);
    }
}

static void no_modrm(use_t *u, const re_insn_t *in, unsigned op) {
    if (op >= 0x58u && op <= 0x5Fu)
        u->wr |= mask(op, false); // pop
    else if (op >= 0x90u && op <= 0x97u) {
        u->rd |= op == 0x90u ? 0u : A | mask(op, false);
        u->wr |= op == 0x90u ? 0u : A | mask(op, false);
    } else if (op == 0x99u) {
        u->rd |= A;
        u->wr |= D; // cdq
    } else if (op >= 0xB0u && op <= 0xBFu)
        u->wr |= mask(op, op < 0xB8u);
    else if (op >= 0xE0u && op <= 0xE3u)
        u->rd |= C; // loop, jecxz
    else if (op >= 0xA4u && op <= 0xAFu && in->pfx >= 2u) {
        u->rd |= C; // a repeated string instruction counts in ecx
        u->wr |= C;
    }
}

static void map0(use_t *u, const re_insn_t *in, unsigned op) {
    unsigned digit = ((unsigned)in->modrm >> 3) & 7u;
    if (op < 0x40u && (op & 7u) < 6u)
        alu(u, op >> 3, op & 7u);
    else if (!in->has_modrm)
        no_modrm(u, in, op);
    else if (op >= 0x80u && op <= 0x83u)
        alu_imm(u, in, digit);
    else if (op == 0x84u || op == 0x85u)
        u->rd |= u->reg | u->rm;
    else if (op == 0x86u || op == 0x87u) {
        u->rd |= u->reg | u->rm;
        u->wr |= u->reg | u->rm;
    } else if (op == 0x88u || op == 0x89u) {
        u->rd |= u->reg;
        u->wr |= u->rm;
    } else if (op == 0x8Au || op == 0x8Bu || op == 0x69u || op == 0x6Bu) {
        u->rd |= u->rm;
        u->wr |= u->reg;
    } else if (op == 0x8Du)
        u->wr |= u->reg;
    else if (op == 0x8Fu || op == 0xC6u || op == 0xC7u)
        u->wr |= u->rm;
    else if (op == 0xC0u || op == 0xC1u || (op >= 0xD0u && op <= 0xD3u)) {
        u->rd |= u->rm | (op == 0xD2u || op == 0xD3u ? C : 0u);
        u->wr |= u->rm;
    } else if (op >= 0xF6u)
        unary(u, op, digit);
}

// The two byte map. The record numbers the operands of a vector instruction as vector
// registers, so the few that also take a general one are read from the ModRM byte.
static void map1(use_t *u, const re_insn_t *in, unsigned op) {
    uint32_t reg = 1u << ((in->modrm >> 3) & 7u);
    uint32_t rm = in->is_mem ? 0u : 1u << (in->modrm & 7u);
    if (op == 0xA2u) { // cpuid
        u->rd |= A;
        u->wr |= A | B | C | D;
    } else if (op == 0x31u) // rdtsc
        u->wr |= A | D;
    else if (op == 0x2Au || op == 0x6Eu)
        u->rd |= in->pfx || op == 0x6Eu ? rm : 0u; // from a general register
    else if (op == 0x7Eu && in->pfx != 2u)
        u->wr |= rm;
    else if (op == 0x2Cu || op == 0x2Du || op == 0x50u || op == 0xD7u)
        u->wr |= reg; // to a general register
    else if (op >= 0x90u && op <= 0x9Fu)
        u->wr |= mask(in->rm, true) & (in->is_mem ? 0u : ~0u); // setcc
    else if (op == 0xB6u || op == 0xB7u || op == 0xBEu || op == 0xBFu || op == 0xBCu ||
             op == 0xBDu) {
        u->rd |= in->is_mem ? 0u : mask(in->rm, op == 0xB6u || op == 0xBEu);
        u->wr |= reg;
    } else if ((op >= 0x40u && op <= 0x4Fu) || op == 0xAFu) {
        u->rd |= reg | rm;
        u->wr |= reg;
    } else if (op >= 0xA3u && op <= 0xBBu) { // bt, shld, shrd, cmpxchg
        u->rd |= reg | rm | (op == 0xA5u || op == 0xADu ? C : 0u);
        u->wr |= op == 0xA3u ? 0u : rm;
    } else if (op >= 0xC8u && op <= 0xCFu) {
        u->rd |= mask(op, false);
        u->wr |= mask(op, false); // bswap
    }
}

// The instructions a compiler pads with, which name registers and leave them as they are:
// mov edi, edi and lea ecx, [ecx] with any register and a displacement of zero.
static bool is_filler(const re_insn_t *in) {
    if (in->insn_id == 0x8Bu || in->insn_id == 0x89u)
        return !in->is_mem && in->reg == in->rm;
    return in->insn_id == 0x8Du && in->base == in->reg && in->index == RE_REG_NONE && in->disp == 0;
}

void re_uses32(const re_insn_t *in, uint32_t *reads, uint32_t *writes) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned map = RE_INSN_MAP(in);
    bool byte =
        map == 0u && ((op < 0x40u && !(op & 1u)) || op == 0x80u || op == 0x82u || op == 0x84u ||
                      op == 0x86u || op == 0x88u || op == 0x8Au || op == 0xC0u || op == 0xC6u ||
                      op == 0xD0u || op == 0xD2u || op == 0xF6u || op == 0xFEu);
    use_t u = {0, 0, 0, 0};
    if (in->has_modrm && map == 0u && !(op >= 0xD8u && op <= 0xDFu)) {
        u.reg = mask(in->reg, byte);
        u.rm = in->is_mem ? 0u : mask(in->rm, byte);
    }
    *reads = 0;
    *writes = 0;
    if (is_filler(in))
        return;
    if (map == 0u)
        map0(&u, in, op);
    else if (map == 1u)
        map1(&u, in, op);
    if (in->is_mem) {
        u.rd |= in->base < 8u ? 1u << in->base : 0u;
        u.rd |= in->index < 8u ? 1u << in->index : 0u;
    }
    *reads = u.rd;
    *writes = u.wr;
}
