// re_jrun.c - follows registers through the instructions in front of an indirect jump.
// Module: feature (C11).
// Owns: which registers an instruction writes, bounds checks, and table reads.
// Depends: re_jrun.h, re_code. This is deliberately not a data flow analysis: the walk is
//          linear, and a register that was written in any other way than a plain load of
//          an address is unknown.
#include "features/code/jump/re_jrun.h"

#define BIT(r) ((uint16_t)(1u << ((r) & 15u)))
#define AX_DX 0x0005u
#define VOLATILE 0x0F07u  // rax, rcx, rdx and r8 to r11: what a call may change anywhere
#define STRING_OP 0x00C3u // rax, rcx, rsi and rdi
#define MAX_CASES 100000u // a number past this is no count of cases

static uint16_t rm_of(const re_insn_t *in) {
    return in->has_modrm && !in->is_mem ? BIT(in->rm) : 0u;
}

// The register that the low bits of an opcode name.
static uint16_t low_of(const re_insn_t *in) {
    return BIT((RE_INSN_OPCODE(in) & 7u) | ((in->rex & 1u) != 0 ? 8u : 0u));
}

static uint16_t arith_writes(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (op >= 0x38u || (op & 7u) > 5u) // cmp, and what is no arithmetic
        return 0;
    if ((op & 7u) > 3u)
        return BIT(0);
    return (op & 2u) != 0 ? BIT(in->reg) : rm_of(in);
}

// The registers an instruction with a one byte opcode writes.
static uint16_t writes_one(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned digit = ((unsigned)in->modrm >> 3) & 7u;
    if (op < 0x40u)
        return arith_writes(in);
    if (op < 0x50u || (op >= 0x58u && op < 0x60u) || (op >= 0xB0u && op < 0xC0u))
        return low_of(in); // inc and dec of 32-bit code, pop, mov of a number
    if (op > 0x90u && op < 0x98u)
        return (uint16_t)(low_of(in) | BIT(0)); // xchg with eax
    if (op >= 0xA4u && op < 0xB0u)
        return op == 0xA8u || op == 0xA9u ? 0u : STRING_OP;
    switch (op) {
        case 0x63u: // movsxd
        case 0x69u: // imul
        case 0x6Bu:
        case 0x8Au: // mov
        case 0x8Bu:
        case 0x8Du: // lea
            return BIT(in->reg);
        case 0x80u: // arithmetic with a number, of which the last is cmp
        case 0x81u:
        case 0x83u:
            return digit == 7u ? 0u : rm_of(in);
        case 0x86u: // xchg
        case 0x87u:
            return (uint16_t)(rm_of(in) | BIT(in->reg));
        case 0x88u: // mov, pop, shifts, and mov of a number
        case 0x89u:
        case 0x8Fu:
        case 0xC0u:
        case 0xC1u:
        case 0xC6u:
        case 0xC7u:
        case 0xD0u:
        case 0xD1u:
        case 0xD2u:
        case 0xD3u:
            return rm_of(in);
        case 0x99u: // cdq
            return BIT(2);
        case 0xC9u: // leave
            return BIT(5);
        case 0xF6u: // test, not, neg, mul and div
        case 0xF7u:
            return digit < 2u ? 0u : digit < 4u ? rm_of(in) : AX_DX;
        case 0xFEu: // inc and dec
        case 0xFFu:
            return digit < 2u ? rm_of(in) : 0u;
        default:
            return 0;
    }
}

// The same for the two byte opcodes. Those not listed write memory, flags or a vector.
static uint16_t writes_two(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if ((op & 0xF0u) == 0x40u || (op >= 0xB6u && op <= 0xB9u) || (op >= 0xBCu && op <= 0xBFu))
        return BIT(in->reg); // cmov, movzx, popcnt, bsf, bsr, movsx
    if ((op & 0xF0u) == 0x90u)
        return rm_of(in); // setcc
    if ((op & 0xF8u) == 0xC8u)
        return low_of(in); // bswap
    switch (op) {
        case 0x2Cu: // conversions and masks out of a vector register
        case 0x2Du:
        case 0x50u:
        case 0xAFu: // imul
        case 0xC5u:
        case 0xD7u:
            return BIT(in->reg);
        case 0x7Eu: // movd
        case 0xA4u: // shld, shrd, bts, btr and btc
        case 0xA5u:
        case 0xABu:
        case 0xACu:
        case 0xADu:
        case 0xB3u:
        case 0xBAu:
        case 0xBBu:
            return rm_of(in);
        case 0xB0u: // cmpxchg and xadd
        case 0xB1u:
        case 0xC0u:
        case 0xC1u:
            return (uint16_t)(rm_of(in) | BIT(in->reg) | BIT(0));
        case 0x05u: // syscall, rdtsc, cpuid
        case 0x31u:
        case 0xA2u:
            return VOLATILE | BIT(3);
        default:
            return 0;
    }
}

static uint16_t writes(const re_insn_t *in) {
    if (in->is_call)
        return VOLATILE;
    if (RE_INSN_MAP(in) == 0u)
        return writes_one(in);
    return RE_INSN_MAP(in) == 1u ? writes_two(in) : (uint16_t)(BIT(in->reg) | BIT(in->vsrc));
}

// The register a plain copy, widening or not, reads. 16 when the instruction is no copy.
// Without a REX prefix, the byte registers from 4 on are the high halves of the first four.
static unsigned copied(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (!in->has_modrm || in->is_mem)
        return 16u;
    if (RE_INSN_MAP(in) == 0u) {
        if (op == 0x89u)
            return in->reg;
        return op == 0x8Bu || op == 0x63u ? in->rm : 16u;
    }
    if (RE_INSN_MAP(in) != 1u || (op != 0xB6u && op != 0xB7u && op != 0xBEu && op != 0xBFu))
        return 16u;
    return (op & 1u) == 0 && !in->rex && in->rm > 3u ? 16u : in->rm;
}

// Whether the flags after this are no longer those of the compare in front. Moves leave
// them, and compilers schedule those between a bounds check and its branch.
static bool sets_flags(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (in->is_call)
        return true;
    if (RE_INSN_MAP(in) != 0u)
        return RE_INSN_MAP(in) == 1u &&
               (op == 0xAFu || (op >= 0xA3u && op <= 0xBDu && op != 0xB6u && op != 0xB7u));
    return (op < 0x50u && (op & 7u) < 6u) || (op >= 0x80u && op <= 0x85u) || op == 0xA8u ||
           op == 0xA9u || (op & 0xFEu) == 0xC0u || (op & 0xFCu) == 0xD0u || (op & 0xFEu) == 0xF6u ||
           (op >= 0xFEu && (in->modrm & 0x38u) < 0x10u);
}

// A bounds check: a compare with a number, and an unsigned branch that sends everything
// past it to the default. What falls through is limited.
static void take_check(re_jrun_t *r, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned map = RE_INSN_MAP(in);
    bool eax = op == 0x3Cu || op == 0x3Du;
    if (map == 0u && (eax || (op >= 0x80u && op <= 0x83u && (in->modrm & 0x38u) == 0x38u))) {
        r->compared = in->imm > 0 && in->imm < (int64_t)MAX_CASES ? eax ? BIT(0) : rm_of(in) : 0u;
        r->number = (uint32_t)in->imm;
        return;
    }
    if (sets_flags(in))
        r->compared = 0;
    if (!in->is_conditional || (op & 0x0Bu) != 0x03u) // ja and jae
        return;
    for (unsigned i = 0; i < 16u; i++)
        if ((r->compared & BIT(i)) != 0)
            r->cap[i] = r->number + ((op & 4u) != 0 ? 1u : 0u);
}

// The largest value plus one that an and with a number leaves, and the register it is in.
static uint32_t masked(const re_insn_t *in, uint16_t *reg) {
    unsigned op = RE_INSN_OPCODE(in);
    bool eax = op == 0x24u || op == 0x25u;
    if (RE_INSN_MAP(in) != 0u || in->imm <= 0 || in->imm >= (int64_t)MAX_CASES ||
        !(eax || (op >= 0x80u && op <= 0x83u && (in->modrm & 0x38u) == 0x20u)))
        return 0;
    *reg = eax ? BIT(0) : rm_of(in);
    return (uint32_t)in->imm + 1u;
}

// Where a memory operand points when its base has a known value. 32-bit code states the
// address.
static bool known_address(const re_jrun_t *r, const re_code_t *c, const re_insn_t *in,
                          uint64_t *va) {
    if (c->dis->mode == 32u) {
        *va = (uint32_t)in->disp;
        return true;
    }
    if (in->base < 16u && (r->known & BIT(in->base)) != 0)
        *va = r->val[in->base] + (uint64_t)in->disp;
    else if (in->index < 16u && in->scale == 1u && (r->known & BIT(in->index)) != 0)
        *va = r->val[in->index] + (uint64_t)in->disp;
    else
        return false;
    return true;
}

static void add_read(re_jrun_t *r, const re_code_t *c, const re_jread_t *read, bool byte) {
    uint64_t off = 0;
    if (!re_code_offset(c, read->va, &off))
        return;
    if (byte) {
        r->index = read->va;
        return;
    }
    for (unsigned i = RE_JRUN_NEAR - 1u; i > 0; i--)
        r->near[i] = r->near[i - 1u];
    r->near[0] = *read;
    if (r->n_near < RE_JRUN_NEAR)
        r->n_near++;
}

// A read that may have been out of a jump table, or, for a single byte, out of the first of
// two tables, which gives the number of a case for the second. MSVC keeps the image base in
// a register for a whole function and adds the table's distance from it, so that is what
// any base may be: one that is not known, and one whose value came from another path.
static void take_read(re_jrun_t *r, const re_code_t *c, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    re_jread_t read = {0, 0, false};
    bool byte = RE_INSN_MAP(in) == 1u && op == 0xB6u;
    if (!in->is_mem || (!byte && (RE_INSN_MAP(in) != 0u || (op != 0x8Bu && op != 0x63u))))
        return;
    read.cases = in->index < 16u ? r->cap[in->index] : 0u;
    if (c->dis->mode != 32u && re_code_pe(c) && in->base < 16u && in->index < 16u && in->disp > 0) {
        read.va = c->base + (uint64_t)in->disp;
        read.guess = true;
        add_read(r, c, &read, byte);
    }
    read.guess = false;
    if (known_address(r, c, in, &read.va)) // last, so that it is tried first
        add_read(r, c, &read, byte);
}

void re_jrun_cut(re_jrun_t *r) {
    for (unsigned i = 0; i < 16u; i++)
        r->cap[i] = 0;
    r->compared = 0;
    r->n_near = 0;
    r->index = 0;
}

void re_jrun_step(re_jrun_t *r, const re_code_t *c, const re_insn_t *in) {
    uint16_t gone;
    uint16_t to = 0;
    uint32_t cap = masked(in, &to);
    unsigned from = copied(in);
    bool same = from < 16u && (r->compared & BIT(from)) != 0;
    if ((in->insn_id & RE_INSN_ID_NATIVE) != 0)
        return;
    // Read before write: a table's entry often replaces the register that named the table.
    take_read(r, c, in);
    take_check(r, in);
    gone = writes(in);
    if (from < 16u) {
        cap = r->cap[from];
        to = gone;
    }
    r->known &= (uint16_t)~gone;
    r->compared &= (uint16_t)~gone;
    for (unsigned i = 0; i < 16u; i++) {
        if ((gone & BIT(i)) != 0)
            r->cap[i] = 0;
        if ((to & BIT(i)) != 0)
            r->cap[i] = cap;
    }
    if (same)
        r->compared |= to;
    if (RE_INSN_MAP(in) == 0u && RE_INSN_OPCODE(in) == 0x8Du && in->has_mem &&
        in->index == RE_REG_NONE && in->reg < 16u) {
        r->known |= gone;
        r->val[in->reg] = in->mem;
    } else if (RE_INSN_MAP(in) == 0u && (RE_INSN_OPCODE(in) & 0xF8u) == 0xB8u) {
        r->known |= gone;
        r->val[(RE_INSN_OPCODE(in) & 7u) | ((in->rex & 1u) != 0 ? 8u : 0u)] = (uint64_t)in->imm;
    }
    if (in->is_return || in->halt == RE_HALT_STOP || (in->is_branch && !in->is_conditional))
        re_jrun_cut(r);
}
