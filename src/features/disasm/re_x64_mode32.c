// re_x64_mode32.c - what 32-bit mode decodes differently from 64-bit mode.
// Module: feature (C11).
// Owns: the opcodes 64-bit mode took away, 16-bit addressing, absolute addresses.
// Depends: re_x64_priv.h. Everything the two modes share stays in re_x64_decode.c.
#include "features/disasm/re_x64_priv.h"

// The opcodes that exist in 32-bit mode only, or mean something else there. The rest of
// the one byte map is the same in both, so only the differences are listed.
static const struct {
    uint8_t op;
    uint8_t cls;
} kOnly32[] = {
    {0x06, XC_NONE},     {0x07, XC_NONE}, {0x0E, XC_NONE},  {0x16, XC_NONE},  {0x17, XC_NONE},
    {0x1E, XC_NONE},     {0x1F, XC_NONE}, {0x27, XC_NONE},  {0x2F, XC_NONE},  {0x37, XC_NONE},
    {0x3F, XC_NONE},     {0x60, XC_NONE}, {0x61, XC_NONE},  {0x62, XC_MODRM}, {0x63, XC_MODRM},
    {0x82, XC_MODRM_IB}, {0x9A, XC_FAR},  {0xC4, XC_MODRM}, {0xC5, XC_MODRM}, {0xCE, XC_NONE},
    {0xD4, XC_IB},       {0xD5, XC_IB},   {0xD6, XC_NONE},  {0xEA, XC_FAR},
};

bool x64_m32_class(uint8_t op, uint8_t *cls) {
    if ((op & 0xF0u) == 0x40u) { // inc and dec of a register, the REX bytes of 64-bit mode
        *cls = XC_NONE;
        return true;
    }
    for (unsigned i = 0; i < sizeof(kOnly32) / sizeof(kOnly32[0]); i++) {
        if (kOnly32[i].op != op)
            continue;
        *cls = kOnly32[i].cls;
        return true;
    }
    return false;
}

// The eight base and index pairs of 16-bit addressing: bx+si, bx+di, bp+si, bp+di, si,
// di, bp, bx. Mod 0 with bp is a bare 16-bit displacement instead.
void x64_m32_addr16(const uint8_t *b, size_t *i, x64_insn_t *in) {
    static const uint8_t kBase[8] = {3, 3, 5, 5, 6, 7, 5, 3};
    static const uint8_t kIndex[8] = {6,           7,           6,           7,
                                      RE_REG_NONE, RE_REG_NONE, RE_REG_NONE, RE_REG_NONE};
    unsigned rm = in->modrm & 7u;
    bool bare = in->mod == 0u && rm == 6u;
    in->base = bare ? RE_REG_NONE : kBase[rm];
    in->index = bare ? RE_REG_NONE : kIndex[rm];
    if (in->mod == 1u) {
        in->disp = (int8_t)b[*i];
        in->disp_size = 1;
        *i += 1u;
    } else if (in->mod == 2u || bare) {
        in->disp = (int16_t)(uint16_t)((unsigned)b[*i] | ((unsigned)b[*i + 1u] << 8));
        in->disp_size = 2;
        *i += 2u;
    }
}

// An operand with neither base nor index is at an address the instruction states, which
// is what rip_rel says in 64-bit mode. One relative to fs or gs is not: its number is an
// offset into the thread's block and naming it as an address would point at nothing.
void x64_m32_absolute(x64_insn_t *in) {
    if (!in->is_mem || in->base != RE_REG_NONE || in->index != RE_REG_NONE || in->seg >= 5u)
        return;
    in->rip_rel = true;
    in->mem = (uint32_t)in->disp;
}

// Turn the short forms into the general instruction they are short for, so that nothing
// that reads the record has to know them. The bytes are kept, so the text is unaffected.
void x64_m32_widen(x64_insn_t *in) {
    static const uint8_t kMoffs[4] = {0x8A, 0x8B, 0x88, 0x89};
    if (in->map != 0u)
        return;
    if ((in->opcode & 0xF0u) == 0x40u) { // inc r32 and dec r32
        in->modrm = (uint8_t)(0xC0u | (in->opcode & 15u));
        in->has_modrm = true;
        in->mod = 3;
        in->reg = (uint8_t)((in->opcode >> 3) & 1u);
        in->rm = (uint8_t)(in->opcode & 7u);
        in->opcode = 0xFF;
    } else if ((in->opcode & 0xFCu) == 0xA0u) { // mov between the accumulator and memory
        in->opcode = kMoffs[in->opcode & 3u];
        in->modrm = 5;
        in->has_modrm = true;
        in->is_mem = true;
        in->mod = 0;
        in->reg = 0;
        in->rm = 5;
        in->disp = in->imm;
        in->imm = 0;
        x64_m32_absolute(in);
    } else if (in->opcode == 0x82u) {
        in->opcode = 0x80;
    }
    in->id = X64_ID(in->map, in->opcode);
}
