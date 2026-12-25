// re_x64_t0m.c - the one byte forms that only 32-bit mode has.
// Module: feature (C11).
// Owns: the names of the opcodes 64-bit mode removed or gave to another instruction.
// Depends: re_x64_form.h. Consulted before the shared one byte map, in 32-bit mode only.
#include "features/disasm/fmt/re_x64_form.h"

#define D XF_D64

#define INC8(o, mn)                                                             \
    XI(o + 0, 0, mn, "Zv"), XI(o + 1, 0, mn, "Zv"), XI(o + 2, 0, mn, "Zv"),     \
        XI(o + 3, 0, mn, "Zv"), XI(o + 4, 0, mn, "Zv"), XI(o + 5, 0, mn, "Zv"), \
        XI(o + 6, 0, mn, "Zv"), XI(o + 7, 0, mn, "Zv")

static const x64_form_t kRows[] = {
    XI(0x06, D, "push", "ES"),
    XI(0x07, D, "pop", "ES"),
    XI(0x0E, D, "push", "CS"),
    XI(0x16, D, "push", "SS"),
    XI(0x17, D, "pop", "SS"),
    XI(0x1E, D, "push", "DS"),
    XI(0x1F, D, "pop", "DS"),
    XI(0x27, 0, "daa", ""),
    XI(0x2F, 0, "das", ""),
    XI(0x37, 0, "aaa", ""),
    XI(0x3F, 0, "aas", ""),
    INC8(0x40, "inc"),
    INC8(0x48, "dec"),
    XO(0x60, 2, 0, "pushaw", ""),
    XI(0x60, 0, "pushad", ""),
    XO(0x61, 2, 0, "popaw", ""),
    XI(0x61, 0, "popad", ""),
    XGM(0x62, X_ANY, XM_MEM, 0, "bound", "Gv,Mm"),
    XI(0x63, 0, "arpl", "Ew,Gw"),
    XG(0x82, 0, XF_LOCK, "add", "Eb,Ib"),
    XG(0x82, 1, XF_LOCK, "or", "Eb,Ib"),
    XG(0x82, 2, XF_LOCK, "adc", "Eb,Ib"),
    XG(0x82, 3, XF_LOCK, "sbb", "Eb,Ib"),
    XG(0x82, 4, XF_LOCK, "and", "Eb,Ib"),
    XG(0x82, 5, XF_LOCK, "sub", "Eb,Ib"),
    XG(0x82, 6, XF_LOCK, "xor", "Eb,Ib"),
    XG(0x82, 7, 0, "cmp", "Eb,Ib"),
    XI(0x9A, 0, "call far", "If"),
    XI(0x9C, D, "pushfd", ""),
    XI(0x9D, D, "popfd", ""),
    XGM(0xC4, X_ANY, XM_MEM, 0, "les", "Gv,Mp"),
    XGM(0xC5, X_ANY, XM_MEM, 0, "lds", "Gv,Mp"),
    XI(0xCE, 0, "into", ""),
    XI(0xD4, 0, "aam", "Ib"),
    XI(0xD5, 0, "aad", "Ib"),
    XI(0xD6, 0, "salc", ""),
    XI(0xEA, 0, "jmp far", "If"),
};

const x64_ftab_t x64_tab0m = {0, kRows, sizeof(kRows) / sizeof(kRows[0])};
