// re_img_fixture.h - small images a test fills in by address, 32-bit, 64-bit and Linux.
// Module: test (C11).
// Owns: headers in which every file offset equals its distance from the image base.
// Depends: re_image, re_code. Static inline throughout, so any suite may include it.
#pragma once

#include <stdint.h>
#include <string.h>

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/image/re_image.h"
#include "features/meta/re_disasm.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_hex.h"

#define TI_SIZE 0x6000u
#define TI_TEXT 0x1000u
#define TI_RDATA 0x2000u // twice as long as the others
#define TI_DATA 0x4000u
#define TI_EXTRA 0x5000u // exception and import tables, or what a Linux file links with

typedef struct {
    uint8_t b[TI_SIZE];
    uint64_t base;
    bool wide;
    re_arena_t a;
    re_image_t im;
    re_code_t code;
    re_fscan_t scan;
} ti_t;

static inline void ti_put(ti_t *t, uint32_t at, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n && at + i < TI_SIZE; i++)
        t->b[at + i] = (uint8_t)(v >> (8u * i));
}

static inline void ti_text(ti_t *t, uint32_t at, const char *s) {
    memcpy(t->b + at, s, strlen(s) + 1u);
}

// Write bytes given in hex, spaces ignored, and return the address after them.
static inline uint32_t ti_hex(ti_t *t, uint32_t at, const char *hex) {
    for (const char *p = hex; *p; p++) {
        if (*p == ' ')
            continue;
        t->b[at++] = (uint8_t)((re_hex_val(p[0]) << 4) | re_hex_val(p[1]));
        p++;
    }
    return at;
}

static inline void ti_pe_sec(ti_t *t, uint32_t at, const char *name, uint32_t rva, uint32_t n,
                             uint32_t flags) {
    memcpy(t->b + at, name, strlen(name));
    ti_put(t, at + 8, n, 4);
    ti_put(t, at + 12, rva, 4);
    ti_put(t, at + 16, n, 4);
    ti_put(t, at + 20, rva, 4);
    ti_put(t, at + 36, flags, 4);
}

// A Windows image. machine 0x14C gives a 32-bit one, 0x8664 a 64-bit one.
static inline void ti_pe(ti_t *t, uint16_t machine, uint64_t base, uint32_t entry) {
    memset(t, 0, sizeof(*t));
    t->base = base;
    t->wide = machine != 0x14C;
    uint32_t opt = 0x58, optn = t->wide ? 0xF0 : 0xE0, sec = opt + optn;
    ti_put(t, 0, 0x5A4D, 2);
    ti_put(t, 0x3C, 0x40, 4);
    ti_put(t, 0x40, 0x4550, 4);
    ti_put(t, 0x44, machine, 2);
    ti_put(t, 0x46, 4, 2);
    ti_put(t, 0x54, optn, 2);
    ti_put(t, 0x56, t->wide ? 0x22 : 0x102, 2);
    ti_put(t, opt, t->wide ? 0x20B : 0x10B, 2);
    ti_put(t, opt + 16, entry, 4);
    ti_put(t, opt + (t->wide ? 24 : 28), base, t->wide ? 8 : 4);
    ti_put(t, opt + 32, 0x1000, 4);
    ti_put(t, opt + 36, 0x1000, 4);
    ti_put(t, opt + 56, TI_SIZE, 4);
    ti_put(t, opt + 60, 0x1000, 4);
    ti_put(t, opt + 68, 3, 2);
    ti_put(t, opt + (t->wide ? 108 : 92), 16, 4);
    ti_pe_sec(t, sec, ".text", TI_TEXT, 0x1000, 0x60000020u);
    ti_pe_sec(t, sec + 40, ".rdata", TI_RDATA, 0x2000, 0x40000040u);
    ti_pe_sec(t, sec + 80, ".data", TI_DATA, 0x1000, 0xC0000040u);
    ti_pe_sec(t, sec + 120, ".extra", TI_EXTRA, 0x1000, 0x40000040u);
}

static inline void ti_dir(ti_t *t, unsigned i, uint32_t rva, uint32_t n) {
    uint32_t at = 0x58u + (t->wide ? 112u : 96u) + i * 8u;
    ti_put(t, at, rva, 4);
    ti_put(t, at + 4, n, 4);
}

static inline void ti_elf_sec(ti_t *t, unsigned i, const char *name, uint32_t type, uint64_t flags,
                              uint32_t at, uint32_t n, uint32_t link, uint32_t each) {
    uint32_t sh = 0x5C00u + i * 64u, str = 0x5B00u + i * 16u;
    ti_text(t, str, name);
    ti_put(t, sh, i * 16u, 4);
    ti_put(t, sh + 4, type, 4);
    ti_put(t, sh + 8, flags, 8);
    ti_put(t, sh + 16, flags ? at : 0, 8);
    ti_put(t, sh + 24, at, 8);
    ti_put(t, sh + 32, n, 8);
    ti_put(t, sh + 40, link, 4);
    ti_put(t, sh + 56, each, 8);
}

// A Linux shared library linked at zero, with the sections every one of them has: a PLT
// at the end of the code, unwind records, imported names and their relocations. What is
// in them is up to the test.
#define TI_PLT 0x1F00u
#define TI_EH 0x3800u
#define TI_GOT 0x4800u
#define TI_DYNSYM 0x5000u
#define TI_DYNSTR 0x5200u
#define TI_RELA 0x5400u
static inline void ti_elf(ti_t *t, uint16_t machine, uint32_t entry) {
    memset(t, 0, sizeof(*t));
    t->wide = true;
    ti_put(t, 0, 0x00010102464C457Full, 8);
    ti_put(t, 16, 3, 2);
    ti_put(t, 18, machine, 2);
    ti_put(t, 20, 1, 4);
    ti_put(t, 24, entry, 8);
    ti_put(t, 32, 64, 8);
    ti_put(t, 40, 0x5C00, 8);
    ti_put(t, 52, 64, 2);
    ti_put(t, 54, 56, 2);
    ti_put(t, 56, 1, 2);
    ti_put(t, 58, 64, 2);
    ti_put(t, 60, 10, 2);
    ti_put(t, 62, 9, 2);
    ti_put(t, 64, 1, 4); // one loaded range
    ti_put(t, 68, 5, 4);
    ti_put(t, 96, TI_SIZE, 8);
    ti_put(t, 104, TI_SIZE, 8);
    ti_elf_sec(t, 1, ".text", 1, 6, TI_TEXT, TI_PLT - TI_TEXT, 0, 0);
    ti_elf_sec(t, 2, ".plt", 1, 6, TI_PLT, 0x100, 0, 16);
    ti_elf_sec(t, 3, ".rodata", 1, 2, TI_RDATA, TI_EH - TI_RDATA, 0, 0);
    ti_elf_sec(t, 4, ".eh_frame", 1, 2, TI_EH, 0x800, 0, 0);
    ti_elf_sec(t, 5, ".data", 1, 3, TI_DATA, 0x1000, 0, 0);
    ti_elf_sec(t, 6, ".dynsym", 11, 2, TI_DYNSYM, 0x200, 7, 24);
    ti_elf_sec(t, 7, ".dynstr", 3, 2, TI_DYNSTR, 0x200, 0, 0);
    ti_elf_sec(t, 8, ".rela.plt", 4, 2, TI_RELA, 0x200, 6, 24);
    ti_elf_sec(t, 9, ".shstrtab", 3, 0, 0x5B00, 0x100, 0, 0);
}

// The nth unwind record: a function of n bytes at va.
static inline void ti_fde(ti_t *t, unsigned i, uint32_t va, uint32_t n) {
    uint32_t at = TI_EH + 24u + i * 20u;
    if (i == 0)
        ti_hex(t, TI_EH, "14000000 00000000 01 7A5200 01 78 10 01 1B 0C0708 9001 0000");
    ti_put(t, at, 16, 4);
    ti_put(t, at + 4, at + 4 - TI_EH, 4);
    ti_put(t, at + 8, va - (at + 8), 4);
    ti_put(t, at + 12, n, 4);
}

// The nth import: its name, and the slot the loader writes its address to.
static inline uint32_t ti_plt_import(ti_t *t, unsigned i, const char *name) {
    uint32_t sym = TI_DYNSYM + (i + 1u) * 24u, str = 16u + i * 32u, slot = TI_GOT + i * 8u;
    ti_text(t, TI_DYNSTR + str, name);
    ti_put(t, sym, str, 4);
    t->b[sym + 4] = 0x12;
    ti_put(t, TI_RELA + i * 24u, slot, 8);
    ti_put(t, TI_RELA + i * 24u + 8, ((uint64_t)(i + 1u) << 32) | 7u, 8);
    return slot;
}

// Read the image back the way every command does. False when it is refused.
static inline bool ti_open(ti_t *t) {
    const char *arch;
    re_arena_init(&t->a, 0);
    if (re_image_open(re_span(t->b, TI_SIZE), &t->a, &t->im) != RE_OK)
        return false;
    arch = re_disasm_for_machine(t->im.machine);
    if (!arch ||
        !re_code_from_image(&t->code, re_span(t->b, TI_SIZE), &t->im, re_disasm_find(arch), &t->a))
        return false;
    re_func_scan(&t->code, &t->a, &t->scan);
    return true;
}

static inline void ti_close(ti_t *t) {
    re_arena_free(&t->a);
}

static inline re_func_t *ti_func(const ti_t *t, uint32_t rva) {
    for (size_t i = 0; i < RE_VEC_LEN(&t->scan.funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&t->scan.funcs, re_func_t, i);
        if (f->va == t->base + rva)
            return f;
    }
    return NULL;
}

// The name of the function at rva, or what is wrong with asking for it.
static inline const char *ti_name(ti_t *t, uint32_t rva) {
    const re_func_t *f = ti_func(t, rva);
    if (!f)
        return "(no function)";
    return f->name.n ? re_arena_strndup(&t->a, f->name.p, f->name.n) : "(no name)";
}
