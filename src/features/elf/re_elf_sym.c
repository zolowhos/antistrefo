// re_elf_sym.c - section names, symbol tables, and PLT or GOT import names.
// Module: feature (C11).
// Owns: .symtab, .dynsym, and the relocations that name a PLT slot.
// Depends: re_elf.h, re_buf. A table that does not fit is skipped, not invented.
#include "features/elf/re_elf.h"

#include <string.h>

#define SHT_SYMTAB 2u
#define SHT_STRTAB 3u
#define SHT_RELA 4u
#define SHT_DYNSYM 11u
#define SHN_UNDEF 0u
#define SHN_LORESERVE 0xff00u
#define STT_FUNC 2u
#define STT_OBJECT 1u
#define R_X86_64_GLOB_DAT 6u
#define R_X86_64_JUMP_SLOT 7u

typedef struct {
    uint32_t name;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t off;
    uint64_t size;
    uint32_t link;
    uint64_t entsize;
} sh_t;

static bool read_sh(re_span_t img, uint64_t at, sh_t *s) {
    memset(s, 0, sizeof(*s));
    if (!re_rd32(img, at, &s->name) || !re_rd32(img, at + 4, &s->type))
        return false;
    if (!re_rd64(img, at + 8, &s->flags) || !re_rd64(img, at + 16, &s->addr))
        return false;
    if (!re_rd64(img, at + 24, &s->off) || !re_rd64(img, at + 32, &s->size))
        return false;
    if (!re_rd32(img, at + 40, &s->link) || !re_rd64(img, at + 56, &s->entsize))
        return false;
    return true;
}

static bool fits(re_span_t img, uint64_t off, uint64_t n) {
    return off <= img.n && n <= img.n - off;
}

static bool sh_name(re_span_t img, const sh_t *strtab, uint32_t off, char *dst, size_t cap) {
    size_t n = 0;
    if (!strtab || !fits(img, strtab->off, strtab->size) || off >= strtab->size)
        return false;
    while (n + 1 < cap) {
        uint8_t b = 0;
        if (!re_rd8(img, strtab->off + off + n, &b))
            return false;
        dst[n] = (char)b;
        if (b == 0)
            return true;
        n++;
        if (off + n >= strtab->size)
            return false;
    }
    return false;
}

static bool in_exec(const re_image_t *im, uint64_t va) {
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if ((s->flags & RE_IMAGE_EXEC) == 0 || va < s->va)
            continue;
        if (va - s->va < s->virt_n)
            return true;
    }
    return false;
}

static bool add_named_sec(re_image_t *im, re_arena_t *a, const sh_t *s, const char *name) {
    re_image_sec_t d;
    memset(&d, 0, sizeof(d));
    for (size_t i = 0; name[i] && i < 15; i++)
        d.name[i] = name[i];
    d.va = s->addr;
    d.virt_n = s->size;
    d.raw_n = s->type == 8u ? 0 : s->size;
    d.off = s->off;
    d.flags = RE_IMAGE_READ;
    if (s->flags & 4u)
        d.flags |= RE_IMAGE_EXEC | RE_IMAGE_CODE;
    if (s->flags & 1u)
        d.flags |= RE_IMAGE_WRITE;
    return RE_VEC_PUSH(&im->sections, a, d);
}

static re_err_code_t one_sym(re_image_t *im, re_arena_t *a, re_span_t img, const sh_t *str,
                             uint64_t at) {
    uint32_t name_off = 0;
    uint8_t info = 0;
    uint16_t shndx = 0;
    uint64_t value = 0;
    uint64_t size = 0;
    re_image_sym_t sym;
    char name[128];
    uint8_t typ;
    if (!re_rd32(img, at, &name_off) || !re_rd8(img, at + 4, &info))
        return RE_E_MALFORMED;
    if (!re_rd16(img, at + 6, &shndx) || !re_rd64(img, at + 8, &value))
        return RE_E_MALFORMED;
    if (!re_rd64(img, at + 16, &size))
        return RE_E_MALFORMED;
    typ = (uint8_t)(info & 0xfu);
    if (typ != STT_FUNC && typ != STT_OBJECT)
        return RE_OK;
    if (shndx == SHN_UNDEF || shndx >= SHN_LORESERVE)
        return RE_OK;
    if (!sh_name(img, str, name_off, name, sizeof(name)) || name[0] == 0)
        return RE_OK;
    if (!in_exec(im, value) && typ == STT_FUNC)
        return RE_OK;
    memset(&sym, 0, sizeof(sym));
    sym.va = value;
    sym.size = size;
    sym.kind = typ == STT_FUNC ? 1u : 2u;
    sym.name = re_strn(re_arena_strndup(a, name, re_str(name).n), re_str(name).n);
    if (!sym.name.p)
        return RE_E_NOMEM;
    if (!RE_VEC_PUSH(&im->symbols, a, sym))
        return RE_E_NOMEM;
    if (sym.kind == 1 && size > 0 && in_exec(im, value)) {
        re_image_bound_t b;
        b.va = value;
        b.end = value + size;
        b.reach = 0;
        if (!RE_VEC_PUSH(&im->bounds, a, b))
            return RE_E_NOMEM;
    }
    return RE_OK;
}

static re_err_code_t symtab(re_image_t *im, re_arena_t *a, re_span_t img, const sh_t *tab,
                            const sh_t *str) {
    uint64_t n;
    uint64_t entsize = tab->entsize ? tab->entsize : 24u;
    if (entsize < 24 || !fits(img, tab->off, tab->size))
        return RE_OK;
    n = tab->size / entsize;
    for (uint64_t i = 0; i < n; i++) {
        re_err_code_t e = one_sym(im, a, img, str, tab->off + i * entsize);
        if (e != RE_OK)
            return e;
    }
    return RE_OK;
}

static re_err_code_t one_rela(re_image_t *im, re_arena_t *a, re_span_t img, const sh_t *dyn,
                              const sh_t *dstr, uint64_t at) {
    uint64_t off = 0;
    uint64_t info = 0;
    uint32_t idx;
    uint32_t type;
    uint32_t name_off = 0;
    uint8_t stinfo = 0;
    char name[128];
    re_image_imp_t slot;
    if (!re_rd64(img, at, &off) || !re_rd64(img, at + 8, &info))
        return RE_E_MALFORMED;
    type = (uint32_t)(info & 0xffffffffu);
    idx = (uint32_t)(info >> 32);
    if (type != R_X86_64_JUMP_SLOT && type != R_X86_64_GLOB_DAT)
        return RE_OK;
    if (!dyn || dyn->entsize < 24 || idx >= dyn->size / dyn->entsize)
        return RE_OK;
    if (!re_rd32(img, dyn->off + (uint64_t)idx * dyn->entsize, &name_off))
        return RE_OK;
    if (!re_rd8(img, dyn->off + (uint64_t)idx * dyn->entsize + 4, &stinfo))
        return RE_OK;
    if (!sh_name(img, dstr, name_off, name, sizeof(name)) || name[0] == 0)
        return RE_OK;
    memset(&slot, 0, sizeof(slot));
    slot.slot = off;
    slot.name = re_strn(re_arena_strndup(a, name, re_str(name).n), re_str(name).n);
    slot.dll = re_str("");
    if (!slot.name.p || !RE_VEC_PUSH(&im->imports, a, slot))
        return RE_E_NOMEM;
    (void)stinfo;
    return RE_OK;
}

static re_err_code_t relas(re_image_t *im, re_arena_t *a, re_span_t img, const sh_t *rel,
                           const sh_t *dyn, const sh_t *dstr) {
    uint64_t n;
    if (!rel || rel->entsize < 24 || !fits(img, rel->off, rel->size))
        return RE_OK;
    n = rel->size / rel->entsize;
    for (uint64_t i = 0; i < n; i++) {
        re_err_code_t e = one_rela(im, a, img, dyn, dstr, rel->off + i * rel->entsize);
        if (e != RE_OK)
            return e;
    }
    return RE_OK;
}

static bool load_tabs(re_span_t img, uint64_t shoff, uint16_t shnum, sh_t *tabs) {
    for (uint16_t i = 0; i < shnum; i++) {
        if (!read_sh(img, shoff + (uint64_t)i * 64u, &tabs[i]))
            return false;
    }
    return true;
}

re_err_code_t re_elf_sections(re_span_t img, re_arena_t *a, re_image_t *im, uint64_t shoff,
                              uint16_t shnum, uint16_t shstr) {
    sh_t first;
    const sh_t *str = NULL;
    const sh_t *dyn = NULL;
    const sh_t *dstr = NULL;
    sh_t *tabs;
    if (shnum == 0) {
        if (!read_sh(img, shoff, &first))
            return RE_E_MALFORMED;
        if (first.size > 8192 || first.size == 0)
            return first.size == 0 ? RE_OK : RE_E_MALFORMED;
        shnum = (uint16_t)first.size;
    }
    if (shoff > img.n || (uint64_t)shnum * 64u > img.n - shoff)
        return RE_E_MALFORMED;
    if (shstr >= shnum)
        return RE_E_MALFORMED;
    tabs = (sh_t *)re_arena_alloc(a, (size_t)shnum * sizeof(sh_t));
    if (!tabs || !load_tabs(img, shoff, shnum, tabs))
        return tabs ? RE_E_MALFORMED : RE_E_NOMEM;
    str = &tabs[shstr];
    for (uint16_t i = 0; i < shnum; i++) {
        char name[32];
        if (tabs[i].type == SHT_STRTAB && i == shstr)
            continue;
        if (!fits(img, tabs[i].off, tabs[i].size) && tabs[i].size != 0)
            continue;
        if (!sh_name(img, str, tabs[i].name, name, sizeof(name)))
            continue;
        if (name[0] && !add_named_sec(im, a, &tabs[i], name))
            return RE_E_NOMEM;
        if (tabs[i].type == SHT_DYNSYM)
            dyn = &tabs[i];
    }
    if (dyn && dyn->link < shnum)
        dstr = &tabs[dyn->link];
    for (uint16_t i = 0; i < shnum; i++) {
        const sh_t *link;
        re_err_code_t e;
        if (tabs[i].type != SHT_SYMTAB && tabs[i].type != SHT_DYNSYM)
            continue;
        if (tabs[i].link >= shnum)
            continue;
        link = &tabs[tabs[i].link];
        e = symtab(im, a, img, &tabs[i], link);
        if (e != RE_OK)
            return e;
    }
    // Both .rela.dyn and .rela.plt carry import names; the first SHT_RELA alone
    // misses JUMP_SLOT entries when .rela.dyn appears first.
    for (uint16_t i = 0; i < shnum; i++) {
        re_err_code_t e;
        if (tabs[i].type != SHT_RELA)
            continue;
        e = relas(im, a, img, &tabs[i], dyn, dstr);
        if (e != RE_OK)
            return e;
    }
    return RE_OK;
}
