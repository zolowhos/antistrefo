// re_elf.c - ELF64 header, program headers, and section headers.
// Module: feature (C11).
// Owns: the load that either fills a whole image or wipes it.
// Depends: re_elf.h, re_elf_sym, re_elf_eh. Every byte goes through re_rd*.
#include "features/elf/re_elf.h"

#include <string.h>

#define EM_X86_64 62u
#define EM_386 3u
#define EM_AARCH64 183u
#define PT_LOAD 1u
#define SHT_SYMTAB 2u
#define SHT_STRTAB 3u
#define SHT_DYNSYM 11u
#define SHF_EXEC 0x4u
#define PF_X 1u
#define ELF_MAX_PH 1024u
#define ELF_MAX_SH 8192u

typedef struct {
    uint64_t off;
    uint64_t va;
    uint64_t filesz;
    uint64_t memsz;
    uint32_t flags;
} elf_load_t;

typedef struct {
    uint32_t name;
    uint32_t type;
    uint64_t flags;
    uint64_t addr;
    uint64_t off;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t entsize;
} elf_sh_t;

static void init_vecs(re_image_t *im) {
    re_vec_init(&im->sections, sizeof(re_image_sec_t));
    re_vec_init(&im->imports, sizeof(re_image_imp_t));
    re_vec_init(&im->exports, sizeof(re_image_exp_t));
    re_vec_init(&im->symbols, sizeof(re_image_sym_t));
    re_vec_init(&im->bounds, sizeof(re_image_bound_t));
}

static re_err_code_t wipe(re_image_t *out, re_err_code_t e) {
    memset(out, 0, sizeof(*out));
    init_vecs(out);
    out->err.code = e;
    return e;
}

static uint16_t pe_machine(uint16_t em) {
    if (em == EM_X86_64)
        return 0x8664;
    if (em == EM_386)
        return 0x014c;
    if (em == EM_AARCH64)
        return 0xAA64;
    return em;
}

static bool hdr_ok(re_span_t img, uint16_t *machine, uint64_t *entry, uint64_t *phoff,
                   uint16_t *phnum, uint64_t *shoff, uint16_t *shnum, uint16_t *shstr) {
    uint8_t cls = 0;
    uint8_t data = 0;
    uint16_t eh = 0;
    uint16_t phent = 0;
    uint16_t shent = 0;
    uint32_t ver = 0;
    if (!re_rd8(img, 4, &cls) || cls != 2 || !re_rd8(img, 5, &data) || data != 1)
        return false;
    if (!re_rd16(img, 18, machine) || !re_rd32(img, 20, &ver) || ver != 1)
        return false;
    if (!re_rd64(img, 24, entry) || !re_rd64(img, 32, phoff) || !re_rd64(img, 40, shoff))
        return false;
    if (!re_rd16(img, 52, &eh) || eh < 64)
        return false;
    if (!re_rd16(img, 54, &phent) || (phent != 0 && phent < 56))
        return false;
    if (!re_rd16(img, 56, phnum) || !re_rd16(img, 58, &shent))
        return false;
    if (shent != 0 && shent < 64)
        return false;
    return re_rd16(img, 60, shnum) && re_rd16(img, 62, shstr);
}

static bool one_phdr(re_span_t img, uint64_t at, elf_load_t *o, bool *load) {
    uint32_t type = 0;
    *load = false;
    if (!re_rd32(img, at, &type) || !re_rd32(img, at + 4, &o->flags))
        return false;
    if (!re_rd64(img, at + 8, &o->off) || !re_rd64(img, at + 16, &o->va))
        return false;
    if (!re_rd64(img, at + 32, &o->filesz) || !re_rd64(img, at + 40, &o->memsz))
        return false;
    *load = type == PT_LOAD;
    return true;
}

static re_err_code_t add_load(re_image_t *im, re_arena_t *a, const elf_load_t *L, re_span_t img) {
    re_image_sec_t s;
    if (L->off > img.n || L->filesz > img.n - L->off)
        return RE_E_MALFORMED;
    memset(&s, 0, sizeof(s));
    memcpy(s.name, "load", 5);
    s.va = L->va;
    s.virt_n = L->memsz > L->filesz ? L->memsz : L->filesz;
    s.raw_n = L->filesz;
    s.off = L->off;
    s.flags = RE_IMAGE_READ;
    if (L->flags & PF_X)
        s.flags |= RE_IMAGE_EXEC | RE_IMAGE_CODE;
    if (L->flags & 2u)
        s.flags |= RE_IMAGE_WRITE;
    if (!RE_VEC_PUSH(&im->sections, a, s))
        return RE_E_NOMEM;
    return RE_OK;
}

static bool inside_exec(const re_image_t *im, uint64_t va) {
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if ((s->flags & RE_IMAGE_EXEC) == 0 || va < s->va)
            continue;
        if (va - s->va < s->virt_n)
            return true;
    }
    return false;
}

static void place_entry(re_image_t *im, uint64_t entry) {
    im->entry_va = 0;
    im->entry_rva = 0;
    im->n_entry = 0;
    if (inside_exec(im, entry))
        im->entry_va = entry;
    else if (im->base && entry < im->base && inside_exec(im, im->base + entry))
        im->entry_va = im->base + entry;
    else
        return;
    im->entry_rva = (uint32_t)(im->entry_va - im->base);
    im->entries[im->n_entry++] = im->entry_va;
}

// Declared in the symbol and eh_frame files. A failure there refuses the image.
re_err_code_t re_elf_sections(re_span_t img, re_arena_t *a, re_image_t *im, uint64_t shoff,
                              uint16_t shnum, uint16_t shstr);
re_err_code_t re_elf_eh_bounds(re_span_t img, re_arena_t *a, re_image_t *im);

static re_err_code_t load_phdrs(re_span_t img, re_arena_t *a, re_image_t *im, uint64_t phoff,
                                uint16_t phnum, bool keep) {
    uint64_t base = ~(uint64_t)0;
    if (phnum == 0 || phnum > ELF_MAX_PH)
        return RE_E_MALFORMED;
    for (uint16_t i = 0; i < phnum; i++) {
        elf_load_t L;
        bool load = false;
        if (!one_phdr(img, phoff + (uint64_t)i * 56u, &L, &load))
            return RE_E_MALFORMED;
        if (!load)
            continue;
        if (keep) {
            re_err_code_t e = add_load(im, a, &L, img);
            if (e != RE_OK)
                return e;
        }
        if (L.va < base)
            base = L.va;
    }
    if (base == ~(uint64_t)0)
        return RE_E_MALFORMED;
    im->base = base;
    return RE_OK;
}

re_err_code_t re_elf_load(re_span_t img, re_arena_t *a, re_image_t *out) {
    re_image_t tmp;
    uint16_t machine = 0;
    uint16_t phnum = 0;
    uint16_t shnum = 0;
    uint16_t shstr = 0;
    uint64_t entry = 0;
    uint64_t phoff = 0;
    uint64_t shoff = 0;
    re_err_code_t e;
    memset(&tmp, 0, sizeof(tmp));
    init_vecs(&tmp);
    tmp.bytes = img;
    if (img.n < 64 || !hdr_ok(img, &machine, &entry, &phoff, &phnum, &shoff, &shnum, &shstr))
        return wipe(out, RE_E_MALFORMED);
    if (shnum > ELF_MAX_SH)
        return wipe(out, RE_E_MALFORMED);
    tmp.kind = RE_IMAGE_ELF64;
    tmp.machine = pe_machine(machine);
    tmp.pe32plus = true;
    e = load_phdrs(img, a, &tmp, phoff, phnum, shoff == 0);
    if (e != RE_OK)
        return wipe(out, e);
    if (shoff) {
        e = re_elf_sections(img, a, &tmp, shoff, shnum, shstr);
        if (e != RE_OK)
            return wipe(out, e);
    }
    place_entry(&tmp, entry);
    if (shoff) {
        e = re_elf_eh_bounds(img, a, &tmp);
        if (e != RE_OK)
            return wipe(out, e);
    }
    re_image_index_bounds(&tmp);
    *out = tmp;
    return RE_OK;
}
