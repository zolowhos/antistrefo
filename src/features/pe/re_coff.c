// re_coff.c - COFF symbols and the RSDS record a PE debug directory names.
// Module: feature (C11).
// Owns: symbol names that the COFF table states, and the PDB guid, age, and path.
// Depends: re_coff.h, re_buf. Records that do not fit are not added.
#include "features/pe/re_coff.h"

#include <string.h>

#define IMAGE_SYM_CLASS_EXTERNAL 2u
#define IMAGE_SYM_CLASS_STATIC 3u
#define IMAGE_SYM_DTYPE_FUNCTION 0x20u
#define IMAGE_DEBUG_TYPE_CODEVIEW 2u

static bool coff_at(re_span_t img, uint64_t *coff, uint32_t *sym_ptr, uint32_t *nsym) {
    uint32_t lfanew = 0;
    uint32_t sig = 0;
    if (!re_rd32(img, 0x3c, &lfanew) || !re_rd32(img, lfanew, &sig) || sig != 0x4550u)
        return false;
    *coff = (uint64_t)lfanew + 4u;
    return re_rd32(img, *coff + 8, sym_ptr) && re_rd32(img, *coff + 12, nsym);
}

static bool short_name(re_span_t img, uint64_t at, char *dst) {
    size_t n = 0;
    memset(dst, 0, 9);
    for (; n < 8; n++) {
        uint8_t b = 0;
        if (!re_rd8(img, at + n, &b))
            return false;
        if (b == 0)
            break;
        dst[n] = (char)b;
    }
    return n > 0;
}

static bool long_name(re_span_t img, uint64_t strtab, uint32_t strsz, uint32_t off, char *dst,
                      size_t cap) {
    size_t n = 0;
    if (off >= strsz)
        return false;
    while (n + 1 < cap && off + n < strsz) {
        uint8_t b = 0;
        if (!re_rd8(img, strtab + off + n, &b))
            return false;
        dst[n] = (char)b;
        if (b == 0)
            return n > 0;
        n++;
    }
    return false;
}

static bool sym_va(const re_image_t *im, int16_t sec, uint32_t value, uint64_t *va) {
    const re_pe_t *pe = re_image_pe(im);
    if (!pe || sec <= 0 || (uint16_t)sec > pe->n_sec)
        return false;
    *va = pe->image_base + pe->sec[sec - 1].vaddr + value;
    return true;
}

static bool add_sym(re_image_t *im, re_arena_t *a, uint64_t va, const char *name, bool fn) {
    re_image_sym_t s;
    size_t n = re_str(name).n;
    memset(&s, 0, sizeof(s));
    s.va = va;
    s.kind = fn ? 1u : 2u;
    s.name = re_strn(re_arena_strndup(a, name, n), n);
    if (!s.name.p || !RE_VEC_PUSH(&im->symbols, a, s))
        return false;
    return true;
}

static void one_sym(re_image_t *im, re_arena_t *a, re_span_t img, uint64_t at, uint64_t strtab,
                    uint32_t strsz) {
    uint32_t zero = 0;
    uint32_t value = 0;
    uint16_t type = 0;
    uint16_t sec_u = 0;
    uint8_t klass = 0;
    uint8_t naux = 0;
    char name[256];
    uint64_t va = 0;
    bool fn;
    if (!re_rd32(img, at, &zero) || !re_rd32(img, at + 8, &value))
        return;
    if (!re_rd16(img, at + 12, &sec_u) || !re_rd16(img, at + 14, &type))
        return;
    if (!re_rd8(img, at + 16, &klass) || !re_rd8(img, at + 17, &naux))
        return;
    (void)naux;
    if (klass != IMAGE_SYM_CLASS_EXTERNAL && klass != IMAGE_SYM_CLASS_STATIC)
        return;
    if (zero == 0) {
        uint32_t off = 0;
        if (!re_rd32(img, at + 4, &off) || !long_name(img, strtab, strsz, off, name, sizeof(name)))
            return;
    } else if (!short_name(img, at, name)) {
        return;
    }
    fn = (type & 0xF0u) == IMAGE_SYM_DTYPE_FUNCTION;
    if (!sym_va(im, (int16_t)sec_u, value, &va))
        return;
    add_sym(im, a, va, name, fn);
}

static void read_syms(re_image_t *im, re_arena_t *a, uint32_t ptr, uint32_t nsym) {
    re_span_t img = im->bytes;
    uint64_t bytes;
    uint64_t strtab;
    uint32_t strsz = 0;
    uint32_t i = 0;
    if (ptr == 0 || nsym == 0 || ptr > img.n)
        return;
    bytes = img.n - ptr;
    if ((uint64_t)nsym * 18u > bytes) {
        nsym = (uint32_t)(bytes / 18u);
        strsz = 0;
        strtab = 0;
    } else {
        strtab = ptr + (uint64_t)nsym * 18u;
        if (strtab < img.n)
            re_rd32(img, strtab, &strsz);
        if (strsz < 4 || strtab > img.n || strsz > img.n - strtab)
            strsz = 0;
    }
    while (i < nsym) {
        uint8_t naux = 0;
        one_sym(im, a, img, ptr + (uint64_t)i * 18u, strtab, strsz);
        re_rd8(img, ptr + (uint64_t)i * 18u + 17u, &naux);
        i += 1u + naux;
    }
}

static void read_rsds(re_image_t *im, re_arena_t *a) {
    const re_pe_t *pe = re_image_pe(im);
    uint64_t off = 0;
    uint32_t type = 0;
    uint32_t size = 0;
    uint32_t raw = 0;
    re_span_t rec;
    uint32_t sig = 0;
    re_span_t path;
    if (!pe || pe->n_dirs <= RE_PE_DD_DEBUG || pe->dd_size[RE_PE_DD_DEBUG] < 28)
        return;
    if (!re_pe_rva2off(pe, pe->dd_rva[RE_PE_DD_DEBUG], &off))
        return;
    if (!re_rd32(im->bytes, off + 12, &type) || !re_rd32(im->bytes, off + 16, &size))
        return;
    if (type != IMAGE_DEBUG_TYPE_CODEVIEW || !re_rd32(im->bytes, off + 24, &raw))
        return;
    if (!re_rd(im->bytes, raw, size, &rec) || !re_rd32(rec, 0, &sig) || sig != 0x53445352u)
        return;
    if (rec.n < 24)
        return;
    for (int i = 0; i < 16; i++)
        re_rd8(rec, 4u + (uint64_t)i, &im->pdb.guid[i]);
    re_rd32(rec, 20, &im->pdb.age);
    if (!re_rd_cstr(rec, 24, rec.n - 24, &path))
        return;
    im->pdb.path = re_strn(re_arena_strndup(a, (const char *)path.p, path.n), path.n);
    im->pdb.present = im->pdb.path.p != NULL;
}

void re_coff_apply(re_image_t *im, re_arena_t *a) {
    uint64_t coff = 0;
    uint32_t ptr = 0;
    uint32_t nsym = 0;
    if (!im || im->kind != RE_IMAGE_PE)
        return;
    if (coff_at(im->bytes, &coff, &ptr, &nsym))
        read_syms(im, a, ptr, nsym);
    read_rsds(im, a);
}
