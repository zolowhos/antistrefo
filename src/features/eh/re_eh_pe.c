// re_eh_pe.c - one unwind entry, then the table that entry's handler data is.
// Module: feature (C11).
// Owns: the choice between SEH, FH3, FH4, and the inline MinGW LSDA.
// Depends: re_eh_priv.h. A chained unwind entry has no language data here.
#include "features/eh/re_eh_priv.h"

bool re_eh_pe_data(const re_image_t *im, uint32_t unwind, uint64_t *out) {
    uint64_t off = 0;
    uint8_t ver = 0;
    uint8_t count = 0;
    uint8_t flags;
    uint32_t handler = 0;
    uint64_t at;
    if (!re_eh_off(im, im->base + unwind, &off) || !re_rd8(im->bytes, off, &ver) ||
        !re_rd8(im->bytes, off + 2u, &count))
        return false;
    flags = (uint8_t)(ver >> 3);
    ver = (uint8_t)(ver & 7u);
    if ((ver != 1u && ver != 2u) || (flags & 4u) != 0 || (flags & 3u) == 0)
        return false;
    at = off + 4u + (uint64_t)count * 2u;
    if ((count & 1u) != 0)
        at += 2u;
    if (!re_rd32(im->bytes, at, &handler) || handler == 0)
        return false;
    *out = at + 4u;
    return true;
}

static bool fh4_byte(const re_image_t *im, uint32_t rva) {
    uint64_t off = 0;
    uint8_t hdr = 0;
    if (rva == 0 || !re_eh_off(im, im->base + rva, &off) || !re_rd8(im->bytes, off, &hdr))
        return false;
    return (hdr & 0x80u) == 0 && (hdr & 0x19u) != 0;
}

static re_eh_st_t one(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t off,
                      re_arena_t *a, re_vec_t *out) {
    uint32_t disp = 0;
    uint32_t magic = 0;
    uint64_t info = 0;
    re_eh_st_t st;
    if (!re_rd32(im->bytes, off, &disp))
        return RE_EH_NO;
    if (re_eh_off(im, im->base + disp, &info) && re_rd32(im->bytes, info, &magic) &&
        (magic & 0x1fffffffu) >= 0x19930520u && (magic & 0x1fffffffu) <= 0x19930522u)
        return re_eh_fh3(im, func_va, func_end, im->base + disp, a, out);
    if (fh4_byte(im, disp))
        return re_eh_fh4(im, func_va, func_end, im->base + disp, a, out);
    st = re_eh_seh(im, func_va, func_end, off, a, out);
    if (st != RE_EH_NO)
        return st;
    return re_eh_lsda(im, func_va, func_end, off, a, out);
}

re_eh_st_t re_eh_pe(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    const re_pe_t *pe = re_image_pe(im);
    size_t i;
    if (!pe)
        return RE_EH_YES;
    for (i = 0; i < RE_VEC_LEN(&pe->unwind); i++) {
        const re_pe_unwind_t *u = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        uint64_t off = 0;
        re_eh_st_t st;
        if (u->end <= u->begin || !re_eh_pe_data(im, u->unwind, &off))
            continue;
        st = one(im, im->base + u->begin, im->base + u->end, off, a, out);
        if (st == RE_EH_OOM)
            return st;
    }
    return RE_EH_YES;
}
