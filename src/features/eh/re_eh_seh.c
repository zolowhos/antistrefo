// re_eh_seh.c - __C_specific_handler scope tables as __try, __except, __finally.
// Module: feature (C11).
// Owns: SCOPE_TABLE records whose begin and end fall inside the function.
// Depends: re_eh_priv.h. A count that does not fit the image adds nothing.
#include "features/eh/re_eh_priv.h"

static bool record(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t at,
                   re_arena_t *a, re_vec_t *out) {
    uint32_t begin = 0;
    uint32_t end = 0;
    uint32_t filt = 0;
    uint32_t jump = 0;
    uint64_t handler;
    uint8_t kind;
    if (!re_rd32(im->bytes, at, &begin) || !re_rd32(im->bytes, at + 4u, &end) ||
        !re_rd32(im->bytes, at + 8u, &filt) || !re_rd32(im->bytes, at + 12u, &jump))
        return false;
    if (im->base + begin < func_va || im->base + end > func_end || begin >= end)
        return false;
    if (jump != 0) {
        kind = RE_EH_EXCEPT;
        handler = im->base + jump;
        if (handler < func_va || handler >= func_end)
            return false;
    } else {
        uint64_t off = 0;
        kind = RE_EH_FINALLY;
        handler = im->base + filt;
        if (filt <= 1u || !re_eh_off(im, handler, &off))
            return false;
    }
    return re_eh_add(a, out, im->base + begin, im->base + end, handler, func_va, filt, kind,
                     RE_EH_FMT_SEH);
}

re_eh_st_t re_eh_seh(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t off,
                     re_arena_t *a, re_vec_t *out) {
    uint32_t count = 0;
    uint32_t i;
    size_t mark = RE_VEC_LEN(out);
    if (!re_rd32(im->bytes, off, &count) || count == 0 || count > 4096u)
        return RE_EH_NO;
    if (off + 4u + (uint64_t)count * 16u > im->bytes.n)
        return RE_EH_NO;
    for (i = 0; i < count; i++) {
        if (!record(im, func_va, func_end, off + 4u + (uint64_t)i * 16u, a, out)) {
            re_vec_truncate(out, mark);
            return RE_EH_NO;
        }
    }
    return RE_EH_YES;
}
