// re_eh_fh3.c - MSVC FuncInfo (magic 0x19930520..22) as try and catch.
// Module: feature (C11).
// Owns: try ranges from the IP-to-state map and the catch funclet each one names.
// Depends: re_eh_priv.h. A magic match whose tables do not fit adds nothing.
#include "features/eh/re_eh_priv.h"

#define RE_EH_MAGIC_LO 0x19930520u
#define RE_EH_MAGIC_HI 0x19930522u

static bool magic_at(const re_image_t *im, uint64_t va, uint32_t *magic) {
    uint64_t off = 0;
    uint32_t word = 0;
    if (!re_eh_off(im, va, &off) || !re_rd32(im->bytes, off, &word))
        return false;
    *magic = word & 0x1fffffffu;
    return *magic >= RE_EH_MAGIC_LO && *magic <= RE_EH_MAGIC_HI;
}

static bool read_ips(const re_image_t *im, uint64_t map_va, uint32_t n, re_arena_t *a,
                     re_vec_t *ips) {
    uint64_t off = 0;
    uint32_t i;
    uint64_t prev = 0;
    if (n == 0 || n > 4096u || !re_eh_off(im, map_va, &off))
        return false;
    for (i = 0; i < n; i++) {
        uint32_t ip = 0;
        int32_t st = 0;
        re_eh_ip_t e;
        uint64_t va;
        if (!re_rd32(im->bytes, off, &ip) || !re_rd32(im->bytes, off + 4u, (uint32_t *)&st))
            return false;
        off += 8u;
        va = im->base + ip;
        if (i > 0 && va < prev)
            return false;
        prev = va;
        e.ip = va;
        e.state = st;
        if (!RE_VEC_PUSH(ips, a, e))
            return false;
    }
    return true;
}

static bool one_try(const re_image_t *im, uint64_t at, const re_vec_t *ips, uint64_t func_va,
                    uint64_t func_end, re_arena_t *a, re_vec_t *out) {
    int32_t lo = 0;
    int32_t hi = 0;
    int32_t catch_hi = 0;
    int32_t ncatch = 0;
    int32_t disp = 0;
    uint64_t hoff = 0;
    int32_t k;
    if (!re_rd32(im->bytes, at, (uint32_t *)&lo) || !re_rd32(im->bytes, at + 4u, (uint32_t *)&hi) ||
        !re_rd32(im->bytes, at + 8u, (uint32_t *)&catch_hi) ||
        !re_rd32(im->bytes, at + 12u, (uint32_t *)&ncatch) ||
        !re_rd32(im->bytes, at + 16u, (uint32_t *)&disp))
        return false;
    (void)catch_hi;
    if (ncatch <= 0 || ncatch > 64 || disp <= 0 || !re_eh_off(im, im->base + (uint32_t)disp, &hoff))
        return false;
    for (k = 0; k < ncatch; k++) {
        uint32_t handler = 0;
        uint64_t h = hoff + (uint64_t)k * 20u;
        if (!re_rd32(im->bytes, h + 12u, &handler))
            return false;
        if (handler == 0)
            continue;
        if (!re_eh_from_ips(ips, func_va, func_end, lo, hi, im->base + handler, func_va,
                            RE_EH_CATCH, RE_EH_FMT_FH3, a, out))
            return false;
    }
    return true;
}

re_eh_st_t re_eh_fh3(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t info_va,
                     re_arena_t *a, re_vec_t *out) {
    uint32_t magic = 0;
    uint64_t off = 0;
    int32_t max_state = 0;
    int32_t unwind = 0;
    uint32_t ntry = 0;
    int32_t tries = 0;
    uint32_t nip = 0;
    int32_t ipmap = 0;
    re_vec_t ips;
    size_t mark;
    uint32_t i;
    if (!magic_at(im, info_va, &magic) || !re_eh_off(im, info_va, &off))
        return RE_EH_NO;
    if (!re_rd32(im->bytes, off + 4u, (uint32_t *)&max_state) ||
        !re_rd32(im->bytes, off + 8u, (uint32_t *)&unwind) ||
        !re_rd32(im->bytes, off + 12u, &ntry) ||
        !re_rd32(im->bytes, off + 16u, (uint32_t *)&tries) ||
        !re_rd32(im->bytes, off + 20u, &nip) || !re_rd32(im->bytes, off + 24u, (uint32_t *)&ipmap))
        return RE_EH_YES;
    (void)max_state;
    (void)unwind;
    if (ntry > 4096u || nip > 4096u)
        return RE_EH_YES;
    re_vec_init(&ips, sizeof(re_eh_ip_t));
    mark = RE_VEC_LEN(out);
    if (nip != 0 && !read_ips(im, im->base + (uint32_t)ipmap, nip, a, &ips)) {
        re_vec_truncate(out, mark);
        return RE_EH_YES;
    }
    for (i = 0; i < ntry; i++) {
        uint64_t at = 0;
        if (tries <= 0 || !re_eh_off(im, im->base + (uint32_t)tries, &at) ||
            !one_try(im, at + (uint64_t)i * 20u, &ips, func_va, func_end, a, out)) {
            re_vec_truncate(out, mark);
            return RE_EH_YES;
        }
    }
    return RE_EH_YES;
}
