// re_eh_fh4.c - compressed __CxxFrameHandler4 tables as try and catch.
// Module: feature (C11).
// Owns: FuncInfo4, the try map, and the function-relative IP-to-state map.
// Depends: re_eh_priv.h. ehdata4_export.h is the layout. A separated map adds nothing.
#include "features/eh/re_eh_priv.h"

static bool skip_cont(re_span_t s, uint64_t *at, uint8_t hdr) {
    uint8_t n = (uint8_t)((hdr >> 4) & 3u);
    uint8_t i;
    if (n == 0 || n == 3u)
        return n != 3u;
    for (i = 0; i < n; i++) {
        uint32_t skip = 0;
        int32_t rel = 0;
        if ((hdr & 0x08u) != 0) {
            if (!re_eh_i32(s, at, &rel))
                return false;
        } else if (!re_eh_net(s, at, &skip)) {
            return false;
        }
        (void)rel;
    }
    return true;
}

static bool one_handler(const re_image_t *im, re_span_t s, uint64_t *at, const re_vec_t *ips,
                        uint64_t func_va, uint64_t func_end, int32_t lo, int32_t hi, re_arena_t *a,
                        re_vec_t *out) {
    uint8_t hdr = 0;
    uint32_t skip = 0;
    int32_t rel = 0;
    int32_t handler = 0;
    if (!re_rd8(s, *at, &hdr))
        return false;
    *at += 1u;
    if ((hdr & 0x01u) && !re_eh_net(s, at, &skip))
        return false;
    if ((hdr & 0x02u) && !re_eh_i32(s, at, &rel))
        return false;
    if ((hdr & 0x04u) && !re_eh_net(s, at, &skip))
        return false;
    if (!re_eh_i32(s, at, &handler) || !skip_cont(s, at, hdr))
        return false;
    if (handler <= 0)
        return true;
    return re_eh_from_ips(ips, func_va, func_end, lo, hi, im->base + (uint32_t)handler, func_va,
                          RE_EH_CATCH, RE_EH_FMT_FH4, a, out);
}

static bool handlers(const re_image_t *im, uint64_t map_va, const re_vec_t *ips, uint64_t func_va,
                     uint64_t func_end, int32_t lo, int32_t hi, re_arena_t *a, re_vec_t *out) {
    uint64_t off = 0;
    uint32_t n = 0;
    uint32_t i;
    if (!re_eh_off(im, map_va, &off) || !re_eh_net(im->bytes, &off, &n) || n > 64u)
        return false;
    for (i = 0; i < n; i++) {
        if (!one_handler(im, im->bytes, &off, ips, func_va, func_end, lo, hi, a, out))
            return false;
    }
    return true;
}

static bool tries(const re_image_t *im, uint64_t map_va, const re_vec_t *ips, uint64_t func_va,
                  uint64_t func_end, re_arena_t *a, re_vec_t *out) {
    uint64_t off = 0;
    uint32_t n = 0;
    uint32_t i;
    if (map_va == 0)
        return true;
    if (!re_eh_off(im, map_va, &off) || !re_eh_net(im->bytes, &off, &n) || n > 4096u)
        return false;
    for (i = 0; i < n; i++) {
        uint32_t lo = 0;
        uint32_t hi = 0;
        uint32_t ch = 0;
        int32_t disp = 0;
        if (!re_eh_net(im->bytes, &off, &lo) || !re_eh_net(im->bytes, &off, &hi) ||
            !re_eh_net(im->bytes, &off, &ch) || !re_eh_i32(im->bytes, &off, &disp))
            return false;
        (void)ch;
        if (disp <= 0)
            return false;
        if (!handlers(im, im->base + (uint32_t)disp, ips, func_va, func_end, (int32_t)lo,
                      (int32_t)hi, a, out))
            return false;
    }
    return true;
}

static bool ip_map(const re_image_t *im, uint64_t map_va, uint64_t func_va, re_arena_t *a,
                   re_vec_t *ips) {
    uint64_t off = 0;
    uint32_t n = 0;
    uint32_t i;
    uint64_t acc = 0;
    if (!re_eh_off(im, map_va, &off) || !re_eh_net(im->bytes, &off, &n) || n > 4096u)
        return false;
    for (i = 0; i < n; i++) {
        uint32_t delta = 0;
        uint32_t st = 0;
        re_eh_ip_t e;
        if (!re_eh_net(im->bytes, &off, &delta) || !re_eh_net(im->bytes, &off, &st))
            return false;
        acc += delta;
        e.ip = func_va + acc;
        e.state = (int32_t)st - 1;
        if (!RE_VEC_PUSH(ips, a, e))
            return false;
    }
    return true;
}

static bool head(const re_image_t *im, uint64_t info_va, int32_t *tries, int32_t *ips,
                 bool *claimed) {
    uint64_t at = 0;
    uint8_t hdr = 0;
    uint32_t skip = 0;
    int32_t unwind = 0;
    *claimed = false;
    *tries = 0;
    *ips = 0;
    if (!re_eh_off(im, info_va, &at) || !re_rd8(im->bytes, at, &hdr))
        return false;
    if ((hdr & 0x80u) != 0)
        return false;
    *claimed = true;
    at += 1u;
    // Separated IP maps (PGO) are a second table. This corpus has none, so the
    // function is marked and left without a scope rather than guessed.
    if ((hdr & 0x02u) != 0)
        return true;
    if ((hdr & 0x04u) && !re_eh_net(im->bytes, &at, &skip))
        return false;
    if ((hdr & 0x08u) && !re_eh_i32(im->bytes, &at, &unwind))
        return false;
    if ((hdr & 0x10u) && !re_eh_i32(im->bytes, &at, tries))
        return false;
    if (!re_eh_i32(im->bytes, &at, ips))
        return false;
    if ((hdr & 0x01u) && !re_eh_net(im->bytes, &at, &skip))
        return false;
    (void)unwind;
    (void)skip;
    return true;
}

re_eh_st_t re_eh_fh4(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t info_va,
                     re_arena_t *a, re_vec_t *out) {
    int32_t try_disp = 0;
    int32_t ip_disp = 0;
    bool claimed = false;
    re_vec_t ips;
    size_t mark = RE_VEC_LEN(out);
    if (!head(im, info_va, &try_disp, &ip_disp, &claimed))
        return claimed ? RE_EH_YES : RE_EH_NO;
    if (!claimed || ip_disp <= 0)
        return claimed ? RE_EH_YES : RE_EH_NO;
    re_vec_init(&ips, sizeof(re_eh_ip_t));
    if (!ip_map(im, im->base + (uint32_t)ip_disp, func_va, a, &ips) ||
        !tries(im, try_disp > 0 ? im->base + (uint32_t)try_disp : 0, &ips, func_va, func_end, a,
               out)) {
        re_vec_truncate(out, mark);
        return RE_EH_YES;
    }
    return RE_EH_YES;
}
