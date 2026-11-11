// re_eh_lsda.c - Itanium LSDA call sites as try and catch.
// Module: feature (C11).
// Owns: the call-site table. Landing pad 0 is not a handler.
// Depends: re_eh_priv.h. A header that is not an LSDA adds nothing.
#include "features/eh/re_eh_priv.h"

static bool fmt_known(uint8_t enc) {
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    if (enc == 0xffu)
        return true;
    return fmt == 0x00u || fmt == 0x01u || fmt == 0x02u || fmt == 0x03u || fmt == 0x04u ||
           fmt == 0x0au || fmt == 0x0bu || fmt == 0x0cu;
}

static bool read_fmt(re_span_t s, uint64_t *at, uint64_t end, uint8_t enc, uint64_t *out) {
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    uint32_t u = 0;
    uint16_t w = 0;
    if (!fmt_known(enc) || enc == 0xffu || (enc & 0x80u) != 0 || *at >= end)
        return false;
    if (fmt == 0x01u)
        return re_eh_uleb(s, at, end, out);
    if (fmt == 0x03u || fmt == 0x0bu) {
        if (!re_eh_u32(s, at, &u) || *at > end)
            return false;
        *out = (fmt == 0x0bu) ? (uint64_t)(int64_t)(int32_t)u : u;
        return true;
    }
    if (fmt == 0x02u || fmt == 0x0au) {
        if (*at + 2u > end || !re_rd16(s, *at, &w))
            return false;
        *at += 2u;
        *out = (fmt == 0x0au) ? (uint64_t)(int64_t)(int16_t)w : w;
        return true;
    }
    if (!re_rd64(s, *at, out) || *at + 8u > end)
        return false;
    *at += 8u;
    return true;
}

static bool site(uint64_t func_va, uint64_t func_end, uint64_t start, uint64_t len, uint64_t lp,
                 uint64_t action, re_arena_t *a, re_vec_t *out) {
    uint64_t b;
    uint64_t e;
    uint64_t h;
    uint8_t kind;
    if (lp == 0)
        return true;
    b = func_va + start;
    e = b + len;
    h = func_va + lp;
    if (len == 0 || b < func_va || e > func_end || h < func_va || h >= func_end)
        return false;
    kind = action == 0 ? RE_EH_CLEANUP : RE_EH_CATCH;
    return re_eh_add(a, out, b, e, h, func_va, 0, kind, RE_EH_FMT_LSDA);
}

static bool sites(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint8_t enc,
                  uint64_t at, uint64_t end, re_arena_t *a, re_vec_t *out) {
    while (at < end) {
        uint64_t start = 0;
        uint64_t len = 0;
        uint64_t lp = 0;
        uint64_t action = 0;
        if (!read_fmt(im->bytes, &at, end, enc, &start) ||
            !read_fmt(im->bytes, &at, end, enc, &len) || !read_fmt(im->bytes, &at, end, enc, &lp) ||
            !read_fmt(im->bytes, &at, end, enc, &action))
            return false;
        if (!site(func_va, func_end, start, len, lp, action, a, out))
            return false;
    }
    return at == end;
}

re_eh_st_t re_eh_lsda(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t off,
                      re_arena_t *a, re_vec_t *out) {
    uint8_t lp = 0;
    uint8_t tt = 0;
    uint8_t cs = 0;
    uint64_t at = off;
    uint64_t n = 0;
    uint64_t end;
    size_t mark = RE_VEC_LEN(out);
    if (!re_rd8(im->bytes, at, &lp) || lp != 0xffu)
        return RE_EH_NO;
    at += 1u;
    if (!re_rd8(im->bytes, at, &tt) || !fmt_known(tt))
        return RE_EH_NO;
    at += 1u;
    if (tt != 0xffu && !re_eh_uleb(im->bytes, &at, im->bytes.n, &n))
        return RE_EH_NO;
    if (!re_rd8(im->bytes, at, &cs) || !fmt_known(cs) || cs == 0xffu)
        return RE_EH_NO;
    at += 1u;
    if (!re_eh_uleb(im->bytes, &at, im->bytes.n, &n) || n > im->bytes.n || at + n > im->bytes.n)
        return RE_EH_NO;
    end = at + n;
    if (!sites(im, func_va, func_end, cs, at, end, a, out)) {
        re_vec_truncate(out, mark);
        return RE_EH_NO;
    }
    return RE_EH_YES;
}
