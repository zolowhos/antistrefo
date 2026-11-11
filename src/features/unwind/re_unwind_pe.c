// re_unwind_pe.c - x64 UNWIND_INFO: alloc, pushes, frame register, chain flag.
// Module: feature (C11).
// Owns: the frame size and the saved registers one info record states.
// Depends: re_unwind.h, re_pe. Codes that run past the record are refused.
#include "features/unwind/re_unwind.h"

#include "features/pe/re_pe.h"

#include <string.h>

static bool save_reg(re_uw_t *out, uint8_t reg) {
    uint8_t i;
    if (reg >= 16u)
        return true;
    for (i = 0; i < out->nsaved; i++) {
        if (out->saved[i] == reg)
            return true;
    }
    if (out->nsaved >= 8u)
        return true;
    out->saved[out->nsaved++] = reg;
    return true;
}

static bool slot16(re_span_t bytes, uint64_t at, uint16_t *o) {
    return re_rd16(bytes, at, o);
}

static bool alloc_large(re_span_t bytes, uint64_t at, uint8_t count, uint8_t info, uint32_t *i,
                        re_uw_t *out) {
    uint16_t word = 0;
    uint32_t n = 0;
    if (info == 0u) {
        if (*i + 1u >= count || !slot16(bytes, at + 2u, &word))
            return false;
        out->frame += (uint32_t)word * 8u;
        *i += 2u;
        return true;
    }
    if (info != 1u || *i + 2u >= count || !re_rd32(bytes, at + 2u, &n))
        return false;
    out->frame += n;
    *i += 3u;
    return true;
}

static bool one_code(re_span_t bytes, uint64_t base, uint8_t count, uint32_t *i, re_uw_t *out) {
    uint8_t opb = 0;
    uint8_t op;
    uint8_t info;
    uint64_t at;
    if (*i >= count)
        return false;
    at = base + (uint64_t)(*i) * 2u;
    if (!re_rd8(bytes, at + 1u, &opb))
        return false;
    op = (uint8_t)(opb & 0x0fu);
    info = (uint8_t)(opb >> 4);
    if (op == 0u) {
        out->frame += 8u;
        save_reg(out, info);
        *i += 1u;
        return true;
    }
    if (op == 2u) {
        out->frame += (uint32_t)info * 8u + 8u;
        *i += 1u;
        return true;
    }
    if (op == 3u || op == 10u) {
        *i += 1u;
        return true;
    }
    if (op == 1u)
        return alloc_large(bytes, at, count, info, i, out);
    if (op == 4u || op == 8u) {
        if (*i + 1u >= count)
            return false;
        if (op == 4u)
            save_reg(out, info);
        *i += 2u;
        return true;
    }
    if (op == 5u || op == 9u) {
        if (*i + 2u >= count)
            return false;
        if (op == 5u)
            save_reg(out, info);
        *i += 3u;
        return true;
    }
    return false;
}

bool re_uw_info(re_span_t bytes, uint64_t off, re_uw_t *out) {
    uint8_t ver = 0;
    uint8_t count = 0;
    uint8_t frame = 0;
    uint8_t flags;
    uint32_t slots;
    uint32_t i = 0;
    uint64_t need;
    memset(out, 0, sizeof(*out));
    if (!re_rd8(bytes, off, &ver) || !re_rd8(bytes, off + 2u, &count) ||
        !re_rd8(bytes, off + 3u, &frame))
        return false;
    flags = (uint8_t)(ver >> 3);
    ver = (uint8_t)(ver & 7u);
    if (ver != 1u && ver != 2u)
        return false;
    slots = count;
    if (flags & 4u)
        slots = (count + 1u) & ~1u;
    need = 4u + (uint64_t)slots * 2u;
    if (flags & 4u)
        need += 12u;
    if (off + need < off || off + need > bytes.n)
        return false;
    out->frame_reg = (uint8_t)(frame & 0x0fu);
    while (i < count) {
        if (!one_code(bytes, off + 4u, count, &i, out))
            return false;
    }
    out->has_frame = true;
    out->chained = (flags & 4u) != 0;
    return true;
}

static bool push_pe(const re_image_t *im, const re_pe_t *pe, re_arena_t *a, re_vec_t *out) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&pe->unwind); i++) {
        const re_pe_unwind_t *e = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        uint64_t off = 0;
        re_uw_t u;
        if (!re_pe_rva2off(pe, e->unwind & ~1u, &off))
            continue;
        if (!re_uw_info(im->bytes, off, &u))
            continue;
        u.va = im->base + e->begin;
        u.end = im->base + e->end;
        if (!RE_VEC_PUSH(out, a, u))
            return false;
    }
    return true;
}

bool re_uw_pe(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    const re_pe_t *pe = re_image_pe(im);
    if (!pe)
        return true;
    return push_pe(im, pe, a, out);
}
