// re_eh_read.c - uleb and the FH4 compressed integer, then one scope push.
// Module: feature (C11).
// Owns: the byte readers the four table parsers share.
// Depends: re_eh_priv.h. A read that runs past the span is a failed table.
#include "features/eh/re_eh_priv.h"

bool re_eh_uleb(re_span_t s, uint64_t *at, uint64_t end, uint64_t *out) {
    uint64_t v = 0;
    unsigned shift = 0;
    int i;
    for (i = 0; i < 10; i++) {
        uint8_t b = 0;
        if (*at >= end || !re_rd8(s, *at, &b))
            return false;
        *at += 1u;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            *out = v;
            return true;
        }
        shift += 7u;
    }
    return false;
}

bool re_eh_u32(re_span_t s, uint64_t *at, uint32_t *out) {
    if (!re_rd32(s, *at, out))
        return false;
    *at += 4u;
    return true;
}

bool re_eh_i32(re_span_t s, uint64_t *at, int32_t *out) {
    uint32_t v = 0;
    if (!re_eh_u32(s, at, &v))
        return false;
    *out = (int32_t)v;
    return true;
}

// ehdata4_export.h ReadUnsigned. The length nibble sits in the first byte.
// The uint32 it shifts may begin before that byte; bytes outside the span are 0,
// which is the pad the runtime reads from the section alignment.
bool re_eh_net(re_span_t s, uint64_t *at, uint32_t *out) {
    static const int8_t kNeg[16] = {-1, -2, -1, -3, -1, -2, -1, -4, -1, -2, -1, -3, -1, -2, -1, -5};
    static const uint8_t kShift[16] = {25, 18, 25, 11, 25, 18, 25, 4,
                                       25, 18, 25, 11, 25, 18, 25, 0};
    uint8_t b = 0;
    uint32_t bits;
    uint32_t raw = 0;
    int64_t base;
    int i;
    if (*at >= s.n || !re_rd8(s, *at, &b))
        return false;
    bits = b & 0x0fu;
    base = (int64_t)*at - (int64_t)kNeg[bits] - 4;
    for (i = 0; i < 4; i++) {
        uint8_t byte = 0;
        int64_t p = base + i;
        if (p >= 0 && (uint64_t)p < s.n && re_rd8(s, (uint64_t)p, &byte))
            raw |= (uint32_t)byte << (8 * i);
    }
    *at += (uint64_t)(-kNeg[bits]);
    *out = raw >> kShift[bits];
    return true;
}

bool re_eh_off(const re_image_t *im, uint64_t va, uint64_t *off) {
    if (!im || !off)
        return false;
    return re_image_va2off(im, va, off);
}

bool re_eh_add(re_arena_t *a, re_vec_t *out, uint64_t begin, uint64_t end, uint64_t handler,
               uint64_t parent, uint32_t filter, uint8_t kind, uint8_t fmt) {
    re_eh_try_t s;
    if (begin >= end || handler == 0)
        return true;
    s.begin = begin;
    s.end = end;
    s.handler = handler;
    s.parent = parent;
    s.filter = filter;
    s.kind = kind;
    s.fmt = fmt;
    return RE_VEC_PUSH(out, a, s);
}

static bool one_span(const re_vec_t *ips, size_t i, uint64_t func_end, uint64_t *b, uint64_t *e,
                     int32_t *st) {
    const re_eh_ip_t *cur;
    if (i == 0) {
        *b = 0;
        return false;
    }
    cur = RE_VEC_PTR(ips, re_eh_ip_t, i - 1u);
    *st = cur->state;
    *b = cur->ip;
    if (i < RE_VEC_LEN(ips))
        *e = RE_VEC_PTR(ips, re_eh_ip_t, i)->ip;
    else
        *e = func_end;
    return *b < *e;
}

bool re_eh_from_ips(const re_vec_t *ips, uint64_t func_va, uint64_t func_end, int32_t lo,
                    int32_t hi, uint64_t handler, uint64_t parent, uint8_t kind, uint8_t fmt,
                    re_arena_t *a, re_vec_t *out) {
    size_t i;
    if (lo > hi || handler == 0)
        return true;
    for (i = 1; i <= RE_VEC_LEN(ips); i++) {
        uint64_t b = 0;
        uint64_t e = 0;
        int32_t st = -1;
        if (!one_span(ips, i, func_end, &b, &e, &st))
            continue;
        if (st < lo || st > hi || b < func_va || e > func_end)
            continue;
        if (!re_eh_add(a, out, b, e, handler, parent, 0, kind, fmt))
            return false;
    }
    return true;
}
