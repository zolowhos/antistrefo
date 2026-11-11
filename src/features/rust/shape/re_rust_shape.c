// re_rust_shape.c - pointer plus length, three-word buffers, and compare sites.
// Module: feature (C11).
// Owns: &str, slices, Vec, String, Box<dyn>, Option, and Result.
// Depends: re_rust_shape.h, re_fatstr, re_utf8, re_rust_vt. Order is per binary.
#include "features/rust/shape/re_rust_shape.h"

#include "features/rust/shape/re_rust_vt.h"
#include "features/str/re_fatstr.h"
#include "utils/text/re_utf8.h"

#include <string.h>

static bool loc_at(const re_rust_t *r, uint64_t va) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&r->locs); i++) {
        if (RE_VEC_PTR(&r->locs, re_rust_loc_t, i)->va == va)
            return true;
    }
    return false;
}

static bool payload(const re_rust_in_t *in, uint64_t ptr, uint64_t n, re_span_t *out) {
    if (n == 0 || n > (1u << 20) || re_rust_in_code(in, ptr))
        return false;
    return re_fatstr(in->img, ptr, in->base, (size_t)n, out);
}

static bool push_shape(re_rust_t *r, re_arena_t *a, uint8_t kind, uint64_t va, uint64_t aux,
                       uint16_t size) {
    re_rust_shape_t s;
    s.kind = kind;
    s.va = va;
    s.aux = aux;
    s.size = size;
    return RE_VEC_PUSH(&r->shapes, a, s);
}

static bool push_lit(re_rust_t *r, re_arena_t *a, uint64_t va, re_span_t text) {
    re_rust_lit_t lit;
    lit.va = va;
    lit.text = re_strn((const char *)text.p, text.n);
    return RE_VEC_PUSH(&r->lits, a, lit);
}

static int str_hits(const re_rust_in_t *in, int ord) {
    int n = 0;
    uint64_t off;
    for (off = 0; off + 16u <= in->ro.n; off += 8u) {
        uint64_t a = 0;
        uint64_t b = 0;
        uint64_t ptr;
        uint64_t len;
        re_span_t text;
        if (!re_rd64(in->ro, off, &a) || !re_rd64(in->ro, off + 8u, &b))
            return n;
        ptr = ord == 0 ? a : b;
        len = ord == 0 ? b : a;
        if (len > 4096u)
            continue;
        if (payload(in, ptr, len, &text) && re_utf8_ok(text.p, text.n))
            n++;
    }
    return n;
}

static bool scan_str(const re_rust_in_t *in, re_arena_t *a, re_rust_t *r) {
    int ord = str_hits(in, 0) >= str_hits(in, 1) ? 0 : 1;
    uint64_t off;
    if (str_hits(in, ord) == 0)
        return true;
    for (off = 0; off + 16u <= in->ro.n; off += 8u) {
        uint64_t a0 = 0;
        uint64_t b0 = 0;
        uint64_t ptr;
        uint64_t len;
        re_span_t text;
        uint8_t kind;
        if (!re_rd64(in->ro, off, &a0) || !re_rd64(in->ro, off + 8u, &b0))
            return false;
        ptr = ord == 0 ? a0 : b0;
        len = ord == 0 ? b0 : a0;
        if (len > 4096u || !payload(in, ptr, len, &text))
            continue;
        if (re_utf8_ok(text.p, text.n)) {
            kind = RE_RUST_STR;
            if (!push_lit(r, a, in->ro_va + off, text))
                return false;
        } else
            kind = RE_RUST_SLICE;
        if (!push_shape(r, a, kind, in->ro_va + off, len, 16))
            return false;
    }
    return true;
}

static bool vec_fields(uint64_t w0, uint64_t w1, uint64_t w2, int ord, uint64_t *ptr, uint64_t *cap,
                       uint64_t *len) {
    static const uint8_t kPtr[6] = {0, 0, 1, 1, 2, 2};
    static const uint8_t kCap[6] = {1, 2, 0, 2, 0, 1};
    static const uint8_t kLen[6] = {2, 1, 2, 0, 1, 0};
    uint64_t w[3];
    if (ord < 0 || ord > 5)
        return false;
    w[0] = w0;
    w[1] = w1;
    w[2] = w2;
    *ptr = w[kPtr[ord]];
    *cap = w[kCap[ord]];
    *len = w[kLen[ord]];
    return true;
}

static bool vec_ok(const re_rust_in_t *in, uint64_t off, int ord, uint64_t *len_out, bool *utf) {
    uint64_t w0 = 0;
    uint64_t w1 = 0;
    uint64_t w2 = 0;
    uint64_t ptr = 0;
    uint64_t cap = 0;
    uint64_t len = 0;
    re_span_t text;
    if (off + 24u > in->ro.n)
        return false;
    if (!re_rd64(in->ro, off, &w0) || !re_rd64(in->ro, off + 8u, &w1) ||
        !re_rd64(in->ro, off + 16u, &w2))
        return false;
    if (!vec_fields(w0, w1, w2, ord, &ptr, &cap, &len))
        return false;
    if (cap == 0 || len > cap || cap > (1u << 20))
        return false;
    if (!payload(in, ptr, len, &text))
        return false;
    *len_out = len;
    *utf = re_utf8_ok(text.p, text.n);
    return true;
}

static int vec_hits(const re_rust_in_t *in, const re_rust_t *r, int ord) {
    int n = 0;
    uint64_t off;
    for (off = 0; off + 24u <= in->ro.n; off += 8u) {
        uint64_t len = 0;
        bool utf = false;
        if (loc_at(r, in->ro_va + off))
            continue;
        if (vec_ok(in, off, ord, &len, &utf))
            n++;
    }
    return n;
}

static int best_vec(const re_rust_in_t *in, const re_rust_t *r) {
    int best = -1;
    int score = 0;
    int i;
    for (i = 0; i < 6; i++) {
        int n = vec_hits(in, r, i);
        if (n > score) {
            score = n;
            best = i;
        }
    }
    return best;
}

static bool scan_vec(const re_rust_in_t *in, re_arena_t *a, re_rust_t *r) {
    int ord = best_vec(in, r);
    uint64_t off;
    if (ord < 0)
        return true;
    for (off = 0; off + 24u <= in->ro.n; off += 8u) {
        uint64_t len = 0;
        bool utf = false;
        uint8_t kind;
        if (loc_at(r, in->ro_va + off))
            continue;
        if (!vec_ok(in, off, ord, &len, &utf))
            continue;
        kind = utf ? RE_RUST_STRING : RE_RUST_VEC;
        if (!push_shape(r, a, kind, in->ro_va + off, len, 24))
            return false;
    }
    return true;
}

static bool scan_dyn(const re_rust_in_t *in, re_arena_t *a, re_rust_t *r) {
    uint64_t off;
    for (off = 0; off + 16u <= in->ro.n; off += 8u) {
        uint64_t data = 0;
        uint64_t vt = 0;
        if (!re_rd64(in->ro, off, &data) || !re_rd64(in->ro, off + 8u, &vt))
            return false;
        if (vt == 0 || !re_rust_vt_ok(in, vt, NULL, NULL, a))
            continue;
        if (!push_shape(r, a, RE_RUST_DYN, in->ro_va + off, vt, 16))
            return false;
    }
    return true;
}

static bool pat_at(re_span_t code, uint64_t off, const uint8_t *p, size_t n) {
    re_span_t s;
    if (!re_rd(code, off, n, &s))
        return false;
    return memcmp(s.p, p, n) == 0;
}

static bool scan_cmp(const re_rust_in_t *in, re_arena_t *a, re_rust_t *r) {
    static const uint8_t kOptA[] = {0x48, 0x85, 0xC0};
    static const uint8_t kOptB[] = {0x48, 0x83, 0xF8, 0x00};
    static const uint8_t kRes[] = {0x48, 0x83, 0xF8, 0x01};
    uint64_t off;
    if (!in->code.p)
        return true;
    for (off = 0; off < in->code.n; off++) {
        uint8_t kind = 0;
        if (pat_at(in->code, off, kOptA, 3) || pat_at(in->code, off, kOptB, 4))
            kind = RE_RUST_OPTION;
        else if (pat_at(in->code, off, kRes, 4))
            kind = RE_RUST_RESULT;
        if (!kind)
            continue;
        if (!push_shape(r, a, kind, in->code_va + off, 0, 0))
            return false;
    }
    return true;
}

bool re_rust_shape_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out) {
    if (!in)
        return false;
    if (in->ro.p && (!scan_str(in, a, out) || !scan_vec(in, a, out) || !scan_dyn(in, a, out)))
        return false;
    return scan_cmp(in, a, out);
}
