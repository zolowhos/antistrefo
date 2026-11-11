// re_unwind_eh.c - CFA rules beside the FDE ranges .eh_frame already stores.
// Module: feature (C11).
// Owns: function end from the FDE, and frame size only from a def_cfa that fits.
// Depends: re_unwind.h. The range walker in re_elf_eh.c is left as it is.
#include "features/unwind/re_unwind.h"

#include <string.h>

#define RE_EH_OMIT 0xffu
#define RE_EH_PCREL 0x10u
#define RE_CFA_DEF 0x0cu
#define RE_CFA_REG 0x0du
#define RE_CFA_OFF 0x0eu

static bool uleb(re_span_t s, uint64_t *at, uint64_t end, uint64_t *out) {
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

static bool encoded(re_span_t s, uint64_t *at, uint64_t end, uint8_t enc, uint64_t field,
                    uint64_t *out) {
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    uint64_t n = 0;
    int64_t rel = 0;
    if (enc == RE_EH_OMIT || *at >= end)
        return false;
    if (fmt == 0u || fmt == 0x04u || fmt == 0x0cu)
        n = 8u;
    else if (fmt == 0x03u || fmt == 0x0bu)
        n = 4u;
    else if (fmt == 0x02u || fmt == 0x0au)
        n = 2u;
    else
        return false;
    if (*at + n > end)
        return false;
    if (n == 8u && !re_rd64(s, *at, (uint64_t *)&rel))
        return false;
    if (n == 4u) {
        uint32_t v = 0;
        if (!re_rd32(s, *at, &v))
            return false;
        rel = (fmt == 0x0bu) ? (int64_t)(int32_t)v : (int64_t)v;
    }
    if (n == 2u) {
        uint16_t v = 0;
        if (!re_rd16(s, *at, &v))
            return false;
        rel = (fmt == 0x0au) ? (int64_t)(int16_t)v : (int64_t)v;
    }
    *at += n;
    *out = ((enc & RE_EH_PCREL) ? field : 0u) + (uint64_t)rel;
    return true;
}

static bool cie_head(re_span_t sec, uint64_t body, uint64_t end, uint8_t *enc, uint64_t *inst) {
    uint8_t ver = 0;
    uint64_t at = body;
    uint64_t skip = 0;
    char aug[8];
    size_t n = 0;
    *enc = RE_EH_OMIT;
    *inst = end;
    if (!re_rd8(sec, at, &ver) || ver == 0 || ver > 3u)
        return false;
    at++;
    while (n + 1u < sizeof(aug)) {
        uint8_t b = 0;
        if (!re_rd8(sec, at, &b))
            return false;
        at++;
        aug[n++] = (char)b;
        if (b == 0)
            break;
    }
    if (!uleb(sec, &at, end, &skip) || !uleb(sec, &at, end, &skip) || !uleb(sec, &at, end, &skip))
        return false;
    if (aug[0] == 'z') {
        if (!uleb(sec, &at, end, &skip))
            return false;
        for (n = 1; aug[n]; n++) {
            uint8_t b = 0;
            if (!re_rd8(sec, at, &b))
                return false;
            at++;
            if (aug[n] == 'R')
                *enc = b;
        }
    }
    if (at > end)
        return false;
    *inst = at;
    return true;
}

static void apply_cfa(re_span_t sec, uint64_t at, uint64_t end, re_uw_t *u) {
    while (at < end) {
        uint8_t op = 0;
        uint64_t reg = 0;
        uint64_t off = 0;
        if (!re_rd8(sec, at, &op))
            return;
        at++;
        if (op == 0u)
            continue;
        if (op == RE_CFA_DEF) {
            if (!uleb(sec, &at, end, &reg) || !uleb(sec, &at, end, &off))
                return;
            u->frame_reg = (uint8_t)reg;
            u->frame = (uint32_t)off;
            u->has_frame = true;
            continue;
        }
        if (op == RE_CFA_REG) {
            if (!uleb(sec, &at, end, &reg))
                return;
            u->frame_reg = (uint8_t)reg;
            u->has_frame = true;
            continue;
        }
        if (op == RE_CFA_OFF) {
            if (!uleb(sec, &at, end, &off))
                return;
            u->frame = (uint32_t)off;
            u->has_frame = true;
            continue;
        }
        return;
    }
}

static bool push_fde(re_span_t sec, uint64_t sec_va, uint64_t at, uint64_t end, uint8_t enc,
                     uint64_t cie_inst, uint64_t cie_end, re_arena_t *a, re_vec_t *out) {
    uint64_t pc = 0;
    uint64_t range = 0;
    re_uw_t u;
    if (!encoded(sec, &at, end, enc, sec_va + at, &pc))
        return true;
    if (!encoded(sec, &at, end, (uint8_t)(enc & 0x0fu), 0, &range) || at > end || range == 0)
        return true;
    memset(&u, 0, sizeof(u));
    u.va = pc;
    u.end = pc + range;
    apply_cfa(sec, cie_inst, cie_end, &u);
    if (at < end)
        apply_cfa(sec, at, end, &u);
    return RE_VEC_PUSH(out, a, u);
}

bool re_uw_eh_span(re_span_t sec, uint64_t sec_va, re_arena_t *a, re_vec_t *out) {
    uint64_t at = 0;
    uint8_t enc = RE_EH_OMIT;
    uint64_t cie_inst = 0;
    uint64_t cie_end = 0;
    while (at + 4u < sec.n) {
        uint32_t len32 = 0;
        uint64_t len = 0;
        uint64_t body;
        uint32_t id = 0;
        if (!re_rd32(sec, at, &len32))
            return true;
        at += 4u;
        if (len32 == 0)
            return true;
        if (len32 == 0xffffffffu) {
            if (!re_rd64(sec, at, &len))
                return true;
            at += 8u;
        } else {
            len = len32;
        }
        if (len > sec.n - at)
            return true;
        body = at;
        if (!re_rd32(sec, at, &id))
            return true;
        if (id == 0) {
            if (!cie_head(sec, at + 4u, at + len, &enc, &cie_inst))
                enc = RE_EH_OMIT;
            cie_end = at + len;
        } else if (enc != RE_EH_OMIT) {
            if (!push_fde(sec, sec_va, at + 4u, at + len, enc, cie_inst, cie_end, a, out))
                return false;
        }
        at = body + len;
    }
    return true;
}

static bool eh_image(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    uint16_t i;
    for (i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        re_span_t sec;
        if (!s || !re_str_eq_cstr(re_str(s->name), ".eh_frame"))
            continue;
        if (!re_image_sec_bytes(im, s->name, &sec))
            return true;
        return re_uw_eh_span(sec, s->va, a, out);
    }
    return true;
}

bool re_uw_pe(const re_image_t *im, re_arena_t *a, re_vec_t *out);

void re_uw_init(re_vec_t *v) {
    re_vec_init(v, sizeof(re_uw_t));
}

bool re_uw_collect(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    if (!im || !out)
        return false;
    if (!re_uw_pe(im, a, out))
        return false;
    return eh_image(im, a, out);
}
