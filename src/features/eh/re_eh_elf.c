// re_eh_elf.c - Itanium LSDA reached from an .eh_frame FDE.
// Module: feature (C11).
// Owns: the CIE 'L' encoding and the FDE pointer to .gcc_except_table.
// Depends: re_eh_priv.h. A CIE without 'L', or a bad FDE, adds nothing.
#include "features/eh/re_eh_priv.h"

#include <string.h>

typedef struct {
    uint8_t pc_enc;
    uint8_t lsda_enc;
    bool has_l;
    bool has_z;
    bool ok;
} cie_t;

static const re_image_sec_t *eh_sec(const re_image_t *im) {
    uint16_t i;
    uint16_t n = re_image_n_sec(im);
    for (i = 0; i < n; i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        if (s && re_str_eq_cstr(re_str(s->name), ".eh_frame"))
            return s;
    }
    return NULL;
}

static bool skip_ptr(re_span_t sec, uint64_t *at, uint64_t end, uint8_t enc) {
    uint64_t n = 0;
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    if (enc == 0xffu || *at >= end)
        return false;
    if (fmt == 0x01u || fmt == 0x09u)
        return re_eh_uleb(sec, at, end, &n);
    if (fmt == 0x02u || fmt == 0x0au)
        n = 2u;
    else if (fmt == 0x03u || fmt == 0x0bu)
        n = 4u;
    else
        n = 8u;
    if (*at + n > end)
        return false;
    *at += n;
    return true;
}

static bool cie_at(re_span_t sec, uint64_t body, uint64_t end, cie_t *c) {
    uint64_t at = body;
    uint8_t ver = 0;
    char aug[8];
    size_t n = 0;
    uint64_t skip = 0;
    size_t i;
    memset(c, 0, sizeof(*c));
    c->pc_enc = 0xffu;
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
    if (!re_eh_uleb(sec, &at, end, &skip) || !re_eh_uleb(sec, &at, end, &skip) ||
        !re_eh_uleb(sec, &at, end, &skip))
        return false;
    if (aug[0] != 'z') {
        c->ok = true;
        return true;
    }
    c->has_z = true;
    if (!re_eh_uleb(sec, &at, end, &skip))
        return false;
    for (i = 1; aug[i]; i++) {
        uint8_t enc = 0;
        if (!re_rd8(sec, at, &enc))
            return false;
        at++;
        if (aug[i] == 'R')
            c->pc_enc = enc;
        else if (aug[i] == 'L') {
            c->lsda_enc = enc;
            c->has_l = true;
        } else if (aug[i] == 'P') {
            if (!skip_ptr(sec, &at, end, enc))
                return false;
        } else {
            return false;
        }
    }
    c->ok = c->pc_enc != 0xffu;
    return c->ok;
}

static bool read_pc(const re_image_t *im, re_span_t sec, uint64_t sec_va, uint64_t *at,
                    uint64_t end, uint8_t enc, uint64_t *out) {
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    uint64_t rel = 0;
    uint64_t field = sec_va + *at;
    uint32_t u = 0;
    if (fmt == 0x01u) {
        if (!re_eh_uleb(sec, at, end, &rel))
            return false;
    } else if (fmt == 0x03u || fmt == 0x0bu) {
        if (!re_eh_u32(sec, at, &u))
            return false;
        rel = (fmt == 0x0bu) ? (uint64_t)(int64_t)(int32_t)u : u;
    } else {
        return false;
    }
    if ((enc & 0x10u) != 0)
        rel += field;
    *out = rel;
    (void)im;
    return true;
}

static re_eh_st_t fde_lsda(const re_image_t *im, re_span_t sec, uint64_t sec_va, uint64_t at,
                           uint64_t end, const cie_t *c, re_arena_t *a, re_vec_t *out) {
    uint64_t pc = 0;
    uint64_t range = 0;
    uint64_t aug = 0;
    uint64_t lsda = 0;
    uint64_t off = 0;
    if (!c->ok || !c->has_l || !read_pc(im, sec, sec_va, &at, end, c->pc_enc, &pc))
        return RE_EH_NO;
    if (!read_pc(im, sec, sec_va, &at, end, (uint8_t)(c->pc_enc & 0x0fu), &range))
        return RE_EH_NO;
    if (!c->has_z || !re_eh_uleb(sec, &at, end, &aug))
        return RE_EH_NO;
    if (!read_pc(im, sec, sec_va, &at, end, c->lsda_enc, &lsda))
        return RE_EH_NO;
    if (range == 0 || lsda == 0 || !re_eh_off(im, lsda, &off))
        return RE_EH_NO;
    return re_eh_lsda(im, pc, pc + range, off, a, out);
}

re_eh_st_t re_eh_elf(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    const re_image_sec_t *s = eh_sec(im);
    re_span_t sec;
    cie_t cie;
    uint64_t at = 0;
    memset(&cie, 0, sizeof(cie));
    if (!s || !re_rd(im->bytes, s->off, s->raw_n, &sec))
        return RE_EH_YES;
    while (at + 4u < sec.n) {
        uint32_t len32 = 0;
        uint64_t len;
        uint64_t body;
        uint32_t id = 0;
        re_eh_st_t st;
        if (!re_rd32(sec, at, &len32))
            return RE_EH_YES;
        at += 4u;
        if (len32 == 0)
            return RE_EH_YES;
        len = len32;
        if (len > sec.n - at)
            return RE_EH_YES;
        body = at;
        if (!re_rd32(sec, at, &id))
            return RE_EH_YES;
        if (id == 0)
            cie_at(sec, at + 4u, at + len, &cie);
        else if (cie.ok && cie.has_l) {
            st = fde_lsda(im, sec, s->va, at + 4u, at + len, &cie, a, out);
            if (st == RE_EH_OOM)
                return st;
        }
        at = body + len;
    }
    return RE_EH_YES;
}
