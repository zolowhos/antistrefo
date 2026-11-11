// re_cxx.c - read an Itanium vtable only where the typeinfo and the slot agree.
// Module: feature (C11).
// Owns: the walk, the symbol lookup, and the obj->method lines.
// Depends: re_cxx.h, re_demangle, re_rd. No name is invented for a bare slot.
#include "features/cxx/re_cxx.h"

#include "features/lib/re_demangle.h"

#include <string.h>

static bool rdq(const re_image_t *im, uint64_t va, uint64_t *v) {
    uint64_t off = 0;
    if (!re_image_va2off(im, va, &off))
        return false;
    return re_rd64(im->bytes, off, v);
}

static bool exec_va(const re_image_t *im, uint64_t va) {
    uint16_t i;
    for (i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        if (!s || (s->flags & RE_IMAGE_EXEC) == 0)
            continue;
        if (va >= s->va && va < s->va + s->virt_n)
            return true;
    }
    return false;
}

static bool ident_at(const re_image_t *im, uint64_t va, re_arena_t *a, re_str_t *out) {
    uint64_t off = 0;
    uint32_t len = 0;
    uint32_t i = 0;
    char buf[64];
    uint8_t b = 0;
    if (out)
        memset(out, 0, sizeof(*out));
    if (!re_image_va2off(im, va, &off) || !re_rd8(im->bytes, off, &b))
        return false;
    if (b < '1' || b > '9')
        return false;
    while (i < 4 && re_rd8(im->bytes, off + i, &b) && b >= '0' && b <= '9') {
        len = len * 10u + (uint32_t)(b - '0');
        i++;
        if (len > sizeof(buf))
            return false;
    }
    if (len == 0 || i == 0)
        return false;
    for (uint32_t k = 0; k < len; k++) {
        if (!re_rd8(im->bytes, off + i + k, &b))
            return false;
        if (!((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
              b == '_'))
            return false;
        buf[k] = (char)b;
    }
    if (!re_rd8(im->bytes, off + i + len, &b) || b != 0)
        return false;
    if (!out)
        return true;
    out->p = re_arena_strndup(a, buf, len);
    out->n = out->p ? len : 0;
    return out->p != NULL;
}

static bool typeinfo_ok(const re_image_t *im, re_arena_t *a, uint64_t va, re_str_t *name) {
    uint64_t vptr = 0;
    uint64_t np = 0;
    uint64_t dummy = 0;
    if (!rdq(im, va, &vptr) || !rdq(im, va + 8u, &np))
        return false;
    if (!re_image_va2off(im, vptr, &dummy) || !re_image_va2off(im, np, &dummy))
        return false;
    return ident_at(im, np, a, name);
}

static uint32_t base_count(const re_image_t *im, re_arena_t *a, uint64_t ti) {
    uint64_t b = 0;
    if (!rdq(im, ti + 16u, &b))
        return 0;
    return typeinfo_ok(im, a, b, NULL) ? 1u : 0u;
}

static re_str_t demangle_va(const re_image_t *im, re_arena_t *a, uint64_t va) {
    re_str_t out;
    size_t i;
    memset(&out, 0, sizeof(out));
    if (va == 0)
        return out;
    for (i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->va != va || !s->name.p || s->name.n < 2u)
            continue;
        if (s->name.p[0] != '_' || s->name.p[1] != 'Z')
            continue;
        if (re_demangle(a, s->name.p, s->name.n, &out))
            return out;
        memset(&out, 0, sizeof(out));
    }
    return out;
}

static uint64_t cover_va(const re_image_t *im, uint64_t site) {
    const re_image_sym_t *best = NULL;
    size_t i;
    if (site == 0)
        return 0;
    for (i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->kind != 1u || s->va > site)
            continue;
        if (!best || s->va > best->va)
            best = s;
    }
    return best ? best->va : 0;
}

static bool rip_lea(const re_image_t *im, uint64_t va, uint64_t *target) {
    uint64_t off = 0;
    uint8_t p0 = 0, p1 = 0, p2 = 0;
    uint32_t rel = 0;
    if (!re_image_va2off(im, va, &off))
        return false;
    if (!re_rd8(im->bytes, off, &p0) || p0 != 0x48u)
        return false;
    if (!re_rd8(im->bytes, off + 1u, &p1) || p1 != 0x8du)
        return false;
    if (!re_rd8(im->bytes, off + 2u, &p2) || (p2 & 0xC7u) != 0x05u)
        return false;
    if (!re_rd32(im->bytes, off + 3u, &rel))
        return false;
    *target = va + 7u + (uint64_t)(int64_t)(int32_t)rel;
    return true;
}

static uint64_t find_store(const re_image_t *im, uint64_t want) {
    uint16_t si;
    for (si = 0; si < re_image_n_sec(im); si++) {
        const re_image_sec_t *s = re_image_sec(im, si);
        uint64_t i;
        if (!s || (s->flags & RE_IMAGE_EXEC) == 0 || s->raw_n < 7u)
            continue;
        for (i = 0; i + 7u <= s->raw_n; i++) {
            uint64_t target = 0;
            if (!rip_lea(im, s->va + i, &target))
                continue;
            if (target == want)
                return s->va + i;
        }
    }
    return 0;
}

static bool push_fn(const re_image_t *im, re_arena_t *a, re_vec_t *out, uint64_t vt,
                    uint64_t target, uint32_t index, uint32_t bases, re_str_t cls, uint64_t store) {
    re_cxx_slot_t s;
    memset(&s, 0, sizeof(s));
    s.vt = vt;
    s.target = target;
    s.store = store;
    s.index = index;
    s.n_base = bases;
    s.cls = cls;
    s.method = demangle_va(im, a, target);
    s.ctor = demangle_va(im, a, cover_va(im, store));
    return RE_VEC_PUSH(out, a, s);
}

static bool one_vt(const re_image_t *im, re_arena_t *a, re_vec_t *out, uint64_t va) {
    uint64_t top = 0, ti = 0, fn = 0, store = 0;
    re_str_t cls;
    uint32_t bases;
    uint32_t i;
    memset(&cls, 0, sizeof(cls));
    if (!rdq(im, va, &top) || top != 0)
        return true;
    if (!rdq(im, va + 8u, &ti) || !rdq(im, va + 16u, &fn))
        return true;
    if (!typeinfo_ok(im, a, ti, &cls) || !exec_va(im, fn))
        return true;
    bases = base_count(im, a, ti);
    store = find_store(im, va + 16u);
    for (i = 0; i < 32u; i++) {
        uint64_t target = 0;
        if (!rdq(im, va + 16u + (uint64_t)i * 8u, &target) || !exec_va(im, target))
            break;
        if (!push_fn(im, a, out, va + 16u, target, i, bases, cls, store))
            return false;
    }
    return true;
}

static bool scan_data(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    uint16_t si;
    for (si = 0; si < re_image_n_sec(im); si++) {
        const re_image_sec_t *s = re_image_sec(im, si);
        uint64_t va;
        if (!s || (s->flags & RE_IMAGE_EXEC) != 0 || s->raw_n < 24u)
            continue;
        for (va = s->va; va + 24u <= s->va + s->raw_n; va += 8u) {
            if (!one_vt(im, a, out, va))
                return false;
        }
    }
    return true;
}

bool re_cxx_collect(const re_image_t *im, re_arena_t *a, re_vec_t *slots) {
    if (!slots)
        return false;
    re_vec_init(slots, sizeof(re_cxx_slot_t));
    if (!im || !a)
        return true;
    return scan_data(im, a, slots);
}

bool re_cxx_print(const re_image_t *im, re_arena_t *a, re_strbuf_t *out) {
    re_vec_t slots;
    size_t i;
    if (!out || !a)
        return false;
    re_strbuf_init(out, a);
    if (!re_cxx_collect(im, a, &slots))
        return false;
    for (i = 0; i < RE_VEC_LEN(&slots); i++) {
        const re_cxx_slot_t *s = RE_VEC_PTR(&slots, re_cxx_slot_t, i);
        if (!s->method.p || s->method.n == 0)
            continue;
        if (!re_strbuf_puts(out, "obj->") || !re_strbuf_append(out, s->method.p, s->method.n))
            return false;
        if (!re_strbuf_putc(out, '\n'))
            return false;
    }
    return true;
}

static bool have_off(const re_vec_t *offs, uint32_t d) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(offs); i++) {
        if (RE_VEC_AT(offs, uint32_t, i) == d)
            return true;
    }
    return false;
}

bool re_cxx_fields(const re_image_t *im, uint64_t va, re_arena_t *a, re_vec_t *offs) {
    uint64_t off = 0;
    uint32_t i;
    if (!offs)
        return false;
    re_vec_init(offs, sizeof(uint32_t));
    if (!im || !a || !re_image_va2off(im, va, &off))
        return true;
    for (i = 0; i < 80u; i++) {
        uint8_t b = 0, modrm = 0, disp = 0;
        uint32_t d;
        if (!re_rd8(im->bytes, off + i, &b) || b == 0xC3u)
            break;
        if (b >= 0x40u && b <= 0x4Fu)
            continue;
        if (b != 0x8Bu || !re_rd8(im->bytes, off + i + 1u, &modrm))
            continue;
        if ((modrm >> 6) != 1u || (modrm & 7u) == 4u || (modrm & 7u) == 5u)
            continue;
        if (!re_rd8(im->bytes, off + i + 2u, &disp))
            break;
        d = disp;
        if (!have_off(offs, d) && !RE_VEC_PUSH(offs, a, d))
            return false;
        i += 2u;
    }
    return true;
}
