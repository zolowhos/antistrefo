// re_gotype.c - walk typelinks and keep the descriptors that validate.
// Module: feature (C11).
// Owns: kind decode, field layouts, methods, and string, slice, interface shapes.
// Depends: re_gotype.h, re_fatstr, re_str. Offsets that leave the types range stop.
#include "features/golang/type/re_gotype.h"

#include "features/str/re_fatstr.h"

#include "utils/text/re_str.h"

#include <string.h>

static bool decode_name(re_span_t img, uint64_t off, re_str_t *out) {
    uint8_t bits = 0;
    uint32_t n = 0;
    uint64_t p;
    re_span_t s;
    size_t i;
    if (!re_rd8(img, off, &bits))
        return false;
    p = off + 1u;
    if (!re_golay_uvar(img, &p, img.n, &n) || n == 0 || n >= 512u)
        return false;
    if (!re_rd(img, p, n, &s))
        return false;
    for (i = 0; i < s.n; i++) {
        if (s.p[i] < 0x20u || s.p[i] > 0x7eu)
            return false;
    }
    *out = re_strn((const char *)s.p, s.n);
    return true;
}

static bool common_size(uint32_t ptr, uint32_t *n, uint32_t *kind_at, uint32_t *flag_at,
                        uint32_t *str_at) {
    if (ptr == 8) {
        *n = 48;
        *kind_at = 23;
        *flag_at = 20;
        *str_at = 40;
        return true;
    }
    if (ptr == 4) {
        *n = 32;
        *kind_at = 15;
        *flag_at = 12;
        *str_at = 24;
        return true;
    }
    return false;
}

static uint32_t extra_bytes(uint8_t kind, uint32_t ptr) {
    uint8_t k = (uint8_t)(kind & 31u);
    if (k == RE_GO_K_PTR || k == RE_GO_K_SLICE)
        return ptr;
    if (k == RE_GO_K_ARRAY)
        return ptr * 3u;
    if (k == RE_GO_K_CHAN || k == RE_GO_K_MAP)
        return ptr * 2u;
    if (k == RE_GO_K_FUNC)
        return (4u + ptr - 1u) & ~(ptr - 1u);
    if (k == RE_GO_K_INTERFACE || k == RE_GO_K_STRUCT)
        return ptr * 4u;
    return 0;
}

bool re_go_map_opaque(uint32_t go_ver, uint8_t kind) {
    return (kind & 31u) == RE_GO_K_MAP && go_ver >= 24u;
}

static uint32_t find_va(const re_vec_t *types, uint64_t va) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(types); i++) {
        const re_gotype_t *t = RE_VEC_PTR(types, re_gotype_t, i);
        if (t->va == va)
            return (uint32_t)i;
    }
    return RE_GO_TY_NONE;
}

static bool push_field(re_vec_t *fields, re_arena_t *a, re_gotype_t *t, int32_t off,
                       re_str_t name) {
    re_gofield_t f;
    f.offset = off;
    f.type_index = RE_GO_TY_NONE;
    f.name = name;
    f.auth = true;
    if (t->n_fields == 0)
        t->field0 = (uint32_t)RE_VEC_LEN(fields);
    if (!RE_VEC_PUSH(fields, a, f))
        return false;
    t->n_fields++;
    return true;
}

static bool synth(re_gotype_t *t, uint32_t ptr, re_vec_t *fields, re_arena_t *a) {
    uint8_t k = (uint8_t)(t->kind & 31u);
    if (k == RE_GO_K_STRING && t->size == ptr * 2u)
        return push_field(fields, a, t, 0, re_str("ptr")) &&
               push_field(fields, a, t, (int32_t)ptr, re_str("len"));
    if (k == RE_GO_K_SLICE && t->size == ptr * 3u)
        return push_field(fields, a, t, 0, re_str("ptr")) &&
               push_field(fields, a, t, (int32_t)ptr, re_str("len")) &&
               push_field(fields, a, t, (int32_t)(ptr * 2u), re_str("cap"));
    if (k == RE_GO_K_INTERFACE && t->size == ptr * 2u) {
        re_str_t head = t->n_meth ? re_str("itab") : re_str("_type");
        return push_field(fields, a, t, 0, head) &&
               push_field(fields, a, t, (int32_t)ptr, re_str("data"));
    }
    return true;
}

static bool add_type(re_span_t img, const re_go_map_t *map, const re_gomod_t *md, uint64_t va,
                     uint32_t go_ver, re_arena_t *a, re_vec_t *types) {
    uint64_t off = 0;
    uint32_t common = 0;
    uint32_t kind_at = 0;
    uint32_t flag_at = 0;
    uint32_t str_at = 0;
    uint64_t size = 0;
    uint32_t name_off = 0;
    uint8_t kind = 0;
    uint8_t tflag = 0;
    re_gotype_t t;
    if (va < md->types || va >= md->etypes)
        return false;
    if (!re_golay_off(img, map, va, &off) ||
        !common_size(md->ptr, &common, &kind_at, &flag_at, &str_at))
        return false;
    if (!re_golay_u(img, off, md->ptr, &size) || size > 0x100000u)
        return false;
    if (!re_rd8(img, off + kind_at, &kind) || !re_rd8(img, off + flag_at, &tflag))
        return false;
    if ((kind & 31u) == 0 || (kind & 31u) > 26u)
        return false;
    if (!re_rd32(img, off + str_at, &name_off))
        return false;
    memset(&t, 0, sizeof(t));
    t.va = va;
    t.kind = kind;
    t.tflag = tflag;
    t.size = (uint32_t)size;
    t.elem = RE_GO_TY_NONE;
    t.key = RE_GO_TY_NONE;
    t.auth = true;
    t.opaque = re_go_map_opaque(go_ver, kind);
    t.name = re_str("");
    if (name_off != 0 && md->types + name_off < md->etypes) {
        uint64_t noff = 0;
        if (re_golay_off(img, map, md->types + name_off, &noff))
            decode_name(img, noff, &t.name);
    }
    return RE_VEC_PUSH(types, a, t);
}

static bool ptr_at(re_span_t img, const re_go_map_t *map, uint64_t va, uint32_t ptr,
                   uint64_t *out) {
    uint64_t off = 0;
    if (!re_golay_off(img, map, va, &off))
        return false;
    return re_golay_u(img, off, ptr, out);
}

static void read_struct(re_span_t img, const re_go_map_t *map, const re_gomod_t *md, re_gotype_t *t,
                        re_vec_t *types, re_vec_t *fields, re_arena_t *a) {
    uint64_t base = 0;
    uint32_t common = 0;
    uint32_t ka = 0;
    uint32_t fa = 0;
    uint32_t sa = 0;
    uint64_t fptr = 0;
    uint64_t flen = 0;
    uint64_t i;
    if ((t->kind & 31u) != RE_GO_K_STRUCT)
        return;
    if (!re_golay_off(img, map, t->va, &base) || !common_size(md->ptr, &common, &ka, &fa, &sa))
        return;
    if (!re_golay_u(img, base + common + md->ptr, md->ptr, &fptr))
        return;
    if (!re_golay_u(img, base + common + md->ptr * 2u, md->ptr, &flen) || flen > 4096u)
        return;
    for (i = 0; i < flen; i++) {
        uint64_t slot = fptr + i * md->ptr * 3u;
        uint64_t np = 0;
        uint64_t tp = 0;
        uint64_t offv = 0;
        uint64_t noff = 0;
        re_gofield_t f;
        f.name = re_str("");
        f.type_index = RE_GO_TY_NONE;
        f.auth = true;
        f.offset = 0;
        if (!ptr_at(img, map, slot, md->ptr, &np) ||
            !ptr_at(img, map, slot + md->ptr, md->ptr, &tp))
            break;
        if (!ptr_at(img, map, slot + md->ptr * 2u, md->ptr, &offv))
            break;
        if (np && re_golay_off(img, map, np, &noff))
            decode_name(img, noff, &f.name);
        f.offset = (int32_t)offv;
        f.type_index = find_va(types, tp);
        if (t->n_fields == 0)
            t->field0 = (uint32_t)RE_VEC_LEN(fields);
        if (!RE_VEC_PUSH(fields, a, f))
            break;
        t->n_fields++;
    }
}

static void read_methods(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                         re_gotype_t *t, re_vec_t *methods, re_arena_t *a) {
    uint64_t base = 0;
    uint32_t common = 0;
    uint32_t ka = 0;
    uint32_t fa = 0;
    uint32_t sa = 0;
    uint64_t uoff;
    uint32_t moff = 0;
    uint16_t mcount = 0;
    uint32_t i;
    if ((t->tflag & 1u) == 0)
        return;
    if (!re_golay_off(img, map, t->va, &base) || !common_size(md->ptr, &common, &ka, &fa, &sa))
        return;
    uoff = base + common + extra_bytes(t->kind, md->ptr);
    if (!re_rd16(img, uoff + 4u, &mcount) || !re_rd32(img, uoff + 8u, &moff))
        return;
    if (mcount > 4096u)
        return;
    for (i = 0; i < mcount; i++) {
        uint64_t at = uoff + moff + (uint64_t)i * 16u;
        uint32_t name_off = 0;
        uint32_t tfn = 0;
        re_gometh_t m;
        uint64_t noff = 0;
        m.name = re_str("");
        m.va = 0;
        m.type_index = RE_GO_TY_NONE;
        if (!re_rd32(img, at, &name_off) || !re_rd32(img, at + 12u, &tfn))
            break;
        if (name_off && md->types + name_off < md->etypes &&
            re_golay_off(img, map, md->types + name_off, &noff))
            decode_name(img, noff, &m.name);
        if (m.name.n == 0)
            break;
        if ((uint64_t)tfn < md->etext - md->text)
            m.va = md->text + tfn;
        if (t->n_meth == 0)
            t->meth0 = (uint32_t)RE_VEC_LEN(methods);
        if (!RE_VEC_PUSH(methods, a, m))
            break;
        t->n_meth++;
    }
}

static void read_imethods(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                          re_gotype_t *t, re_vec_t *methods, re_arena_t *a) {
    uint64_t base = 0;
    uint32_t common = 0;
    uint32_t ka = 0;
    uint32_t fa = 0;
    uint32_t sa = 0;
    uint64_t mp = 0;
    uint64_t n = 0;
    uint64_t i;
    if ((t->kind & 31u) != RE_GO_K_INTERFACE)
        return;
    if (!re_golay_off(img, map, t->va, &base) || !common_size(md->ptr, &common, &ka, &fa, &sa))
        return;
    if (!re_golay_u(img, base + common + md->ptr, md->ptr, &mp))
        return;
    if (!re_golay_u(img, base + common + md->ptr * 2u, md->ptr, &n) || n > 4096u)
        return;
    for (i = 0; i < n; i++) {
        uint32_t name_off = 0;
        re_gometh_t m;
        uint64_t noff = 0;
        uint64_t slot = 0;
        m.name = re_str("");
        m.va = 0;
        m.type_index = RE_GO_TY_NONE;
        if (!re_golay_off(img, map, mp + i * 8u, &slot) || !re_rd32(img, slot, &name_off))
            break;
        if (name_off && re_golay_off(img, map, md->types + name_off, &noff))
            decode_name(img, noff, &m.name);
        if (m.name.n == 0)
            break;
        if (t->n_meth == 0)
            t->meth0 = (uint32_t)RE_VEC_LEN(methods);
        if (!RE_VEC_PUSH(methods, a, m))
            break;
        t->n_meth++;
    }
}

static void read_map_keys(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                          re_gotype_t *t, const re_vec_t *types) {
    uint64_t base = 0;
    uint32_t common = 0;
    uint32_t ka = 0;
    uint32_t fa = 0;
    uint32_t sa = 0;
    uint64_t key = 0;
    uint64_t elem = 0;
    if ((t->kind & 31u) != RE_GO_K_MAP || t->opaque)
        return;
    if (!re_golay_off(img, map, t->va, &base) || !common_size(md->ptr, &common, &ka, &fa, &sa))
        return;
    if (!re_golay_u(img, base + common, md->ptr, &key))
        return;
    if (!re_golay_u(img, base + common + md->ptr, md->ptr, &elem))
        return;
    t->key = find_va(types, key);
    t->elem = find_va(types, elem);
}

bool re_gotype_load(re_span_t img, const re_go_map_t *map, const re_gomod_t *md, uint32_t go_ver,
                    re_arena_t *a, re_vec_t *types, re_vec_t *fields, re_vec_t *methods) {
    uint64_t link_off = 0;
    uint64_t i;
    if (!md || !md->ok || !types || !fields || !methods)
        return false;
    if (md->typelinks_n == 0)
        return true;
    if (!re_golay_off(img, map, md->typelinks, &link_off))
        return false;
    for (i = 0; i < md->typelinks_n; i++) {
        uint32_t rel = 0;
        if (!re_rd32(img, link_off + i * 4u, &rel))
            return false;
        if (md->etypes > md->types && rel >= md->etypes - md->types)
            continue;
        add_type(img, map, md, md->types + rel, go_ver, a, types);
    }
    for (i = 0; i < RE_VEC_LEN(types); i++) {
        re_gotype_t *t = RE_VEC_PTR(types, re_gotype_t, i);
        read_imethods(img, map, md, t, methods, a);
        read_struct(img, map, md, t, types, fields, a);
        read_methods(img, map, md, t, methods, a);
        read_map_keys(img, map, md, t, types);
        if (!synth(t, md->ptr, fields, a))
            return false;
    }
    return true;
}

bool re_go_string(re_span_t img, const re_go_map_t *map, uint64_t header_va, uint32_t ptr,
                  re_span_t *out) {
    uint64_t hoff = 0;
    uint64_t p = 0;
    uint64_t n = 0;
    uint64_t poff = 0;
    if (!out || (ptr != 4u && ptr != 8u))
        return false;
    *out = re_span_none();
    if (!re_golay_off(img, map, header_va, &hoff))
        return false;
    if (!re_golay_u(img, hoff, ptr, &p) || !re_golay_u(img, hoff + ptr, ptr, &n))
        return false;
    if (n > 0x100000u)
        return false;
    if (n == 0)
        return true;
    if (!re_golay_off(img, map, p, &poff))
        return false;
    return re_fatstr(img, poff, 0, (size_t)n, out);
}
