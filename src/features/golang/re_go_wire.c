// re_go_wire.c - glue from a Go module onto image, types, and the AST tags.
// Module: feature (C11).
// Owns: the callbacks and the intern. It does not extend those headers.
// Depends: re_go_wire.h, re_hl, re_gopat. show_checks stays with the caller.
#include "features/golang/re_go_wire.h"

#include "features/golang/abi/re_gopat.h"
#include "features/hl/re_hl.h"
#include "features/str/re_fatstr.h"

#include <string.h>

// Missing, left for plan 1:
//   re_tc_add, and a Go kind on re_tc_fact_t. re_goinfo_t.toolchain is the
//   string that detector struct should gain. re_tc_scan only fills its own list.
//   re_ty_field_t has no owning type id. Grouped fields stay on re_gotype_t.
//   re_ty_t.size is uint16_t, so a Go type bigger than that is not interned.
//   re_hl_print does not emit RE_HL_RET_MULTI, RE_HL_SET_MULTI, or RE_HL_GO.
//   re_hl.h comments RE_HL_GO as a goto. newproc still lowers through that
//   value, and re_go_emit writes the "go f()" text.

static bool wire_va2off(const void *ctx, uint64_t va, uint64_t *off) {
    return re_image_va2off((const re_image_t *)ctx, va, off);
}

static bool wire_off2va(const void *ctx, uint64_t off, uint64_t *va) {
    return re_image_off2va((const re_image_t *)ctx, off, va);
}

bool re_go_wire_open(const re_image_t *im, uint64_t text_lo, uint64_t text_hi, uint64_t entry_va,
                     re_arena_t *a, re_go_t *out) {
    re_go_map_t map;
    if (!im || im->kind == RE_IMAGE_NONE)
        return false;
    memset(&map, 0, sizeof(map));
    map.va2off = wire_va2off;
    map.off2va = wire_off2va;
    map.ctx = im;
    map.base = im->base;
    return re_go_open(im->bytes, text_lo, text_hi, entry_va, &map, a, out);
}

static re_ty_kind_t ty_kind(uint8_t kind) {
    uint8_t k = (uint8_t)(kind & 31u);
    if (k == RE_GO_K_STRING || k == RE_GO_K_SLICE || k == RE_GO_K_INTERFACE || k == RE_GO_K_STRUCT)
        return RE_TY_STRUCT;
    if (k == RE_GO_K_PTR || k == RE_GO_K_MAP)
        return RE_TY_PTR;
    if (k == RE_GO_K_ARRAY)
        return RE_TY_ARRAY;
    if (k == RE_GO_K_FUNC)
        return RE_TY_FUNC;
    if (k >= 13u && k <= 16u)
        return RE_TY_FLOAT;
    return RE_TY_INT;
}

bool re_go_wire_types(const re_go_t *g, re_tys_t *tys, re_arena_t *a) {
    size_t i;
    if (!g || !tys || !a)
        return false;
    for (i = 0; i < RE_VEC_LEN(&g->types); i++) {
        const re_gotype_t *t = RE_VEC_PTR(&g->types, re_gotype_t, i);
        if (t->size > 0xffffu)
            continue;
        re_ty_intern(tys, ty_kind(t->kind), (uint16_t)t->size, 0, t->auth, a);
    }
    for (i = 0; i < RE_VEC_LEN(&g->fields); i++) {
        const re_gofield_t *f = RE_VEC_PTR(&g->fields, re_gofield_t, i);
        char name[16];
        size_t n = f->name.n < 15u ? f->name.n : 15u;
        size_t k;
        for (k = 0; k < n; k++)
            name[k] = f->name.p[k];
        name[n] = 0;
        if (!re_ty_field(tys, f->offset, 0, f->auth, name, a))
            return false;
    }
    return true;
}

bool re_go_wire_str(const re_image_t *im, uint64_t va, size_t n, re_span_t *out) {
    uint64_t off = 0;
    if (!im || !out)
        return false;
    if (n == 0) {
        *out = re_span_none();
        return true;
    }
    if (!re_image_va2off(im, va, &off))
        return false;
    return re_fatstr(im->bytes, off, 0, n, out);
}

uint8_t re_go_wire_tag(uint8_t pat) {
    if (pat == RE_GO_PAT_GO)
        return (uint8_t)RE_HL_GO;
    if (pat == RE_GO_TAG_SET_MULTI)
        return (uint8_t)RE_HL_SET_MULTI;
    if (pat == RE_GO_TAG_RET_MULTI)
        return (uint8_t)RE_HL_RET_MULTI;
    return 0;
}

uint8_t re_go_wire_multi(bool store) {
    return store ? (uint8_t)RE_HL_SET_MULTI : (uint8_t)RE_HL_RET_MULTI;
}
