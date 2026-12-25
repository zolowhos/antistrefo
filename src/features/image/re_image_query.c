// re_image_query.c - address translation and the shared lookup tables.
// Module: feature (C11).
// Owns: VA/offset, sections, imports, exports, symbols, bounds, entries.
// Depends: re_image.h. Reads only records re_image_open already validated.
#include "features/image/re_image.h"

static bool sec_holds(const re_image_sec_t *s, uint64_t va, uint64_t *delta) {
    if (va < s->va || s->virt_n == 0)
        return false;
    *delta = va - s->va;
    return *delta < s->virt_n;
}

void re_image_fill_pe(const re_image_t *im, uint64_t end, re_pe_t *pe) {
    pe->machine = im->machine;
    pe->pe32plus = true;
    pe->image_base = im->base;
    pe->size_of_image = (uint32_t)(end - im->base);
    pe->entry_rva = im->entry_rva;
}

bool re_image_va2off(const re_image_t *im, uint64_t va, uint64_t *off) {
    if (!im || !off)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        uint64_t delta = 0;
        if (!sec_holds(s, va, &delta) || delta >= s->raw_n)
            continue;
        *off = s->off + delta;
        return true;
    }
    return false;
}

bool re_image_off2va(const re_image_t *im, uint64_t off, uint64_t *va) {
    if (!im || !va)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if (s->raw_n == 0 || off < s->off || off - s->off >= s->raw_n)
            continue;
        *va = s->va + (off - s->off);
        return true;
    }
    return false;
}

uint16_t re_image_n_sec(const re_image_t *im) {
    return im ? (uint16_t)RE_VEC_LEN(&im->sections) : 0;
}

const re_image_sec_t *re_image_sec(const re_image_t *im, uint16_t i) {
    if (!im || i >= RE_VEC_LEN(&im->sections))
        return NULL;
    return RE_VEC_PTR(&im->sections, re_image_sec_t, i);
}

bool re_image_exec_range(const re_image_t *im, uint16_t index, uint64_t *va, uint64_t *len) {
    uint16_t seen = 0;
    if (!im || !va || !len)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        uint64_t n = s->raw_n < s->virt_n ? s->raw_n : s->virt_n;
        if ((s->flags & (RE_IMAGE_EXEC | RE_IMAGE_CODE)) == 0 || n == 0)
            continue;
        if (seen++ != index)
            continue;
        *va = s->va;
        *len = n;
        return true;
    }
    return false;
}

bool re_image_sec_bytes(const re_image_t *im, const char *name, re_span_t *out) {
    re_str_t want;
    if (!im || !name || !out)
        return false;
    want = re_str(name);
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if (!re_str_eq(re_str(s->name), want))
            continue;
        return re_rd(im->bytes, s->off, s->raw_n, out);
    }
    return false;
}

const re_image_imp_t *re_image_import_slot(const re_image_t *im, uint64_t slot_va) {
    if (!im)
        return NULL;
    for (size_t i = 0; i < RE_VEC_LEN(&im->imports); i++) {
        const re_image_imp_t *s = RE_VEC_PTR(&im->imports, re_image_imp_t, i);
        if (s->slot == slot_va)
            return s;
    }
    return NULL;
}

const re_image_exp_t *re_image_export_at(const re_image_t *im, uint64_t va) {
    if (!im)
        return NULL;
    for (size_t i = 0; i < RE_VEC_LEN(&im->exports); i++) {
        const re_image_exp_t *e = RE_VEC_PTR(&im->exports, re_image_exp_t, i);
        if (e->va == va)
            return e;
    }
    return NULL;
}

const re_image_sym_t *re_image_symbol_at(const re_image_t *im, uint64_t va) {
    if (!im)
        return NULL;
    for (size_t i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->va == va)
            return s;
    }
    return NULL;
}

static int cmp_bound(const void *pa, const void *pb, void *ctx) {
    const re_image_bound_t *a = (const re_image_bound_t *)pa;
    const re_image_bound_t *b = (const re_image_bound_t *)pb;
    (void)ctx;
    if (a->va != b->va)
        return a->va < b->va ? -1 : 1;
    return a->end < b->end ? -1 : a->end > b->end ? 1 : 0;
}

void re_image_index_bounds(re_image_t *im) {
    uint64_t reach = 0;
    re_vec_sort(&im->bounds, cmp_bound, NULL);
    for (size_t i = 0; i < RE_VEC_LEN(&im->bounds); i++) {
        re_image_bound_t *b = RE_VEC_PTR(&im->bounds, re_image_bound_t, i);
        reach = b->end > reach ? b->end : reach;
        b->reach = reach;
    }
}

// Asked once per instruction walked, so it cannot look at every bound. The search ends at
// the last one that starts at or before va; one that covers it may start earlier, but not
// before the point where nothing seen so far reaches va.
bool re_image_bound_covering(const re_image_t *im, uint64_t va, re_image_bound_t *out) {
    size_t lo = 0;
    size_t hi;
    const re_image_bound_t *best = NULL;
    if (!im || !out)
        return false;
    hi = RE_VEC_LEN(&im->bounds);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (RE_VEC_PTR(&im->bounds, re_image_bound_t, mid)->va <= va)
            lo = mid + 1u;
        else
            hi = mid;
    }
    while (lo-- > 0) {
        const re_image_bound_t *b = RE_VEC_PTR(&im->bounds, re_image_bound_t, lo);
        if (b->reach <= va || (best && b->va != best->va))
            break;
        if (va < b->end)
            best = b;
    }
    if (best)
        *out = *best;
    return best != NULL;
}

uint8_t re_image_n_entry(const re_image_t *im) {
    return im ? im->n_entry : 0;
}

uint64_t re_image_entry(const re_image_t *im, uint8_t i) {
    if (!im || i >= im->n_entry)
        return 0;
    return im->entries[i];
}
