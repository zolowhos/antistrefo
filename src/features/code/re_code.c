// re_code.c - address translation and the covered bitmap for one image.
// Module: feature (C11).
// Owns: section selection, virtual address to span, and coverage bookkeeping.
// Depends: re_code.h only. Every access is bounds checked against the image.
#include "features/code/re_code.h"

#include <string.h>

static bool init_bits(re_code_t *c) {
    size_t words = (size_t)((c->n_code + 63u) / 64u);
    if (words == 0)
        return false;
    c->bits = (uint64_t *)re_arena_calloc(c->arena, words, sizeof(uint64_t));
    if (!c->bits)
        return false;
    c->n_words = words;
    return true;
}

static void blank(re_code_t *c, re_span_t img, const re_disasm_t *dis, re_arena_t *a) {
    memset(c, 0, sizeof(*c));
    c->img = img;
    c->dis = dis;
    c->arena = a;
    c->lim = re_limits_entry();
}

static uint64_t code_bytes(const re_image_t *im) {
    uint64_t total = 0;
    uint16_t i = 0;
    uint64_t va = 0;
    uint64_t n = 0;
    if (!im)
        return 0;
    while (re_image_exec_range(im, i, &va, &n)) {
        total += n;
        i++;
    }
    return total;
}

bool re_code_from_image(re_code_t *c, re_span_t img, const re_image_t *image,
                        const re_disasm_t *dis, re_arena_t *a) {
    blank(c, img, dis, a);
    c->image = image;
    c->base = image ? image->base : 0;
    if (!image || image->kind == RE_IMAGE_NONE || !dis)
        return false;
    c->n_code = code_bytes(image);
    return init_bits(c);
}

bool re_code_init(re_code_t *c, re_span_t img, const re_pe_t *pe, const re_disasm_t *dis,
                  re_arena_t *a) {
    re_image_t *im;
    if (!c || !a)
        return false;
    im = (re_image_t *)re_arena_calloc(a, 1, sizeof(*im));
    if (!im || !pe || !re_image_bind_pe(im, img, pe, a)) {
        blank(c, img, dis, a);
        return false;
    }
    return re_code_from_image(c, img, im, dis, a);
}

static bool find(const re_code_t *c, uint64_t va, uint64_t *start, uint64_t *len) {
    uint16_t i = 0;
    uint64_t s = 0;
    uint64_t n = 0;
    if (!c || !c->image)
        return false;
    while (re_image_exec_range(c->image, i, &s, &n)) {
        if (va >= s && va - s < n) {
            *start = s;
            *len = n;
            return true;
        }
        i++;
    }
    return false;
}

bool re_code_in_code(const re_code_t *c, uint64_t va) {
    uint64_t start = 0;
    uint64_t len = 0;
    return find(c, va, &start, &len);
}

void re_code_window(const re_code_t *c, uint64_t *lo, uint64_t *hi) {
    uint64_t min = 0;
    uint64_t max = 0;
    bool any = false;
    uint16_t i = 0;
    uint64_t s = 0;
    uint64_t n = 0;
    if (!c || !c->image) {
        *lo = 0;
        *hi = 0;
        return;
    }
    while (re_image_exec_range(c->image, i, &s, &n)) {
        if (!any || s < min)
            min = s;
        if (!any || s + n > max)
            max = s + n;
        any = true;
        i++;
    }
    *lo = any ? min : 0;
    *hi = any ? max : 0;
}

bool re_code_at(const re_code_t *c, uint64_t va, re_span_t *bytes) {
    uint64_t start = 0;
    uint64_t len = 0;
    uint64_t off = 0;
    uint64_t left;
    re_span_t v;
    if (!find(c, va, &start, &len) || !re_image_va2off(c->image, va, &off))
        return false;
    left = (start + len) - va;
    v = re_span_sub(c->img, off, left);
    if (!re_span_valid(v))
        return false;
    *bytes = v;
    return true;
}

bool re_code_insn(const re_code_t *c, uint64_t va, re_insn_t *out) {
    re_span_t b;
    if (!re_code_at(c, va, &b))
        return false;
    if (b.n > RE_MAX_INSN_LEN)
        b = re_span_sub(b, 0, RE_MAX_INSN_LEN);
    return c->dis->decode(c->dis->ctx, va, b, out);
}

bool re_code_index(const re_code_t *c, uint64_t va, uint64_t *idx) {
    uint64_t acc = 0;
    uint16_t i = 0;
    uint64_t s = 0;
    uint64_t n = 0;
    if (!c || !c->image)
        return false;
    while (re_image_exec_range(c->image, i, &s, &n)) {
        if (va >= s && va - s < n) {
            *idx = acc + (va - s);
            return true;
        }
        acc += n;
        i++;
    }
    return false;
}

static bool in_bits(const re_code_t *c, uint64_t idx) {
    return (c->bits[idx >> 6] >> (idx & 63u)) & 1u;
}

bool re_code_mark(re_code_t *c, uint64_t va, size_t n) {
    uint64_t idx;
    if (!re_code_index(c, va, &idx) || idx + (uint64_t)n > c->n_code)
        return false;
    for (size_t k = 0; k < n; k++) {
        uint64_t b = idx + (uint64_t)k;
        c->bits[b >> 6] |= (uint64_t)1 << (b & 63u);
    }
    return true;
}

bool re_code_covered(const re_code_t *c, uint64_t va, size_t n) {
    uint64_t idx;
    if (!re_code_index(c, va, &idx) || idx + (uint64_t)n > c->n_code)
        return false;
    for (size_t k = 0; k < n; k++) {
        if (!in_bits(c, idx + (uint64_t)k))
            return false;
    }
    return n > 0;
}

bool re_code_overlaps(const re_code_t *c, uint64_t va, size_t n) {
    uint64_t idx;
    if (!re_code_index(c, va, &idx) || idx + (uint64_t)n > c->n_code)
        return false;
    for (size_t k = 0; k < n; k++) {
        if (in_bits(c, idx + (uint64_t)k))
            return true;
    }
    return false;
}

bool re_code_offset(const re_code_t *c, uint64_t va, uint64_t *off) {
    if (!c || !c->image || !off)
        return false;
    return re_image_va2off(c->image, va, off);
}

bool re_code_range(const re_code_t *c, uint16_t index, uint64_t *va, uint64_t *len) {
    if (!c || !c->image)
        return false;
    return re_image_exec_range(c->image, index, va, len);
}

bool re_code_hostile(const re_code_t *c, uint64_t va) {
    uint64_t idx;
    if (!c->hostile || !re_code_index(c, va, &idx))
        return false;
    idx /= RE_CODE_PAGE;
    return idx < c->n_pages && c->hostile[idx] != 0;
}

void re_code_set_start(re_code_t *c, uint64_t va) {
    uint64_t idx;
    if (c->starts && re_code_index(c, va, &idx) && idx < c->n_code)
        c->starts[idx >> 6] |= (uint64_t)1 << (idx & 63u);
}

bool re_code_is_start(const re_code_t *c, uint64_t va) {
    uint64_t idx;
    if (!c->starts || !re_code_index(c, va, &idx) || idx >= c->n_code)
        return false;
    return (c->starts[idx >> 6] >> (idx & 63u)) & 1u;
}
