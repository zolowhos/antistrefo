// re_rows.c - writes the rows of the view's lists.
// Module: cli (C11).
// Owns: re_rows.h.
// Depends: re_rows.h, re_itext, re_image. No screen, no input, no state.
#include "cli/screen/view/re_rows.h"

#include "utils/mem/re_buf.h"
#include "utils/text/re_hex.h"
#include "utils/tui/re_tui.h"
#include "cli/screen/nav/re_itext.h"

#define ROW 16u

static void put_addr(re_rb_t *rb, uint64_t va, uint8_t kind) {
    size_t at = rb->b.len;
    re_rb_putf(rb, "%016llX", (unsigned long long)va);
    re_rb_mark(rb, at, (uint8_t)RE_ST_LABEL, kind, va);
}

bool re_rows_xrefs_known(const re_analysis_t *an) {
    const re_pass_stat_t *st = re_analysis_pass(an, RE_PASS_XREFS);
    return st && st->ran;
}

// A 64-bit value above 4 GB that lands in the image is a pointer. A smaller one is as
// likely to be a count or two packed fields, so it is left as bytes.
static bool pointer_at(const re_analysis_t *an, uint64_t off, uint64_t *v) {
    return re_rd64(an->image.bytes, off, v) && *v > 0xFFFFFFFFull &&
           re_target_of(an, *v).kind != (uint8_t)RE_TGT_NONE;
}

static void put_bytes(re_rb_t *rb, const re_analysis_t *an, uint64_t va, size_t n, uint64_t mark) {
    for (size_t i = 0; i < ROW; i++) {
        uint64_t off = 0, ptr = 0;
        uint8_t v = 0;
        bool have =
            i < n && re_image_va2off(&an->image, va + i, &off) && re_rd8(an->image.bytes, off, &v);
        if (i)
            re_rb_puts(rb, " ");
        if (have && i % 8u == 0 && i + 8u <= n && pointer_at(an, off, &ptr)) {
            char t[24];
            size_t k = 0;
            for (size_t b = 0; b < 8u; b++) {
                (void)re_rd8(an->image.bytes, off + b, &v);
                if (b)
                    t[k++] = ' ';
                t[k++] = re_hex_nibble((uint8_t)(v >> 4));
                t[k++] = re_hex_nibble(v);
            }
            re_rb_span(rb, t, k, re_target_style(re_target_of(an, ptr).kind), (uint8_t)RE_LK_ADDR,
                       ptr);
            i += 7u;
            continue;
        }
        if (have && va + i == mark) {
            char t[2] = {re_hex_nibble((uint8_t)(v >> 4)), re_hex_nibble(v)};
            re_rb_span(rb, t, 2, (uint8_t)RE_ST_ACCENT, (uint8_t)RE_LK_NONE, 0);
        } else if (have) {
            re_rb_putf(rb, "%02x", v);
        } else {
            re_rb_puts(rb, i < n ? "??" : "  ");
        }
    }
}

re_rline_t re_rows_hex(re_rb_t *rb, const re_analysis_t *an, uint64_t va, uint64_t end,
                       uint64_t mark) {
    size_t n = end - va < ROW ? (size_t)(end - va) : ROW;
    put_addr(rb, va, (uint8_t)RE_LK_NONE);
    re_rb_puts(rb, "  ");
    put_bytes(rb, an, va, n, mark);
    re_rb_puts(rb, "  ");
    for (size_t i = 0; i < n; i++) {
        uint64_t off = 0;
        uint8_t v = 0;
        bool have = re_image_va2off(&an->image, va + i, &off) && re_rd8(an->image.bytes, off, &v);
        char c = have && v >= 0x20 && v < 0x7f ? (char)v : '.';
        re_rb_put(rb, &c, 1);
    }
    return re_rb_end(rb, (uint8_t)RE_ST_NONE, va);
}

re_rline_t re_rows_import(re_rb_t *rb, const re_analysis_t *an, size_t i) {
    const re_image_imp_t *m = RE_VEC_PTR(&an->image.imports, re_image_imp_t, i);
    re_rb_put(rb, m->dll.p, m->dll.n);
    re_rb_puts(rb, "!");
    if (m->name.n)
        re_rb_put(rb, m->name.p, m->name.n);
    else
        re_rb_putf(rb, "#%u", (unsigned)m->ordinal);
    re_rb_mark(rb, 0, re_target_style((uint8_t)RE_TGT_IMPORT),
               (uint8_t)(m->slot ? RE_LK_XREFS : RE_LK_NONE), m->slot);
    if (m->slot && re_rows_xrefs_known(an)) {
        size_t n = re_xref_to_count(&an->xs, m->slot);
        re_rb_putf(rb, "  %zu ref%s", n, n == 1 ? "" : "s");
    }
    return re_rb_end(rb, (uint8_t)RE_ST_LABEL, m->slot);
}

re_rline_t re_rows_export(re_rb_t *rb, const re_analysis_t *an, size_t i) {
    const re_image_exp_t *x = RE_VEC_PTR(&an->image.exports, re_image_exp_t, i);
    uint32_t rva = (uint32_t)(x->va - an->image.base);
    re_str_t fwd = {NULL, 0};
    uint8_t kind = re_target_of(an, x->va).kind;
    bool go;
    if (an->has_pe)
        fwd = re_pe_export_forwarder(&an->pe, rva);
    go = !fwd.n && kind != (uint8_t)RE_TGT_NONE;
    re_rb_putf(rb, "%08X  ", rva);
    size_t at = rb->b.len;
    if (x->name.n)
        re_rb_put(rb, x->name.p, x->name.n);
    else
        re_rb_putf(rb, "#%u", (unsigned)x->ordinal);
    re_rb_mark(rb, at, go ? re_target_style(kind) : (uint8_t)RE_ST_NONE,
               (uint8_t)(go ? RE_LK_ADDR : RE_LK_NONE), x->va);
    if (fwd.n) {
        re_rb_puts(rb, "  forwarder ");
        re_rb_put(rb, fwd.p, fwd.n);
    } else if (kind == (uint8_t)RE_TGT_FUNC || kind == (uint8_t)RE_TGT_CODE) {
        re_rb_puts(rb, "  code");
    } else {
        re_rb_puts(rb, "  ");
        re_rb_puts(rb, an->has_pe ? re_pe_region_kind(re_pe_section_at_rva(&an->pe, rva)) : "data");
    }
    return re_rb_end(rb, (uint8_t)RE_ST_LABEL, go ? x->va : 0);
}

static const char *xref_word(uint8_t kind) {
    switch (kind) {
        case RE_XR_CALL:
            return "call";
        case RE_XR_JUMP:
            return "jump";
        case RE_XR_COND:
            return "branch";
        default:
            return "data";
    }
}

// Where code is, as the function it is in and how far into it.
static void put_place(re_rb_t *rb, const re_analysis_t *an, uint64_t va) {
    char name[RE_TARGET_NAME];
    long f = re_target_func(&an->scan, va);
    size_t from = rb->b.len;
    if (f < 0) {
        re_rb_putf(rb, "%llX", (unsigned long long)va);
    } else {
        uint64_t at = re_func_at(&an->scan, (size_t)f)->va;
        re_target_name(an, at, name);
        re_rb_puts(rb, name);
        if (va != at)
            re_rb_putf(rb, "+%llX", (unsigned long long)(va - at));
    }
    re_rb_mark(rb, from, re_target_style((uint8_t)RE_TGT_FUNC), (uint8_t)RE_LK_ADDR, va);
}

re_rline_t re_rows_xref(re_rb_t *rb, const re_analysis_t *an, uint64_t to, size_t i) {
    const re_xref_t *r = re_xref_to_at(&an->xs, to, i);
    re_insn_t in;
    if (!r)
        return re_rb_end(rb, (uint8_t)RE_ST_NONE, 0);
    put_place(rb, an, r->from);
    while (rb->b.len < 28u)
        re_rb_puts(rb, " ");
    re_rb_putf(rb, "  %-6s  ", xref_word(r->kind));
    if (an->code.dis && re_code_insn(&an->code, r->from, &in))
        re_itext_put(rb, an, &in, rb->a);
    return re_rb_end(rb, (uint8_t)RE_ST_NONE, r->from);
}

re_rline_t re_rows_string(re_rb_t *rb, const re_analysis_t *an, size_t i) {
    const re_str_hit_t *h = RE_VEC_PTR(&an->strs.hits, re_str_hit_t, i);
    uint64_t va = 0;
    bool in = re_image_off2va(&an->image, h->off, &va) &&
              re_target_of(an, va).kind != (uint8_t)RE_TGT_NONE;
    if (in)
        put_addr(rb, va, (uint8_t)RE_LK_ADDR);
    else
        re_rb_putf(rb, "file+%-11llX", (unsigned long long)h->off);
    re_rb_puts(rb, h->wide ? "  L " : "    ");
    re_rb_span(rb, h->text.p, h->text.n, (uint8_t)RE_ST_STR,
               (uint8_t)(in && re_rows_xrefs_known(an) ? RE_LK_XREFS : RE_LK_NONE), va);
    return re_rb_end(rb, (uint8_t)RE_ST_LABEL, in ? va : 0);
}

bool re_rows_classes(const re_vset_t *vs, re_arena_t *a, re_vec_t *out) {
    re_vec_init(out, sizeof(re_class_row_t));
    for (size_t i = 0; i < RE_VEC_LEN(&vs->vtables); i++) {
        const re_vtable_t *v = RE_VEC_PTR(&vs->vtables, re_vtable_t, i);
        for (uint32_t k = 0; k < 1u + v->n_bases + v->n_entries; k++) {
            re_class_row_t r = {(uint32_t)i, 0, 0};
            if (k)
                r.kind = k <= v->n_bases ? 1u : 2u;
            if (k)
                r.k = k <= v->n_bases ? k - 1u : k - 1u - v->n_bases;
            if (!RE_VEC_PUSH(out, a, r))
                return false;
        }
    }
    return true;
}

re_rline_t re_rows_class(re_rb_t *rb, const re_analysis_t *an, const re_vset_t *vs,
                         const re_class_row_t *r) {
    const re_vtable_t *v = RE_VEC_PTR(&vs->vtables, re_vtable_t, r->table);
    uint64_t at = an->image.base + v->rva;
    uint32_t rva = 0;
    if (r->kind == 0) {
        if (v->name.n)
            re_rb_span(rb, v->name.p, v->name.n, (uint8_t)RE_ST_HEAD, (uint8_t)RE_LK_NONE, 0);
        else
            re_rb_puts(rb, "(unnamed)");
        re_rb_puts(rb, "  ");
        put_addr(rb, at, (uint8_t)RE_LK_ADDR);
        re_rb_putf(rb, "  %u slot%s", (unsigned)v->n_entries, v->n_entries == 1 ? "" : "s");
        return re_rb_end(rb, (uint8_t)RE_ST_LABEL, at);
    }
    if (r->kind == 1) {
        const re_base_t *b = &v->bases[r->k];
        re_rb_puts(rb, "  base ");
        re_rb_put(rb, b->name.p, b->name.n);
        re_rb_putf(rb, " %+d", (int)b->this_off);
        return re_rb_end(rb, (uint8_t)RE_ST_NONE, 0);
    }
    re_rb_putf(rb, "  [%u] ", (unsigned)r->k);
    if (an->has_pe && re_vtable_entry(&an->pe, v, r->k, &rva))
        re_itext_addr(rb, an, an->image.base + rva);
    else
        re_rb_puts(rb, "(unreadable)");
    return re_rb_end(rb, (uint8_t)RE_ST_NONE, 0);
}
