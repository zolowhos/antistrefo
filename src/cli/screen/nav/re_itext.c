// re_itext.c - writes an instruction with its operands named and linked.
// Module: cli (C11).
// Owns: re_itext.h.
// Depends: re_itext.h, the string pass for what a data operand points at. No screen.
#include "cli/screen/nav/re_itext.h"

#include "utils/tui/re_tui.h"

#include <stdio.h>

#define STRING_COLS 40u

uint8_t re_target_style(uint8_t kind) {
    switch (kind) {
        case RE_TGT_FUNC:
            return (uint8_t)RE_ST_CALL;
        case RE_TGT_CODE:
            return (uint8_t)RE_ST_ACCENT;
        case RE_TGT_IMPORT:
            return (uint8_t)RE_ST_KW;
        case RE_TGT_DATA:
            return (uint8_t)RE_ST_TYPE;
        default:
            return (uint8_t)RE_ST_NONE;
    }
}

void re_itext_addr(re_rb_t *rb, const re_analysis_t *an, uint64_t va) {
    char name[RE_TARGET_NAME];
    uint8_t kind = re_target_of(an, va).kind;
    if (kind == (uint8_t)RE_TGT_NONE) {
        re_rb_putf(rb, "0x%llx", (unsigned long long)va);
        return;
    }
    re_target_name(an, va, name);
    re_rb_span(rb, name, re_str(name).n, re_target_style(kind), (uint8_t)RE_LK_ADDR, va);
}

// Whether an immediate can be an address: a full width one in 64-bit code, any above the
// first page of 64 KiB in 32-bit code, where every pointer fits an ordinary operand.
static bool wide_imm(const re_insn_t *in, bool m32) {
    return m32 ? in->opsize == 4 && (uint32_t)in->imm > 0xFFFF
               : in->opsize == 8 && in->imm > 0xFFFF;
}

// Where the operand that names va starts and ends in the rendered text: the number of a
// branch target or an immediate, or the inside of a [rip+x] or [address] operand.
static bool operand(re_str_t t, const re_insn_t *in, bool m32, uint64_t *va, size_t *at,
                    size_t *end) {
    char num[24];
    long p;
    if (!in->has_target && in->has_mem && in->rip_rel) {
        p = re_str_find_cstr(t, m32 ? "[0x" : "[rip", 0);
        long q = p >= 0 ? re_str_find_cstr(t, "]", (size_t)p) : -1;
        if (q < 0)
            return false;
        *va = in->mem;
        *at = (size_t)p + 1u;
        *end = (size_t)q;
        return true;
    }
    if (!in->has_target && !wide_imm(in, m32))
        return false;
    *va = in->has_target ? in->target : (m32 ? (uint32_t)in->imm : (uint64_t)in->imm);
    snprintf(num, sizeof(num), "0x%llx", (unsigned long long)*va);
    p = re_str_rfind_cstr(t, num);
    if (p < 0 || (size_t)p + re_str(num).n != t.n)
        return false;
    *at = (size_t)p;
    *end = t.n;
    return true;
}

// The text an address holds. A reference knows it, except when the place has a name of its
// own, and then the string pass is asked. Its hits are in file order.
static re_str_t string_at(const re_analysis_t *an, uint64_t from, uint64_t va) {
    const re_vec_t *hits = &an->strs.hits;
    size_t lo = 0, hi = RE_VEC_LEN(hits);
    uint64_t off = 0;
    for (size_t i = 0; i < re_xref_from_count(&an->xs, from); i++) {
        const re_xref_t *r = re_xref_from_at(&an->xs, from, i);
        if (r && r->to == va && (r->flags & RE_XRF_STRING) && r->name.n)
            return r->name;
    }
    if (!hi || !re_image_va2off(&an->image, va, &off))
        return re_str("");
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (RE_VEC_PTR(hits, re_str_hit_t, mid)->off < off)
            lo = mid + 1u;
        else
            hi = mid;
    }
    const re_str_hit_t *h = lo < RE_VEC_LEN(hits) ? RE_VEC_PTR(hits, re_str_hit_t, lo) : NULL;
    return h && h->off == off ? h->text : re_str("");
}

static void put_string(re_rb_t *rb, re_str_t s, uint64_t va) {
    char text[STRING_COLS + 8u];
    size_t n = 0, take = s.n < STRING_COLS ? s.n : STRING_COLS;
    if (!s.n)
        return;
    text[n++] = '"';
    for (size_t k = 0; k < take; k++)
        text[n++] = s.p[k] >= 0x20 && s.p[k] < 0x7f ? s.p[k] : '.';
    text[n++] = '"';
    if (take < s.n)
        text[n++] = '.', text[n++] = '.';
    re_rb_puts(rb, "  ; ");
    re_rb_span(rb, text, n, (uint8_t)RE_ST_STR, (uint8_t)RE_LK_ADDR, va);
}

void re_itext_put(re_rb_t *rb, const re_analysis_t *an, const re_insn_t *in, re_arena_t *a) {
    re_strbuf_t sb;
    re_str_t t;
    uint64_t va = 0;
    size_t at = 0, end = 0;
    re_strbuf_init(&sb, a);
    an->code.dis->render(an->code.dis->ctx, in, a, &sb);
    t = re_strn(sb.p, sb.len);
    if (!operand(t, in, an->code.dis->mode == 32u, &va, &at, &end) ||
        re_target_of(an, va).kind == (uint8_t)RE_TGT_NONE) {
        re_rb_put(rb, t.p, t.n);
        return;
    }
    re_rb_put(rb, t.p, at);
    re_itext_addr(rb, an, va);
    re_rb_put(rb, t.p + end, t.n - end);
    if (re_target_of(an, va).kind == (uint8_t)RE_TGT_DATA)
        put_string(rb, string_at(an, in->addr, va), va);
}
