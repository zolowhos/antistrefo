// re_dcx_val.c - values as C text: precedence, widths, constants, names, globals.
// Module: feature (C11).
// Owns: expression text, width casts, and naming an address: function, import, string, data.
// Depends: re_dcx.h, re_pe. Text lives in the caller's arena and is never freed alone.
#include "features/dec/core/re_dcx.h"

#include "features/algo/re_algo.h"

#include "features/pe/re_pe.h"
#include "utils/text/re_str.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

dx_val_t dx_text(re_arena_t *a, uint8_t prec, uint8_t w, const char *fmt, ...) {
    dx_val_t v;
    char buf[512];
    va_list ap;
    int n;
    memset(&v, 0, sizeof(v));
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0)
        n = 0;
    if ((size_t)n >= sizeof(buf)) {
        // Too long for the scratch buffer: format again into an arena block that fits.
        char *big = (char *)re_arena_alloc(a, (size_t)n + 1);
        va_start(ap, fmt);
        if (big)
            vsnprintf(big, (size_t)n + 1, fmt, ap);
        va_end(ap);
        v.s = big ? big : "?";
    } else {
        v.s = (const char *)re_arena_memdup(a, buf, (size_t)n + 1);
    }
    v.prec = prec;
    v.w = w;
    v.nw = w;
    return v;
}

dx_val_t dx_cst(int64_t c, uint8_t w) {
    dx_val_t v;
    memset(&v, 0, sizeof(v));
    v.cst = true;
    v.c = c;
    v.w = w;
    v.prec = DX_P_PRIMARY;
    return v;
}

const char *dx_type(uint8_t w, bool sgn) {
    switch (w) {
        case 1:
            return sgn ? "int8_t" : "uint8_t";
        case 2:
            return sgn ? "int16_t" : "uint16_t";
        case 4:
            return sgn ? "int32_t" : "uint32_t";
        case 16:
            return "__m128i";
        default:
            return sgn ? "int64_t" : "uint64_t";
    }
}

const char *dx_ctype(uint8_t w, uint8_t ptr, bool sgn) {
    if (ptr == 4)
        return w >= 8 ? "double" : "float";
    if (ptr == 2)
        return "char *";
    if (ptr == 1)
        return w == 1 ? "uint8_t *" : "void *";
    return dx_type(w, sgn);
}

// Prefer char* (2) on a byte access; never demote an existing char* to void*.
static void set_ptr_code(uint8_t *dst, uint8_t w) {
    uint8_t want = w == 1 ? 2 : 1;
    if (!dst || *dst == 2)
        return;
    *dst = want;
}

static void sync_arg_slots(dx_fn_t *x, int pos, uint8_t w) {
    for (size_t i = 0; i < RE_VEC_LEN(&x->slots); i++) {
        dx_slot_t *sl = RE_VEC_PTR(&x->slots, dx_slot_t, i);
        if (sl->home == (uint8_t)pos + 1 || sl->from_arg == (uint8_t)pos + 1)
            set_ptr_code(&sl->ptr, w);
    }
}

static void mark_arg_ptr(dx_fn_t *x, int pos, uint8_t w) {
    if (pos < 0 || (unsigned)pos >= DX_MAX_ARGS)
        return;
    set_ptr_code(&x->pp[pos], w);
    if (w == 1)
        x->pw[pos] = 1;
    sync_arg_slots(x, pos, w);
}

static void mark_slot_ptr(dx_fn_t *x, dx_slot_t *sl, uint8_t w) {
    if (!sl)
        return;
    set_ptr_code(&sl->ptr, w);
    if (sl->home)
        mark_arg_ptr(x, (int)sl->home - 1, w);
    else if (sl->from_arg)
        mark_arg_ptr(x, (int)sl->from_arg - 1, w);
}

// Leading "aN" or "var_<hex>" in an address expression (exact or "name + ...").
static bool name_arg_or_var(const char *s, int *apos, int32_t *voff) {
    const char *p;
    unsigned n = 0, hex = 0, nd = 0;
    if (!s)
        return false;
    if (s[0] == 'a' && s[1] >= '1' && s[1] <= '9') {
        for (p = s + 1; *p >= '0' && *p <= '9'; p++)
            n = n * 10u + (unsigned)(*p - '0');
        if (n && (*p == 0 || *p == ' ' || *p == '+' || *p == '-')) {
            *apos = (int)n - 1;
            return true;
        }
    }
    if (s[0] != 'v' || s[1] != 'a' || s[2] != 'r' || s[3] != '_')
        return false;
    for (p = s + 4;
         (*p >= '0' && *p <= '9') || (*p >= 'A' && *p <= 'F') || (*p >= 'a' && *p <= 'f'); p++) {
        hex = hex * 16u + (unsigned)(*p <= '9'   ? *p - '0'
                                     : *p <= 'F' ? *p - 'A' + 10
                                                 : *p - 'a' + 10);
        nd++;
    }
    if (!nd || (*p && *p != ' ' && *p != '+' && *p != '-'))
        return false;
    *voff = -(int32_t)hex;
    return true;
}

static void mark_named_ptrs(dx_fn_t *x, const char *s, uint8_t w) {
    int apos = -1;
    int32_t voff = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&x->vars); i++) {
        dx_var_t *v = RE_VEC_PTR(&x->vars, dx_var_t, i);
        if (v->name && re_str_eq_cstr(re_str(v->name), s)) {
            set_ptr_code(&v->ptr, w);
            if (w == 1)
                v->w = 1;
        }
    }
    if (name_arg_or_var(s, &apos, &voff)) {
        if (apos >= 0)
            mark_arg_ptr(x, apos, w);
        else
            mark_slot_ptr(x, dx_slot(x, voff, false), w);
        return;
    }
    for (size_t i = 0; i < RE_VEC_LEN(&x->slots); i++) {
        dx_slot_t *sl = RE_VEC_PTR(&x->slots, dx_slot_t, i);
        const char *nm = dx_slot_name(x, sl->off);
        if (nm && re_str_eq_cstr(re_str(nm), s))
            mark_slot_ptr(x, sl, w);
    }
}

void dx_mark_ptr(dx_fn_t *x, const dx_val_t *a, uint8_t w) {
    if (!a || a->ix || a->scaled_addr)
        return;
    if (a->ent)
        mark_arg_ptr(x, dx_arg_pos(x, a->ent - 1u), w);
    if (a->astk)
        mark_slot_ptr(x, dx_slot(x, a->aoff, false), w);
    if (a->s)
        mark_named_ptrs(x, a->s, w);
}

static int64_t at_width(int64_t c, uint8_t w, bool sgn) {
    if (w >= 8)
        return c;
    uint64_t m = (1ull << (8u * w)) - 1u;
    uint64_t u = (uint64_t)c & m;
    if (sgn && (u >> (8u * w - 1u)) & 1u)
        return (int64_t)(u | ~m);
    return (int64_t)u;
}

int64_t dx_sext(int64_t c, uint8_t w) {
    return at_width(c, w ? w : 8, true);
}

// A Linux file is usually linked at zero, where any small number is a mapped address too.
// There a number is one only when an instruction of this function refers to it.
static bool refers(const dx_fn_t *x, uint64_t va) {
    const re_xrefset_t *xs = x->d->xrefs;
    size_t n = xs ? re_xref_to_count(xs, va) : 0;
    for (size_t i = 0; i < n; i++) {
        const re_xref_t *r = re_xref_to_at(xs, va, i);
        if (r && r->from >= x->f->va && r->from - x->f->va < x->f->size)
            return true;
    }
    return false;
}

bool dx_in_image(const dx_fn_t *x, uint64_t va) {
    const re_pe_t *pe = re_code_pe(x->code);
    const re_image_t *im = x->code->image;
    if (pe)
        return va >= pe->image_base && va < pe->image_base + pe->size_of_image &&
               va - pe->image_base >= 0x1000u;
    for (uint16_t i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        if (s && s->va && va >= s->va && va - s->va < s->virt_n)
            return im->base || refers(x, va);
    }
    return false;
}

// Bytes of the mapped image at va, or false when the address has no file backing.
static bool img_read(const dx_fn_t *x, uint64_t va, uint8_t *buf, size_t n) {
    uint64_t off;
    if (!dx_in_image(x, va) || !re_image_va2off(x->code->image, va, &off) || off > x->code->img.n ||
        n > x->code->img.n - off)
        return false;
    memcpy(buf, (const uint8_t *)x->code->img.p + off, n);
    return true;
}

static void put_char(re_strbuf_t *sb, uint8_t ch) {
    if (ch == '"' || ch == '\\')
        re_strbuf_putc(sb, '\\'), re_strbuf_putc(sb, (char)ch);
    else if (ch == '\n')
        re_strbuf_puts(sb, "\\n");
    else if (ch == '\r')
        re_strbuf_puts(sb, "\\r");
    else if (ch == '\t')
        re_strbuf_puts(sb, "\\t");
    else
        re_strbuf_putc(sb, (char)ch);
}

static bool printable(uint8_t c) {
    return (c >= 0x20 && c < 0x7F) || c == '\n' || c == '\r' || c == '\t';
}

// A C string literal for the text at va, ascii or utf-16, or NULL when the bytes there
// are not a terminated run of at least four printable characters.
static const char *string_at(dx_fn_t *x, uint64_t va) {
    uint8_t buf[2 * 96 + 2];
    size_t got = sizeof(buf);
    while (got >= 8 && !img_read(x, va, buf, got))
        got /= 2;
    if (got < 8)
        return NULL;
    bool wide = buf[1] == 0 && printable(buf[0]);
    size_t step = wide ? 2 : 1, n = 0;
    while (n * step + step <= got && printable(buf[n * step]) && (!wide || buf[n * step + 1] == 0))
        n++;
    bool ended = n * step + step <= got && buf[n * step] == 0;
    if (n < 4 || (!ended && n < 64))
        return NULL;
    re_strbuf_t sb;
    re_strbuf_init(&sb, x->a);
    re_strbuf_puts(&sb, wide ? "L\"" : "\"");
    for (size_t i = 0; i < n && i < 80; i++)
        put_char(&sb, buf[i * step]);
    re_strbuf_puts(&sb, n > 80 || !ended ? "\"..." : "\"");
    return sb.p;
}

static const char *func_name(dx_fn_t *x, uint64_t va) {
    const re_fscan_t *s = x->d->scan;
    long i = s ? re_func_index_of(s, va) : -1;
    const re_func_t *g = i >= 0 ? re_func_at(s, (size_t)i) : NULL;
    if (!g || g->va != va)
        return re_code_in_code(x->code, va) && va == x->f->va ? NULL : NULL;
    if (g->name.n)
        return dx_text(x->a, DX_P_PRIMARY, 8, "%.*s", (int)g->name.n, g->name.p).s;
    return dx_text(x->a, DX_P_PRIMARY, 8, "sub_%llX", (unsigned long long)va).s;
}

// The name this file imports or exports at va. own is set when it is the file's own thing
// and not a slot the loader fills.
static const char *named_at(dx_fn_t *x, uint64_t va, bool *own) {
    const re_xrefset_t *xs = x->d->xrefs;
    size_t n = xs ? re_xref_to_count(xs, va) : 0;
    for (size_t i = 0; i < n; i++) {
        const re_xref_t *r = re_xref_to_at(xs, va, i);
        if (!r || !(r->flags & (RE_XRF_IMPORT | RE_XRF_EXPORT)) || !r->name.n)
            continue;
        *own = !(r->flags & RE_XRF_IMPORT);
        return dx_text(x->a, DX_P_PRIMARY, 8, "%.*s", (int)r->name.n, r->name.p).s;
    }
    return NULL;
}

// The name of a global at va. deref says the value at va is wanted rather than its
// address: an import slot's value is the imported function, a data word's is a dword_.
const char *dx_global_name(dx_fn_t *x, uint64_t va, uint8_t w, bool deref) {
    static const char *const kPre[] = {"byte", "word", "dword", "qword", "xmmword"};
    bool own = false;
    const char *imp = named_at(x, va, &own);
    const char *fn = deref ? NULL : func_name(x, va);
    unsigned k = w <= 1 ? 0 : w == 2 ? 1 : w == 4 ? 2 : w == 8 ? 3 : 4;
    char label[RE_ALGO_LABEL];
    if (imp && (deref || (own && fn)))
        return imp;
    if (imp)
        return dx_text(x->a, DX_P_UNARY, 8, own ? "&%s" : "&__imp_%s", imp).s;
    if (fn)
        return fn;
    if (re_algo_label(x->d->tables, va, label, sizeof(label)))
        return dx_text(x->a, deref ? DX_P_PRIMARY : DX_P_UNARY, deref ? w : 8,
                       deref ? "%s[0]" : "&%s", label)
            .s;
    if (!deref) {
        const char *s = string_at(x, va);
        if (s)
            return s;
        if (re_code_in_code(x->code, va))
            return dx_text(x->a, DX_P_PRIMARY, 8, "loc_%llX", (unsigned long long)va).s;
        return dx_text(x->a, DX_P_UNARY, 8, "&unk_%llX", (unsigned long long)va).s;
    }
    return dx_text(x->a, DX_P_PRIMARY, w, "%s_%llX", kPre[k], (unsigned long long)va).s;
}

const char *dx_array_name(dx_fn_t *x, uint64_t va, uint8_t w) {
    char label[RE_ALGO_LABEL];
    bool own = false;
    if (!named_at(x, va, &own) && re_algo_label(x->d->tables, va, label, sizeof(label)))
        return dx_text(x->a, DX_P_PRIMARY, w, "%s", label).s;
    return dx_global_name(x, va, w, true);
}

// A literal. Addresses inside the image are named; small numbers print in decimal,
// the rest in hex, and a value whose signed reading is a small negative prints as one.
const char *dx_const_text(dx_fn_t *x, int64_t c, uint8_t w) {
    int64_t u = at_width(c, w ? w : 8, false);
    int64_t s = at_width(c, w ? w : 8, true);
    if (w >= 8 && dx_in_image(x, (uint64_t)c))
        return dx_global_name(x, (uint64_t)c, 8, false);
    if (s < 0 && s > -0x10000)
        return s > -10 ? dx_text(x->a, DX_P_UNARY, w, "%lld", (long long)s).s
                       : dx_text(x->a, DX_P_UNARY, w, "-0x%llX", (unsigned long long)-s).s;
    if ((uint64_t)u < 10)
        return dx_text(x->a, DX_P_PRIMARY, w, "%llu", (unsigned long long)u).s;
    return dx_text(x->a, DX_P_PRIMARY, w, "0x%llX", (unsigned long long)u).s;
}

const char *dx_slot_name(dx_fn_t *x, int32_t off) {
    int32_t first = x->cc == RE_CC_SYSV ? 8 : 0x28;
    if (off >= first && (off - first) % 8 == 0)
        return dx_text(x->a, DX_P_PRIMARY, 8, "a%d",
                       (int)((off - first) / 8 + 1 + dx_max_reg_args(x)))
            .s;
    if (off >= 8 && off < first && x->cc != RE_CC_SYSV && off % 8 == 0)
        return dx_text(x->a, DX_P_PRIMARY, 8, "home_a%d", (int)(off / 8)).s;
    if (off < 0)
        return dx_text(x->a, DX_P_PRIMARY, 8, "var_%X", (unsigned)-off).s;
    return dx_text(x->a, DX_P_PRIMARY, 8, "arg_%X", (unsigned)off).s;
}

const char *dx_str(dx_fn_t *x, const dx_val_t *v) {
    if (v->s)
        return v->s;
    if (v->cst)
        return dx_const_text(x, v->c, v->w);
    if (v->stk) {
        dx_slot_t *sl = dx_slot(x, v->off, false);
        if (sl)
            sl->used = true;
        return dx_text(x->a, DX_P_UNARY, 8, "&%s", dx_slot_name(x, v->off)).s;
    }
    return "?";
}

static uint8_t text_prec(dx_fn_t *x, const dx_val_t *v) {
    if (v->s)
        return v->prec;
    const char *t = dx_str(x, v);
    return t[0] == '-' || t[0] == '&' ? DX_P_UNARY : DX_P_PRIMARY;
}

const char *dx_paren(dx_fn_t *x, const dx_val_t *v, uint8_t prec) {
    const char *t = dx_str(x, v);
    if (text_prec(x, v) >= prec)
        return t;
    return dx_text(x->a, DX_P_PRIMARY, v->w, "(%s)", t).s;
}

// v read at width w. A constant is truncated; a text whose C width exceeds w, or that
// must be read as signed, gets the cast that makes the C mean what the machine did.
dx_val_t dx_width(dx_fn_t *x, dx_val_t v, uint8_t w, bool sgn) {
    if (!w || w > 8)
        return v;
    if (v.cst) {
        v.c = at_width(v.c, w, sgn);
        v.w = w;
        return v;
    }
    if (v.lo && v.lo_of == v.s && w <= 4) { // the low half needs no 64-bit operand
        v.s = v.lo, v.prec = v.lo_prec, v.nw = 4;
        v.lo = v.lo_of = NULL;
    }
    uint8_t cw = v.nw ? v.nw : 8;
    if (v.stk && w == 8 && !sgn)
        return v;
    if (!sgn && cw <= w && !(v.sg && w < 4)) // a small signed value promotes to a signed int
        return v;
    if (sgn && v.sg && cw == w)
        return v; // already a signed value of this width
    dx_val_t r =
        dx_text(x->a, DX_P_UNARY, w, "(%s)%s", dx_type(w, sgn), dx_paren(x, &v, DX_P_UNARY));
    r.mem = v.mem, r.fx = v.fx, r.deps = v.deps, r.seq = v.seq;
    r.sg = sgn;
    r.ann = v.ann; // a narrower read of the same computation
    return r;
}

uint8_t dx_c_width(dx_fn_t *x, const dx_val_t *v) {
    if (!v->cst)
        return v->nw && !v->stk ? v->nw : 8;
    uint8_t w = v->w ? v->w : 8;
    int64_t u = at_width(v->c, w, false), s = at_width(v->c, w, true);
    if (w >= 8 && dx_in_image(x, (uint64_t)v->c))
        return 8; // a global's address
    if (s < 0 && s > -0x10000)
        return 4; // printed as a negative int
    return (uint64_t)u > 0xFFFFFFFFu ? 8 : 4;
}

dx_val_t dx_wide(dx_fn_t *x, dx_val_t v) {
    uint8_t cw = dx_c_width(x, &v);
    dx_val_t r;
    if (cw >= 8)
        return v;
    if (v.sg && !v.cst) // zero-extended in the register, where C would sign-extend
        r = dx_text(x->a, DX_P_UNARY, 8, "(uint64_t)(%s)%s", dx_type(cw, false),
                    dx_paren(x, &v, DX_P_UNARY));
    else
        r = dx_text(x->a, DX_P_UNARY, 8, "(uint64_t)%s", dx_paren(x, &v, DX_P_UNARY));
    r.mem = v.mem, r.fx = v.fx, r.deps = v.deps, r.seq = v.seq;
    r.ann = v.ann;
    return r;
}

const char *dx_at_width(dx_fn_t *x, const dx_val_t *v, uint8_t w, bool sgn) {
    dx_val_t r = dx_width(x, *v, w, sgn);
    return dx_str(x, &r);
}

const char *dx_reg_name(dx_fn_t *x, unsigned reg, uint8_t w) {
    static const char *const k64[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"};
    static const char *const k32[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    if (reg >= DX_NREG)
        return "?";
    if (reg < 8)
        return w == 8 ? k64[reg] : k32[reg];
    return dx_text(x->a, DX_P_PRIMARY, w, w == 8 ? "r%u" : "r%ud", reg).s;
}

const char *dx_mint(dx_fn_t *x, uint8_t w, int reg) {
    dx_var_t v;
    memset(&v, 0, sizeof(v));
    v.name = dx_text(x->a, DX_P_PRIMARY, w, "v%u", ++x->next_v).s;
    v.w = w ? w : 8;
    v.reg = (int16_t)reg;
    RE_VEC_PUSH(&x->vars, x->a, v);
    return v.name;
}

// Longer than any idiom or symbol the rules below want repeated.
#define DX_REPEAT_MAX 512u

bool dx_simple(const dx_val_t *v) {
    if (v->fx)
        return false;
    // Repeating is only free while the text is short. Each round of a hash reads the last
    // one twice, _rotl(..., 5) and again plain, so unchecked its text doubles every round.
    if (v->s && re_str(v->s).n > DX_REPEAT_MAX)
        return false;
    // a step of a division still being recognised: pure, so repeating its text is safe,
    // and a variable would hide the steps that follow from the rest of the idiom
    if (v->ann && v->ann->kind != DX_AN_QUOT && v->ann->kind != DX_AN_LIN &&
        v->ann->kind != DX_AN_ADDC)
        return true;
    // a short quotient or multiple reads better repeated than named: x - x / 10 * 10 is
    // then a remainder the idioms can see whole
    if (v->ann && v->ann->kind != DX_AN_ADDC && v->s && re_str(v->s).n <= 40)
        return true;
    return v->cst || v->stk || v->prec == DX_P_PRIMARY;
}
