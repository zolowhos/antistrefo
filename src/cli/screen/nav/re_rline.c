// re_rline.c - builds a pane's lines.
// Module: cli (C11).
// Owns: re_rline.h.
// Depends: re_rline.h. No analysis, no screen, no state outside the builder.
#include "cli/screen/nav/re_rline.h"

#include <stdarg.h>
#include <stdio.h>

void re_rb_init(re_rb_t *r, re_arena_t *a) {
    r->a = a;
    r->n_span = 0;
    re_strbuf_init(&r->b, a);
}

void re_rb_put(re_rb_t *r, const char *s, size_t n) {
    for (size_t i = 0; i < n && r->b.len < RE_RLINE_COLS; i++) {
        unsigned char c = (unsigned char)s[i];
        re_strbuf_putc(&r->b, c >= 0x20 && c < 0x7f ? (char)c : '?');
    }
}

void re_rb_puts(re_rb_t *r, const char *s) {
    re_str_t t = re_str(s ? s : "");
    re_rb_put(r, t.p, t.n);
}

void re_rb_putf(re_rb_t *r, const char *fmt, ...) {
    char buf[160];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0)
        re_rb_put(r, buf, (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1u);
}

void re_rb_span(re_rb_t *r, const char *s, size_t n, uint8_t style, uint8_t kind, uint64_t va) {
    size_t at = r->b.len;
    re_rb_put(r, s, n);
    re_rb_mark(r, at, style, kind, va);
}

void re_rb_mark(re_rb_t *r, size_t at, uint8_t style, uint8_t kind, uint64_t va) {
    if (r->b.len <= at || r->n_span == RE_RLINE_SPANS)
        return;
    r->span[r->n_span++] = (re_lspan_t){va, (uint16_t)at, (uint16_t)(r->b.len - at), style, kind};
}

re_rline_t re_rb_end(re_rb_t *r, uint8_t style, uint64_t va) {
    re_rline_t l = {"", r->b.len, NULL, 0, va, style};
    re_strbuf_putc(&r->b, '\0');
    if (r->b.p)
        l.text = r->b.p;
    if (r->n_span)
        l.span = (const re_lspan_t *)re_arena_memdup(r->a, r->span, r->n_span * sizeof(r->span[0]));
    l.n_span = l.span ? r->n_span : 0;
    r->n_span = 0;
    re_strbuf_init(&r->b, r->a);
    return l;
}

size_t re_rline_links(const re_rline_t *l) {
    size_t n = 0;
    for (size_t i = 0; l && i < l->n_span; i++)
        n += l->span[i].kind != (uint8_t)RE_LK_NONE;
    return n;
}

const re_lspan_t *re_rline_link(const re_rline_t *l, size_t i) {
    for (size_t k = 0; l && k < l->n_span; k++)
        if (l->span[k].kind != (uint8_t)RE_LK_NONE && i-- == 0)
            return &l->span[k];
    return NULL;
}
