// re_rust_panic.c - accept a location only when the path, line, and column all check.
// Module: feature (C11).
// Owns: the per-binary field order and the function annotation.
// Depends: re_rust_panic.h, re_fatstr, re_utf8. A near-miss record is not repaired.
#include "features/rust/panic/re_rust_panic.h"

#include "features/str/re_fatstr.h"
#include "utils/text/re_strbuf.h"
#include "utils/text/re_utf8.h"

typedef struct {
    uint8_t ptr;
    uint8_t len;
    uint8_t line;
    uint8_t col;
} lay_t;

static const lay_t kLay[8] = {
    {0, 8, 16, 20}, {0, 8, 20, 16}, {8, 0, 16, 20}, {8, 0, 20, 16},
    {8, 16, 0, 4},  {8, 16, 4, 0},  {16, 8, 0, 4},  {16, 8, 4, 0},
};

static bool path_text(re_span_t s) {
    size_t i;
    bool slash = false;
    bool dot = false;
    if (!s.p || s.n == 0 || s.n > 4096u || !re_utf8_ok(s.p, s.n))
        return false;
    for (i = 0; i < s.n; i++) {
        unsigned char c = (unsigned char)s.p[i];
        if (c < 0x20u || c == 0x7fu)
            return false;
        if (c == '/' || c == '\\')
            slash = true;
        if (c == '.')
            dot = true;
    }
    return slash && dot;
}

static bool rec_ok(const re_rust_in_t *in, uint64_t off, const lay_t *lay, re_rust_loc_t *loc) {
    uint64_t ptr = 0;
    uint64_t len = 0;
    uint32_t line = 0;
    uint32_t col = 0;
    re_span_t text;
    if (off + 24u > in->ro.n)
        return false;
    if (!re_rd64(in->ro, off + lay->ptr, &ptr) || !re_rd64(in->ro, off + lay->len, &len))
        return false;
    if (!re_rd32(in->ro, off + lay->line, &line) || !re_rd32(in->ro, off + lay->col, &col))
        return false;
    if (len == 0 || len > 4096u || line == 0 || line > 10000000u || col > 1000000u)
        return false;
    if (!re_fatstr(in->img, ptr, in->base, (size_t)len, &text) || !path_text(text))
        return false;
    if (loc) {
        loc->va = in->ro_va + off;
        loc->fn_va = 0;
        loc->file = re_strn((const char *)text.p, text.n);
        loc->note = re_strn(NULL, 0);
        loc->line = line;
        loc->col = col;
    }
    return true;
}

static unsigned count_lay(const re_rust_in_t *in, const lay_t *lay) {
    unsigned n = 0;
    uint64_t off;
    for (off = 0; off + 24u <= in->ro.n; off += 8u) {
        if (rec_ok(in, off, lay, NULL))
            n++;
    }
    return n;
}

static int best_lay(const re_rust_in_t *in) {
    int best = -1;
    unsigned score = 0;
    int i;
    for (i = 0; i < 8; i++) {
        unsigned n = count_lay(in, &kLay[i]);
        if (n > score) {
            score = n;
            best = i;
        }
    }
    return best;
}

static bool make_note(re_rust_loc_t *loc, re_arena_t *a) {
    re_strbuf_t b;
    char *t;
    re_strbuf_init(&b, a);
    if (!re_strbuf_put_re_str(&b, loc->file) || !re_strbuf_putc(&b, ':'))
        return false;
    if (!re_strbuf_put_u64(&b, loc->line) || !re_strbuf_putc(&b, ':'))
        return false;
    if (!re_strbuf_put_u64(&b, loc->col))
        return false;
    t = re_strbuf_detach(&b);
    if (!t)
        return false;
    loc->note = re_str(t);
    return true;
}

static uint64_t fn_of(const re_rust_in_t *in, uint64_t site) {
    size_t i;
    for (i = 0; i < in->n_fns; i++) {
        if (site >= in->fns[i].va && site < in->fns[i].end)
            return in->fns[i].va;
    }
    return 0;
}

static void bind_fn(const re_rust_in_t *in, re_rust_loc_t *loc) {
    uint64_t i;
    if (!in->code.p)
        return;
    for (i = 0; i + 8u <= in->code.n; i++) {
        uint64_t v = 0;
        uint64_t site;
        if (!re_rd64(in->code, i, &v) || v != loc->va)
            continue;
        site = in->code_va + i;
        loc->fn_va = fn_of(in, site);
        if (loc->fn_va)
            return;
    }
}

bool re_rust_panic_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out) {
    int lay;
    uint64_t off;
    if (!in || !in->ro.p || in->ro.n < 24u)
        return true;
    lay = best_lay(in);
    if (lay < 0)
        return true;
    for (off = 0; off + 24u <= in->ro.n; off += 8u) {
        re_rust_loc_t loc;
        if (!rec_ok(in, off, &kLay[lay], &loc))
            continue;
        if (!make_note(&loc, a))
            return false;
        bind_fn(in, &loc);
        if (!RE_VEC_PUSH(&out->locs, a, loc))
            return false;
    }
    return true;
}
