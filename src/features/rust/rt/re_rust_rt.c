// re_rust_rt.c - labels for panic, alloc, reference counts, and format_args.
// Module: feature (C11).
// Owns: the printed form and the signature parser. The generator is scripts/gen_rust_sigs.py.
// Depends: re_rust_rt.h, re_fatstr, re_utf8. A check is omitted when show_checks is false.
#include "features/rust/rt/re_rust_rt.h"

#include "features/str/re_fatstr.h"
#include "utils/text/re_utf8.h"

static bool has(re_str_t s, const char *n) {
    return re_str_find(s, re_str(n), 0) >= 0;
}

static bool ends(re_str_t s, const char *n) {
    return re_str_ends_cstr(s, n);
}

static bool count_name(re_str_t s) {
    return has(s, "clone") || has(s, "drop") || has(s, "strong_count") || has(s, "weak_count");
}

bool re_rust_rt_kind(re_str_t name, uint8_t *kind) {
    uint8_t k = RE_RUST_RT_NONE;
    if (!kind)
        return false;
    if (has(name, "panic_bounds_check"))
        k = RE_RUST_RT_BOUNDS;
    else if (has(name, "unwrap_failed"))
        k = RE_RUST_RT_UNWRAP;
    else if (has(name, "expect_failed"))
        k = RE_RUST_RT_EXPECT;
    else if (has(name, "handle_alloc_error"))
        k = RE_RUST_RT_OOM;
    else if (ends(name, "__rust_realloc"))
        k = RE_RUST_RT_REALLOC;
    else if (ends(name, "__rust_dealloc"))
        k = RE_RUST_RT_DEALLOC;
    else if (ends(name, "__rust_alloc"))
        k = RE_RUST_RT_ALLOC;
    else if (has(name, "with_overflow"))
        k = RE_RUST_RT_CHECK;
    else if (has(name, "drop_in_place"))
        k = RE_RUST_RT_DROP;
    else if ((has(name, "Arc::") || has(name, "::Arc")) && count_name(name))
        k = RE_RUST_RT_ARC;
    else if ((has(name, "Rc::") || has(name, "::Rc")) && count_name(name))
        k = RE_RUST_RT_RC;
    else if (has(name, "fmt::Arguments"))
        k = RE_RUST_RT_FMT;
    else if (has(name, "panic"))
        k = RE_RUST_RT_PANIC;
    *kind = k;
    return k != RE_RUST_RT_NONE;
}

bool re_rust_rt_noreturn(uint8_t kind) {
    return kind == RE_RUST_RT_PANIC || kind == RE_RUST_RT_BOUNDS || kind == RE_RUST_RT_UNWRAP ||
           kind == RE_RUST_RT_EXPECT || kind == RE_RUST_RT_OOM;
}

static bool put_at(re_strbuf_t *out, re_str_t file, uint32_t line, uint32_t col) {
    if (!file.n)
        return true;
    if (!re_strbuf_puts(out, " at ") || !re_strbuf_put_re_str(out, file))
        return false;
    if (!re_strbuf_putc(out, ':') || !re_strbuf_put_u64(out, line))
        return false;
    if (!re_strbuf_putc(out, ':') || !re_strbuf_put_u64(out, col))
        return false;
    return true;
}

static bool put_msg(re_strbuf_t *out, const char *fn, re_str_t msg, re_str_t file, uint32_t line,
                    uint32_t col) {
    if (!re_strbuf_puts(out, fn) || !re_strbuf_putc(out, '('))
        return false;
    if (msg.n) {
        if (!re_strbuf_putc(out, '"') || !re_strbuf_put_re_str(out, msg) ||
            !re_strbuf_putc(out, '"'))
            return false;
    }
    if (!re_strbuf_putc(out, ')'))
        return false;
    return put_at(out, file, line, col);
}

bool re_rust_rt_text(uint8_t kind, re_str_t msg, re_str_t file, uint32_t line, uint32_t col,
                     bool show_checks, re_strbuf_t *out) {
    if (!out)
        return false;
    if ((kind == RE_RUST_RT_BOUNDS || kind == RE_RUST_RT_CHECK) && !show_checks)
        return true;
    if (kind == RE_RUST_RT_PANIC)
        return put_msg(out, "panic", msg, file, line, col);
    if (kind == RE_RUST_RT_BOUNDS)
        return put_msg(out, "panic_bounds_check", msg, file, line, col);
    if (kind == RE_RUST_RT_UNWRAP)
        return put_msg(out, "unwrap_failed", msg, file, line, col);
    if (kind == RE_RUST_RT_EXPECT)
        return put_msg(out, "expect_failed", msg, file, line, col);
    if (kind == RE_RUST_RT_OOM)
        return re_strbuf_puts(out, "handle_alloc_error(usize, usize)");
    if (kind == RE_RUST_RT_ALLOC)
        return re_strbuf_puts(out, "(*mut u8) __rust_alloc(usize, usize)");
    if (kind == RE_RUST_RT_DEALLOC)
        return re_strbuf_puts(out, "__rust_dealloc(*mut u8, usize, usize)");
    if (kind == RE_RUST_RT_REALLOC)
        return re_strbuf_puts(out, "(*mut u8) __rust_realloc(*mut u8, usize, usize, usize)");
    if (kind == RE_RUST_RT_ARC)
        return re_strbuf_puts(out, "Arc::count_update");
    if (kind == RE_RUST_RT_RC)
        return re_strbuf_puts(out, "Rc::count_update");
    if (kind == RE_RUST_RT_DROP)
        return re_strbuf_puts(out, "drop_in_place(*mut u8)");
    if (kind == RE_RUST_RT_CHECK)
        return re_strbuf_puts(out, "overflow_check");
    return false;
}

static bool piece_ok(re_span_t img, uint64_t base, uint64_t at, re_span_t *text) {
    uint64_t ptr = 0;
    uint64_t len = 0;
    if (!re_rd64(img, at, &ptr) || !re_rd64(img, at + 8u, &len))
        return false;
    if (len > 4096u || !re_fatstr(img, ptr, base, (size_t)len, text))
        return false;
    return text->n == 0 || re_utf8_ok(text->p, text->n);
}

static bool put_piece(re_strbuf_t *out, re_span_t text) {
    size_t i;
    for (i = 0; i < text.n; i++) {
        char c = text.p[i];
        if ((c == '"' || c == '\\') && !re_strbuf_putc(out, '\\'))
            return false;
        if (!re_strbuf_putc(out, c))
            return false;
    }
    return true;
}

bool re_rust_fmt_args(re_span_t img, uint64_t base, uint64_t pieces, uint64_t n, re_arena_t *a,
                      re_strbuf_t *out) {
    re_span_t bits[16];
    uint64_t i;
    uint64_t off;
    (void)a;
    if (!out || n == 0 || n > 16u || pieces < base)
        return false;
    off = pieces - base;
    for (i = 0; i < n; i++) {
        if (!piece_ok(img, base, off + i * 16u, &bits[i]))
            return false;
    }
    if (!re_strbuf_puts(out, "/* format_args!(\""))
        return false;
    for (i = 0; i < n; i++) {
        if (i && !re_strbuf_puts(out, "{}"))
            return false;
        if (!put_piece(out, bits[i]))
            return false;
    }
    return re_strbuf_puts(out, "\") */");
}

static bool sig_line(re_str_t line, re_arena_t *a, re_vec_t *out) {
    size_t i;
    re_rust_sig_t row;
    char *name;
    char *proto;
    if (line.n == 0 || line.p[0] == '#')
        return true;
    for (i = 0; i < line.n; i++) {
        if (line.p[i] == '\t')
            break;
    }
    if (i == 0 || i >= line.n || i + 1u >= line.n)
        return false;
    name = re_arena_strndup(a, line.p, i);
    proto = re_arena_strndup(a, line.p + i + 1u, line.n - i - 1u);
    if (!name || !proto)
        return false;
    row.name = re_strn(name, i);
    row.proto = re_strn(proto, line.n - i - 1u);
    return RE_VEC_PUSH(out, a, row);
}

bool re_rust_sig_parse(re_span_t text, re_arena_t *a, re_vec_t *out) {
    size_t i = 0;
    size_t keep;
    if (!out)
        return false;
    if (out->esz != sizeof(re_rust_sig_t))
        re_vec_init(out, sizeof(re_rust_sig_t));
    keep = out->len;
    if (!text.p)
        return false;
    while (i < text.n) {
        size_t start = i;
        re_str_t line;
        while (i < text.n && text.p[i] != '\n')
            i++;
        line = re_strn((const char *)text.p + start, i - start);
        if (line.n && line.p[line.n - 1u] == '\r')
            line.n--;
        if (!sig_line(line, a, out)) {
            re_vec_truncate(out, keep);
            return false;
        }
        if (i < text.n)
            i++;
    }
    return true;
}

bool re_rust_sig_find(const re_vec_t *v, re_str_t name, re_rust_sig_t *out) {
    size_t i;
    if (!v || !out)
        return false;
    for (i = 0; i < RE_VEC_LEN(v); i++) {
        const re_rust_sig_t *s = RE_VEC_PTR(v, re_rust_sig_t, i);
        if (re_str_eq(s->name, name)) {
            *out = *s;
            return true;
        }
    }
    return false;
}
