// re_dcx_hoist.c - undoes jump-threaded duplicate calls and folded zero else arms.
// Module: feature (C11).
// Owns: trailing-call hoist on an if/else line range, and else x = 0 restoration.
// Depends: re_dcx_st.h. Exact same trailing callee only; anything else is left alone.
#include "features/dec/struct/re_dcx_st.h"

#include "utils/text/re_str.h"
#include "utils/text/re_strbuf.h"

static bool is_word(char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
}

static size_t last_text(const dx_st_t *s, size_t lo, size_t hi) {
    size_t i = hi;
    while (i > lo) {
        i--;
        if (RE_VEC_PTR(&s->lines, dx_ln_t, i)->s)
            return i;
    }
    return hi;
}

static unsigned n_text(const dx_st_t *s, size_t lo, size_t hi) {
    unsigned n = 0;
    for (size_t i = lo; i < hi; i++)
        if (RE_VEC_PTR(&s->lines, dx_ln_t, i)->s)
            n++;
    return n;
}

static bool call_parts(dx_fn_t *x, const char *s, const char **np, const char **ap) {
    size_t n = 0, a0, a1;
    int depth = 1;
    if (!s)
        return false;
    while (s[n] && is_word(s[n]))
        n++;
    if (!n || s[n] != '(')
        return false;
    a0 = n + 1;
    for (a1 = a0; s[a1] && depth; a1++) {
        if (s[a1] == '(')
            depth++;
        else if (s[a1] == ')')
            depth--;
    }
    if (!a1 || s[a1 - 1] != ')' || s[a1] != ';')
        return false;
    *np = dx_text(x->a, 0, 8, "%.*s", (int)n, s).s;
    *ap = dx_text(x->a, 0, 8, "%.*s", (int)(a1 - 1 - a0), s + a0).s;
    return true;
}

static unsigned nargs(const char *args) {
    unsigned n = 0, depth = 0;
    if (!args || !args[0])
        return 0;
    n = 1;
    for (const char *p = args; *p; p++) {
        if (*p == '(')
            depth++;
        else if (*p == ')')
            depth--;
        else if (*p == ',' && !depth)
            n++;
    }
    return n;
}

static const char *nth_arg(dx_fn_t *x, const char *args, unsigned want) {
    unsigned at = 0, depth = 0;
    const char *a = args, *p;
    while (*a == ' ')
        a++;
    for (p = a; *p; p++) {
        if (*p == '(')
            depth++;
        else if (*p == ')')
            depth--;
        else if ((*p == ',' && !depth) || !p[1]) {
            const char *e = (*p == ',') ? p : p + 1;
            while (e > a && e[-1] == ' ')
                e--;
            if (at == want)
                return dx_text(x->a, 0, 8, "%.*s", (int)(e - a), a).s;
            at++;
            a = p + 1;
            while (*a == ' ')
                a++;
            p = a - 1;
        }
    }
    return NULL;
}

static const char *join_args(dx_fn_t *x, const char *args, unsigned i, const char *with) {
    unsigned n = nargs(args);
    re_strbuf_t b;
    re_strbuf_init(&b, x->a);
    for (unsigned k = 0; k < n; k++) {
        const char *a = k == i ? with : nth_arg(x, args, k);
        if (k) {
            re_strbuf_putc(&b, ',');
            re_strbuf_putc(&b, ' ');
        }
        re_strbuf_puts(&b, a ? a : "");
    }
    return b.p;
}

static const char *rewrite_line(dx_fn_t *x, const char *src, const char *old, const char *neu) {
    re_strbuf_t b;
    size_t ol = 0;
    re_strbuf_init(&b, x->a);
    while (old[ol])
        ol++;
    const char *end = src + re_str(src).n;
    for (const char *p = src; *p;) {
        // Only where a whole name still fits: past the end is somebody else's memory.
        if (ol && ol <= (size_t)(end - p) && re_str_eq(re_strn(p, ol), re_strn(old, ol))) {
            char prev = p > src ? p[-1] : 0, next = p[ol];
            if (!is_word(prev) && !is_word(next)) {
                re_strbuf_puts(&b, neu);
                p += ol;
                continue;
            }
        }
        re_strbuf_putc(&b, *p++);
    }
    return b.p;
}

static void rewrite_range(dx_st_t *s, size_t lo, size_t hi, const char *old, const char *neu) {
    for (size_t i = lo; i < hi; i++) {
        dx_ln_t *ln = RE_VEC_PTR(&s->lines, dx_ln_t, i);
        if (ln->s)
            ln->s = rewrite_line(s->x, ln->s, old, neu);
    }
}

static size_t find_brace(const dx_st_t *s, size_t from, size_t n) {
    while (from < n && !(RE_VEC_PTR(&s->lines, dx_ln_t, from)->s &&
                         re_str_eq_cstr(re_str(RE_VEC_PTR(&s->lines, dx_ln_t, from)->s), "}")))
        from++;
    return from;
}

static void flip_ne_cond(dx_st_t *s, size_t at) {
    const char *cond = RE_VEC_PTR(&s->lines, dx_ln_t, at)->s;
    re_strbuf_t b;
    re_str_t c;
    long k;
    if (!cond || re_str_find(re_str(cond), re_str(" != "), 0) < 0)
        return;
    c = re_str(cond);
    k = re_str_find(c, re_str(" != "), 0);
    re_strbuf_init(&b, s->x->a);
    re_strbuf_append(&b, c.p, (size_t)k);
    re_strbuf_puts(&b, " == ");
    re_strbuf_puts(&b, c.p + (size_t)k + 4);
    RE_VEC_PTR(&s->lines, dx_ln_t, at)->s = b.p;
}

static void invert_empty_then(dx_st_t *s, size_t at, size_t then1) {
    flip_ne_cond(s, at);
    RE_VEC_PTR(&s->lines, dx_ln_t, then1)->s = NULL;
    RE_VEC_PTR(&s->lines, dx_ln_t, then1 + 1)->s = NULL;
    RE_VEC_PTR(&s->lines, dx_ln_t, then1 + 2)->s = NULL;
}

// Truncate both arg lists to the shorter length (shared prefix).
static void same_prefix(dx_fn_t *x, const char **ta, const char **fa, unsigned *nt, unsigned *nf) {
    unsigned m, i;
    const char *ta0, *fa0;
    re_strbuf_t tb, fb;
    if (*nt == *nf)
        return;
    m = *nt < *nf ? *nt : *nf;
    ta0 = *ta;
    fa0 = *fa;
    re_strbuf_init(&tb, x->a);
    re_strbuf_init(&fb, x->a);
    for (i = 0; i < m; i++) {
        const char *a = nth_arg(x, ta0, i), *c = nth_arg(x, fa0, i);
        if (i) {
            re_strbuf_puts(&tb, ", ");
            re_strbuf_puts(&fb, ", ");
        }
        re_strbuf_puts(&tb, a ? a : "");
        re_strbuf_puts(&fb, c ? c : "");
    }
    *ta = tb.p;
    *fa = fb.p;
    *nt = *nf = m;
}

// if (...) { then } else { else } starting at at. Hoist a shared trailing call.
void dx_hoist_if_lines(dx_st_t *s, size_t at, uint16_t ind) {
    dx_fn_t *x = s->x;
    size_t n = RE_VEC_LEN(&s->lines), then0, then1, else0, else1, lt, le, i;
    const char *tn, *ta, *fn, *fa, *keep = NULL, *drop = NULL;
    unsigned nt, nf, diff = 0, di = 0;
    dx_ln_t *li = n < at + 6 ? NULL : RE_VEC_PTR(&s->lines, dx_ln_t, at);
    if (!li || !li->s || li->s[0] != 'i' || li->s[1] != 'f')
        return;
    then0 = at + 2;
    then1 = find_brace(s, then0, n);
    if (then1 + 3 >= n || !RE_VEC_PTR(&s->lines, dx_ln_t, then1 + 1)->s ||
        !re_str_eq_cstr(re_str(RE_VEC_PTR(&s->lines, dx_ln_t, then1 + 1)->s), "else"))
        return;
    else0 = then1 + 3;
    else1 = find_brace(s, else0, n);
    if (else1 >= n)
        return;
    lt = last_text(s, then0, then1);
    le = last_text(s, else0, else1);
    if (lt >= then1 || le >= else1)
        return;
    if (!call_parts(x, RE_VEC_PTR(&s->lines, dx_ln_t, lt)->s, &tn, &ta) ||
        !call_parts(x, RE_VEC_PTR(&s->lines, dx_ln_t, le)->s, &fn, &fa) ||
        !re_str_eq_cstr(re_str(tn), fn))
        return;
    nt = nargs(ta);
    nf = nargs(fa);
    if (!nt || !nf)
        return;
    same_prefix(x, &ta, &fa, &nt, &nf);
    for (i = 0; i < nt; i++) {
        const char *a = nth_arg(x, ta, (unsigned)i), *c = nth_arg(x, fa, (unsigned)i);
        if (!a || !c || !re_str_eq_cstr(re_str(a), c)) {
            diff++;
            di = (unsigned)i;
            keep = a;
            drop = c;
        }
    }
    if (diff > 1 || (diff == 1 && (!keep || !drop)))
        return;
    if (diff == 1) {
        rewrite_range(s, else0, else1, drop, keep);
        fa = join_args(x, fa, di, keep);
    }
    RE_VEC_PTR(&s->lines, dx_ln_t, lt)->s = NULL;
    RE_VEC_PTR(&s->lines, dx_ln_t, le)->s = NULL;
    if (n_text(s, then0, then1) == 0 && n_text(s, else0, else1) > 0)
        invert_empty_then(s, at, then1);
    dx_line(s, ind, dx_text(x->a, 0, 8, "%s(%s);", tn, diff ? fa : ta).s, 0);
}

static void insert_else_zero(dx_st_t *s, size_t body1, uint16_t ind, const char *lhs) {
    dx_fn_t *x = s->x;
    size_t n = RE_VEC_LEN(&s->lines), tail = n - (body1 + 1), k;
    dx_ln_t el = {"else", 0, ind, 0}, br = {"{", 0, ind, 0}, as, cl = {"}", 0, ind, 0};
    dx_ln_t *saved = (dx_ln_t *)re_arena_alloc(x->a, (tail + 1) * sizeof(dx_ln_t));
    if (!saved)
        return;
    as.s = dx_text(x->a, 0, 8, "%s = 0;", lhs).s;
    as.va = 0;
    as.ind = (uint16_t)(ind + 1);
    as.label = 0;
    for (k = 0; k < tail; k++)
        saved[k] = *RE_VEC_PTR(&s->lines, dx_ln_t, body1 + 1 + k);
    s->lines.len = body1 + 1;
    RE_VEC_PUSH(&s->lines, x->a, el);
    RE_VEC_PUSH(&s->lines, x->a, br);
    RE_VEC_PUSH(&s->lines, x->a, as);
    RE_VEC_PUSH(&s->lines, x->a, cl);
    for (k = 0; k < tail; k++)
        RE_VEC_PUSH(&s->lines, x->a, saved[k]);
}

// if (x != 0) { x = f(x); }  ->  also emit else { x = 0; }.
void dx_restore_zero_else(dx_st_t *s, size_t at, uint16_t ind) {
    size_t n = RE_VEC_LEN(&s->lines), body0, body1, lt, ln = 0;
    const char *cond, *stmt, *lhs, *name, *args;
    dx_ln_t *li = n < at + 4 ? NULL : RE_VEC_PTR(&s->lines, dx_ln_t, at);
    if (!li || !li->s || li->s[0] != 'i' || re_str_find(re_str(li->s), re_str(" != "), 0) < 0)
        return;
    cond = li->s;
    body0 = at + 2;
    body1 = find_brace(s, body0, n);
    if (body1 >= n)
        return;
    if (body1 + 1 < n) {
        const char *nx = RE_VEC_PTR(&s->lines, dx_ln_t, body1 + 1)->s;
        if (nx && re_str_eq_cstr(re_str(nx), "else"))
            return;
    }
    if (n_text(s, body0, body1) != 1)
        return;
    lt = last_text(s, body0, body1);
    stmt = RE_VEC_PTR(&s->lines, dx_ln_t, lt)->s;
    if (!stmt)
        return;
    while (stmt[ln] && is_word(stmt[ln]))
        ln++;
    if (!ln || stmt[ln] != ' ' || stmt[ln + 1] != '=' || stmt[ln + 2] != ' ')
        return;
    lhs = dx_text(s->x->a, 0, 8, "%.*s", (int)ln, stmt).s;
    if (!call_parts(s->x, stmt + ln + 3, &name, &args) ||
        re_str_find(re_str(cond), re_str(lhs), 0) < 0)
        return;
    (void)name;
    (void)args;
    insert_else_zero(s, body1, ind, lhs);
}
