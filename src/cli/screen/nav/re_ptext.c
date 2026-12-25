// re_ptext.c - scans decompiled text for names worth following.
// Module: cli (C11).
// Owns: re_ptext.h.
// Depends: re_ptext.h. A word that resolves to nothing, or to several things, is text.
#include "cli/screen/nav/re_ptext.h"

#include "utils/tui/re_tui.h"
#include "cli/screen/nav/re_itext.h"

static bool word_start(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '?' || c == '$' ||
           c == '@';
}

// The end of the word at s. Two colons belong to a C++ name, one ends a label.
static size_t word_len(const char *s) {
    size_t n = 0;
    while (word_start(s[n]) || (s[n] >= '0' && s[n] <= '9') ||
           (s[n] == ':' && s[n + 1] == ':' && word_start(s[n + 2])) ||
           (n && s[n] == ':' && s[n - 1] == ':' && word_start(s[n + 1])))
        n++;
    return n;
}

static size_t string_len(const char *s) {
    size_t n = 1;
    while (s[n] && s[n] != s[0])
        n += s[n] == '\\' && s[n + 1] ? 2u : 1u;
    return s[n] ? n + 1u : n;
}

long re_ptext_label(const char *const *line, size_t n, const char *name, size_t len) {
    for (size_t i = 0; i < n; i++) {
        re_str_t t = re_str_trim(re_str(line[i] ? line[i] : ""));
        if (t.n == len + 1u && t.p[len] == ':' && re_str_eq(re_strn(t.p, len), re_strn(name, len)))
            return (long)i;
    }
    return -1;
}

static bool is_goto(const char *line, size_t at) {
    re_str_t before = re_str_trim(re_strn(line, at));
    return re_str_ends_cstr(before, "goto");
}

static void put_word(re_rb_t *rb, const re_ptext_t *p, const char *line, size_t at, size_t n) {
    uint64_t va = 0;
    if (is_goto(line, at)) {
        long to = re_ptext_label(p->line, p->n, line + at, n);
        if (to >= 0)
            re_rb_span(rb, line + at, n, (uint8_t)RE_ST_ACCENT, (uint8_t)RE_LK_LINE, (uint64_t)to);
        else
            re_rb_put(rb, line + at, n);
        return;
    }
    if (!re_nameidx_find(p->names, p->an, p->in, line + at, n, &va) || va == p->self) {
        re_rb_put(rb, line + at, n);
        return;
    }
    re_rb_span(rb, line + at, n, re_target_style(re_target_of(p->an, va).kind), (uint8_t)RE_LK_ADDR,
               va);
}

re_rline_t re_ptext_line(re_rb_t *rb, const re_ptext_t *p, size_t i) {
    const char *s = i < p->n && p->line[i] ? p->line[i] : "";
    size_t at = 0;
    while (s[at]) {
        size_t n = 1;
        if (s[at] == '/' && s[at + 1] == '/') {
            re_rb_puts(rb, s + at);
            break;
        }
        if (s[at] == '"' || s[at] == '\'') {
            n = string_len(s + at);
        } else if (s[at] >= '0' && s[at] <= '9') {
            while (word_start(s[at + n]) || (s[at + n] >= '0' && s[at + n] <= '9'))
                n++; // 0x1F and 10u are numbers, not names
        } else if (word_start(s[at])) {
            n = word_len(s + at);
            put_word(rb, p, s, at, n);
            at += n;
            continue;
        }
        re_rb_put(rb, s + at, n);
        at += n;
    }
    return re_rb_end(rb, (uint8_t)RE_ST_NONE, 0);
}
