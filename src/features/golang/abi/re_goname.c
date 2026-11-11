// re_goname.c - split a Go symbol without repairing an obfuscated one.
// Module: feature (C11).
// Owns: package boundary, method receiver, and the garble flag.
// Depends: re_goname.h, re_str. The flag is a mark, not a recovered name.
#include "features/golang/abi/re_goname.h"

static bool component_obf(re_str_t s) {
    size_t i;
    bool up = false;
    bool lo = false;
    bool digit = false;
    if (s.n >= 1 && s.p[0] == '*')
        s = re_strn(s.p + 1, s.n - 1);
    if (s.n < 8)
        return false;
    for (i = 0; i < s.n; i++) {
        char c = s.p[i];
        if (c == '_')
            return false;
        if (c >= 'A' && c <= 'Z')
            up = true;
        else if (c >= 'a' && c <= 'z')
            lo = true;
        else if (c >= '0' && c <= '9')
            digit = true;
        else
            return false;
    }
    return up && lo && digit;
}

static bool any_obf(re_str_t name) {
    size_t i = 0;
    while (i < name.n) {
        size_t start = i;
        re_str_t part;
        while (i < name.n && name.p[i] != '.' && name.p[i] != '/' && name.p[i] != '(' &&
               name.p[i] != ')')
            i++;
        part = re_strn(name.p + start, i - start);
        if (component_obf(part))
            return true;
        if (i < name.n)
            i++;
    }
    return false;
}

void re_go_name_split(re_str_t name, re_go_name_t *out) {
    size_t slash = 0;
    size_t dot = 0;
    size_t i;
    bool saw_slash = false;
    long paren;
    if (!out)
        return;
    out->pkg = re_str("");
    out->recv = re_str("");
    out->fn = name;
    out->flags = 0;
    if (name.n == 0)
        return;
    for (i = 0; i < name.n; i++) {
        if (name.p[i] == '/') {
            slash = i;
            saw_slash = true;
        }
    }
    for (i = saw_slash ? slash + 1u : 0; i < name.n; i++) {
        if (name.p[i] == '.') {
            dot = i;
            break;
        }
    }
    if (dot != 0 || (name.n && name.p[0] == '.')) {
        out->pkg = re_strn(name.p, dot);
        out->fn = re_strn(name.p + dot + 1, name.n - dot - 1);
    }
    paren = re_str_find_cstr(out->fn, "(", 0);
    if (paren >= 0) {
        long end = re_str_find_cstr(out->fn, ")", (size_t)paren);
        out->flags |= RE_GO_NF_METHOD;
        if (end > paren)
            out->recv = re_strn(out->fn.p + paren + 1, (size_t)(end - paren - 1));
        if (end >= 0 && (size_t)end + 1u < out->fn.n && out->fn.p[end + 1] == '.')
            out->fn = re_strn(out->fn.p + end + 2, out->fn.n - (size_t)end - 2u);
    } else {
        long d2 = re_str_find_cstr(out->fn, ".", 0);
        if (d2 > 0) {
            out->flags |= RE_GO_NF_METHOD;
            out->recv = re_strn(out->fn.p, (size_t)d2);
            out->fn = re_strn(out->fn.p + d2 + 1, out->fn.n - (size_t)d2 - 1u);
        }
    }
    if (re_str_find_cstr(name, "type..eq", 0) >= 0 || re_str_find_cstr(name, "type..hash", 0) >= 0)
        out->flags |= RE_GO_NF_GENERATED;
    if (re_str_find_cstr(name, "go.shape.", 0) >= 0 || re_str_find_cstr(name, "[", 0) >= 0)
        out->flags |= RE_GO_NF_GENERIC;
    if (any_obf(name))
        out->flags |= RE_GO_NF_OBFUSCATED;
}
