// re_cdecl.c - a small check that a type string is a C declaration.
// Module: feature (C11).
// Owns: the accept/reject decision for text the user asked to store.
// Depends: re_str. Does not invent a type that is not in the string.
#include "features/type/re_cdecl.h"

static bool ident_char(unsigned char c, bool first) {
    if (c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
        return true;
    return !first && c >= '0' && c <= '9';
}

static bool punct(unsigned char c) {
    return c == ' ' || c == '*' || c == '&' || c == ',' || c == ';';
}

bool re_cdecl_ok(re_str_t text) {
    int paren = 0;
    int brace = 0;
    int brack = 0;
    bool saw = false;
    size_t i;
    text = re_str_trim(text);
    if (text.n == 0 || text.n > 1024u)
        return false;
    for (i = 0; i < text.n; i++) {
        unsigned char c = (unsigned char)text.p[i];
        if (punct(c))
            continue;
        if (c == '(') {
            paren++;
            continue;
        }
        if (c == ')') {
            if (--paren < 0)
                return false;
            continue;
        }
        if (c == '{') {
            brace++;
            continue;
        }
        if (c == '}') {
            if (--brace < 0)
                return false;
            continue;
        }
        if (c == '[') {
            brack++;
            continue;
        }
        if (c == ']') {
            if (--brack < 0)
                return false;
            continue;
        }
        if (!ident_char(c, true))
            return false;
        saw = true;
        while (i + 1u < text.n && ident_char((unsigned char)text.p[i + 1u], false))
            i++;
    }
    return saw && paren == 0 && brace == 0 && brack == 0;
}
