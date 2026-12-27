// re_mstype.c - the types inside a Microsoft decorated symbol.
// Module: feature (C11).
// Owns: basic types, pointers and references, template arguments, and parameter lists.
// Depends: re_ms.h. Pointers to functions, members and arrays are refused.
#include "features/lib/msvc/re_ms.h"

#include <stdint.h>

#define NUMBER_DIGITS 16u

static const char *const kBasic[26] = {
    NULL,
    NULL,
    "signed char",
    "char",
    "unsigned char",
    "short",
    "unsigned short",
    "int",
    "unsigned int",
    "long",
    "unsigned long",
    NULL,
    "float",
    "double",
    "long double",
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    "void",
    NULL,
    NULL,
};

static const char *const kExtended[26] = {
    NULL,
    NULL,
    NULL,
    "__int8",
    "unsigned __int8",
    "__int16",
    "unsigned __int16",
    "__int32",
    "unsigned __int32",
    "__int64",
    "unsigned __int64",
    "__int128",
    "unsigned __int128",
    "bool",
    NULL,
    NULL,
    "char8_t",
    NULL,
    "char16_t",
    NULL,
    "char32_t",
    NULL,
    "wchar_t",
    NULL,
    NULL,
    NULL,
};

static const char *const kCv[4] = {"", " const", " volatile", " const volatile"};

static re_str_t basic(re_ms_t *m, const char *const *table) {
    char c = re_ms_peek(m);
    const char *name = c >= 'A' && c <= 'Z' ? table[c - 'A'] : NULL;
    if (!name)
        return re_ms_fail(m);
    m->p++;
    return re_str(name);
}

static re_str_t cv(re_ms_t *m) {
    char c = re_ms_peek(m);
    if (c < 'A' || c > 'D')
        return re_ms_fail(m);
    m->p++;
    return re_str(kCv[c - 'A']);
}

static re_str_t with_cv(re_ms_t *m, const char *tail) {
    re_str_t parts[3];
    parts[1] = cv(m);
    parts[0] = re_ms_type(m);
    parts[2] = re_str(tail);
    if (parts[1].n && re_str_ends(parts[0], parts[1]))
        parts[1] = re_str("");
    return re_ms_cat(m, parts, 3);
}

static re_str_t pointer(re_ms_t *m, const char *tail) {
    while (re_ms_eat(m, "E") || re_ms_eat(m, "F") || re_ms_eat(m, "I")) {
    }
    return with_cv(m, tail);
}

static re_str_t enumeration(re_ms_t *m) {
    char c = re_ms_peek(m);
    if (c < '0' || c > '7')
        return re_ms_fail(m);
    m->p++;
    return re_ms_type_name(m);
}

static re_str_t read_type(re_ms_t *m) {
    static const struct {
        const char *code;
        const char *tail;
    } kPointers[] = {
        {"$$Q", " &&"},    {"A", " &"},          {"B", " & volatile"},       {"P", " *"},
        {"Q", " * const"}, {"R", " * volatile"}, {"S", " * const volatile"},
    };
    for (size_t i = 0; i < sizeof(kPointers) / sizeof(kPointers[0]); i++) {
        if (re_ms_eat(m, kPointers[i].code))
            return pointer(m, kPointers[i].tail);
    }
    if (re_ms_eat(m, "$$T"))
        return re_str("std::nullptr_t");
    if (re_ms_eat(m, "$$C") || re_ms_eat(m, "?"))
        return with_cv(m, "");
    if (re_ms_eat(m, "T") || re_ms_eat(m, "U") || re_ms_eat(m, "V"))
        return re_ms_type_name(m);
    if (re_ms_eat(m, "W"))
        return enumeration(m);
    if (re_ms_eat(m, "_"))
        return basic(m, kExtended);
    return basic(m, kBasic);
}

re_str_t re_ms_type(re_ms_t *m) {
    re_str_t s;
    if (m->depth >= RE_MS_DEPTH)
        return re_ms_fail(m);
    m->depth++;
    s = read_type(m);
    m->depth--;
    return s;
}

static re_str_t number(re_ms_t *m) {
    char digits[24];
    size_t at = sizeof(digits);
    uint64_t v = 0;
    unsigned n = 0;
    re_str_t parts[2];
    char c;
    parts[0] = re_str(re_ms_eat(m, "?") ? "-" : "");
    c = re_ms_peek(m);
    if (c >= '0' && c <= '9') {
        v = (uint64_t)(c - '0') + 1u;
        m->p++;
    } else {
        for (; c >= 'A' && c <= 'P' && n < NUMBER_DIGITS; n++) {
            v = (v << 4) | (uint64_t)(c - 'A');
            m->p++;
            c = re_ms_peek(m);
        }
        if (!n || !re_ms_eat(m, "@"))
            return re_ms_fail(m);
    }
    do {
        digits[--at] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v);
    parts[1] = re_strn(digits + at, sizeof(digits) - at);
    return re_ms_cat(m, parts, 2);
}

re_str_t re_ms_template_args(re_ms_t *m) {
    re_str_t items[RE_MS_ITEMS];
    size_t n = 0;
    while (m->ok && !re_ms_eat(m, "@")) {
        if (re_ms_eat(m, "$$V") || re_ms_eat(m, "$$Z") || re_ms_eat(m, "$$$V") ||
            re_ms_eat(m, "$S"))
            continue;
        if (n == RE_MS_ITEMS)
            return re_ms_fail(m);
        items[n++] = re_ms_eat(m, "$0") ? number(m) : re_ms_type(m);
    }
    return re_ms_list(m, items, n);
}

static re_str_t parameter(re_ms_t *m) {
    const char *start = m->p;
    char c = re_ms_peek(m);
    re_str_t s;
    if (c >= '0' && c <= '9') {
        unsigned k = (unsigned)(c - '0');
        m->p++;
        return k < m->n_types ? m->types[k] : re_ms_fail(m);
    }
    s = re_ms_type(m);
    if (m->ok && m->p - start > 1 && m->n_types < RE_MS_BACKREFS)
        m->types[m->n_types++] = s;
    return s;
}

re_str_t re_ms_params(re_ms_t *m) {
    re_str_t items[RE_MS_ITEMS];
    size_t n = 0;
    if (re_ms_eat(m, "X"))
        return re_str("");
    while (m->ok && !re_ms_eat(m, "@")) {
        if (n == RE_MS_ITEMS)
            return re_ms_fail(m);
        if (re_ms_eat(m, "Z")) {
            items[n++] = re_str("...");
            break;
        }
        items[n++] = parameter(m);
    }
    return n ? re_ms_list(m, items, n) : re_ms_fail(m);
}
