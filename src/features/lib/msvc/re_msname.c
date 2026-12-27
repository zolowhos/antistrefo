// re_msname.c - the names inside a Microsoft decorated symbol.
// Module: feature (C11).
// Owns: scope chains, template names, operators, and the name back references.
// Depends: re_ms.h. A scope local to a function is refused, so its symbol stays raw.
#include "features/lib/msvc/re_ms.h"

#include <string.h>

typedef struct {
    const char *code;
    const char *text;
} op_t;

static const op_t kOps[] = {
    {"2", "operator new"},
    {"3", "operator delete"},
    {"4", "operator="},
    {"5", "operator>>"},
    {"6", "operator<<"},
    {"7", "operator!"},
    {"8", "operator=="},
    {"9", "operator!="},
    {"A", "operator[]"},
    {"C", "operator->"},
    {"D", "operator*"},
    {"E", "operator++"},
    {"F", "operator--"},
    {"G", "operator-"},
    {"H", "operator+"},
    {"I", "operator&"},
    {"J", "operator->*"},
    {"K", "operator/"},
    {"L", "operator%"},
    {"M", "operator<"},
    {"N", "operator<="},
    {"O", "operator>"},
    {"P", "operator>="},
    {"Q", "operator,"},
    {"R", "operator()"},
    {"S", "operator~"},
    {"T", "operator^"},
    {"U", "operator|"},
    {"V", "operator&&"},
    {"W", "operator||"},
    {"X", "operator*="},
    {"Y", "operator+="},
    {"Z", "operator-="},
    {"_0", "operator/="},
    {"_1", "operator%="},
    {"_2", "operator>>="},
    {"_3", "operator<<="},
    {"_4", "operator&="},
    {"_5", "operator|="},
    {"_6", "operator^="},
    {"_E", "`vector deleting destructor'"},
    {"_G", "`scalar deleting destructor'"},
    {"_U", "operator new[]"},
    {"_V", "operator delete[]"},
};

re_str_t re_ms_cat(re_ms_t *m, const re_str_t *parts, size_t n) {
    size_t total = 0;
    size_t w = 0;
    char *buf;
    for (size_t i = 0; m->ok && i < n; i++) {
        total += parts[i].n;
        m->ok = total <= RE_DEMANGLE_MAX && total <= m->left;
    }
    buf = m->ok ? (char *)re_arena_alloc(m->a, total + 1u) : NULL;
    if (!buf)
        return re_ms_fail(m);
    m->left -= total;
    for (size_t i = 0; i < n; i++) {
        if (parts[i].n)
            memcpy(buf + w, parts[i].p, parts[i].n);
        w += parts[i].n;
    }
    buf[w] = '\0';
    return re_strn(buf, w);
}

re_str_t re_ms_list(re_ms_t *m, const re_str_t *items, size_t n) {
    re_str_t parts[RE_MS_ITEMS * 2u];
    size_t k = 0;
    if (n > RE_MS_ITEMS)
        return re_ms_fail(m);
    for (size_t i = 0; i < n; i++) {
        if (i)
            parts[k++] = re_str(", ");
        parts[k++] = items[i];
    }
    return re_ms_cat(m, parts, k);
}

static re_str_t remember(re_ms_t *m, re_str_t name) {
    for (unsigned i = 0; i < m->n_names; i++) {
        if (re_str_eq(m->names[i], name))
            return name;
    }
    if (m->ok && m->n_names < RE_MS_BACKREFS)
        m->names[m->n_names++] = name;
    return name;
}

static re_str_t ident(re_ms_t *m) {
    const char *start = m->p;
    re_str_t s;
    while (m->p < m->end && *m->p != '@') {
        if (*m->p == '?' || (unsigned char)*m->p <= 0x20u)
            return re_ms_fail(m);
        m->p++;
    }
    s = re_strn(start, (size_t)(m->p - start));
    return s.n && re_ms_eat(m, "@") ? s : re_ms_fail(m);
}

static re_str_t recalled(re_ms_t *m) {
    unsigned k = (unsigned)(re_ms_peek(m) - '0');
    if (k >= m->n_names)
        return re_ms_fail(m);
    m->p++;
    return m->names[k];
}

static bool at_digit(const re_ms_t *m) {
    char c = re_ms_peek(m);
    return c >= '0' && c <= '9';
}

static re_str_t template_name(re_ms_t *m) {
    re_ms_t outer = *m;
    re_str_t parts[4];
    re_str_t text;
    if (m->depth >= RE_MS_DEPTH)
        return re_ms_fail(m);
    m->depth++;
    m->n_names = 0;
    m->n_types = 0;
    parts[0] = remember(m, ident(m));
    parts[1] = re_str("<");
    parts[2] = re_ms_template_args(m);
    parts[3] = re_str(">");
    text = re_ms_cat(m, parts, 4);
    outer.p = m->p;
    outer.ok = m->ok;
    outer.left = m->left;
    *m = outer;
    return text;
}

static re_str_t piece(re_ms_t *m) {
    if (at_digit(m))
        return recalled(m);
    if (re_ms_eat(m, "?$"))
        return remember(m, template_name(m));
    if (re_ms_eat(m, "?A")) {
        while (m->p < m->end && *m->p != '@')
            m->p++;
        return re_ms_eat(m, "@") ? remember(m, re_str("`anonymous namespace'")) : re_ms_fail(m);
    }
    return remember(m, ident(m));
}

static size_t scopes(re_ms_t *m, re_str_t *out) {
    size_t n = 0;
    while (m->ok && !re_ms_eat(m, "@")) {
        if (n == RE_MS_ITEMS / 2u) {
            m->ok = false;
            break;
        }
        out[n++] = piece(m);
    }
    return n;
}

static re_str_t qualified(re_ms_t *m, const re_str_t *outer, size_t n, re_str_t leaf) {
    re_str_t parts[RE_MS_ITEMS + 1u];
    size_t k = 0;
    for (size_t i = n; i > 0; i--) {
        parts[k++] = outer[i - 1u];
        parts[k++] = re_str("::");
    }
    parts[k++] = leaf;
    return re_ms_cat(m, parts, k);
}

re_str_t re_ms_type_name(re_ms_t *m) {
    re_str_t outer[RE_MS_ITEMS / 2u];
    re_str_t leaf = piece(m);
    size_t n = scopes(m, outer);
    return qualified(m, outer, n, leaf);
}

static re_str_t special(re_ms_t *m) {
    re_str_t outer[RE_MS_ITEMS / 2u];
    re_str_t leaf[2] = {{NULL, 0}, {NULL, 0}};
    bool dtor = re_ms_eat(m, "1");
    bool ctor = !dtor && re_ms_eat(m, "0");
    size_t n;
    for (size_t i = 0; !dtor && !ctor && !leaf[1].n && i < sizeof(kOps) / sizeof(kOps[0]); i++) {
        if (re_ms_eat(m, kOps[i].code))
            leaf[1] = re_str(kOps[i].text);
    }
    if (!dtor && !ctor && !leaf[1].n)
        return re_ms_fail(m);
    n = scopes(m, outer);
    if ((dtor || ctor) && (!m->ok || !n))
        return re_ms_fail(m);
    if (dtor || ctor) {
        leaf[0] = re_str(dtor ? "~" : "");
        leaf[1] = outer[0];
    }
    return qualified(m, outer, n, re_ms_cat(m, leaf, 2));
}

re_str_t re_ms_symbol_name(re_ms_t *m) {
    re_str_t outer[RE_MS_ITEMS / 2u];
    re_str_t leaf;
    size_t n;
    if (!re_ms_eat(m, "?"))
        return re_ms_fail(m);
    if (re_ms_eat(m, "?$"))
        leaf = template_name(m);
    else if (re_ms_eat(m, "?"))
        return special(m);
    else
        leaf = remember(m, ident(m));
    n = scopes(m, outer);
    return qualified(m, outer, n, leaf);
}
