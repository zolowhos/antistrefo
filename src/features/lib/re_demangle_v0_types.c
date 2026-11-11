// re_demangle_v0_types.c - the v0 reader's type side: types, consts, argument lists.
// Module: feature (C11).
// Owns: every production of the grammar that describes a type rather than a path.
// Depends: re_demangle_v0.h. A tag this half does not implement is refused, so a type it
//           prints is one it read rather than one it guessed at.
#include "features/lib/re_demangle_v0.h"

// The basic types, one letter each, in letter order so a lookup is an index. The gaps are
// letters the format does not use as a type, and a gap is refused rather than printed as
// something: a letter this table has no name for is not a name.
static const char *const kBasic[26] = {
    "i8",   "bool", "char", "f64", "str", "f32", NULL,  "u8", "isize", "usize", NULL,  "i32", "u32",
    "i128", "u128", "_",    NULL,  NULL,  "i16", "u16", "()", "...",   NULL,    "i64", "u64", "!",
};

// const-data: an optional sign, hex digits, and an underscore. The value is kept as text
// as well as a number because the number does not always fit, and printing a truncated
// one would be a wrong value rather than a refused one.
typedef struct {
    bool negative;
    bool any;
    uint64_t value;
    bool fits;
    const uint8_t *digits;
    size_t n_digits;
} v0_const_t;

static bool const_data(re_v0_t *v, v0_const_t *out) {
    uint64_t acc = 0;
    size_t start;
    out->negative = re_v0_eat(v, 'n');
    out->any = false;
    out->value = 0;
    out->fits = true;
    out->digits = v->p + v->pos;
    start = v->pos;
    while (v->pos < v->n && v->p[v->pos] != '_') {
        uint8_t c = v->p[v->pos];
        uint64_t d;
        if (c >= '0' && c <= '9')
            d = (uint64_t)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (uint64_t)(c - 'a') + 10u;
        else {
            v->bad = true;
            return false;
        }
        if (out->fits) {
            if (acc > (0xffffffffffffffffull - d) / 16u)
                out->fits = false;
            else
                acc = acc * 16u + d;
        }
        v->pos++;
        out->any = true;
    }
    if (!re_v0_eat(v, '_'))
        return false;
    out->n_digits = v->pos - 1u - start;
    out->value = acc;
    return true;
}

// A const prints as its value for the types whose value a reader can use, and as the
// digits the linker wrote for anything else. Printing nothing is not an option: an
// argument that silently disappears reads as an argument that is not there.
static bool const_print(re_v0_t *v, uint8_t type_tag, const v0_const_t *c) {
    if (!c->any)
        return re_v0_puts(v, "0");
    if (type_tag == (uint8_t)'b')
        return re_v0_puts(v, c->value == 0 ? "false" : "true");
    if (c->negative && !re_v0_putc(v, '-'))
        return false;
    if (!c->fits || type_tag == 0 || c->n_digits == 0)
        return re_v0_putn(v, c->digits, c->n_digits);
    return re_v0_put_u64(v, c->value);
}

// const: a type and its data, a placeholder, or a backref to an earlier one.
bool re_v0_const(re_v0_t *v) {
    uint64_t raw = 0;
    uint64_t target;
    size_t keep;
    uint8_t tag;
    v0_const_t c;
    if (re_v0_eat(v, 'p')) {
        v->value = false;
        return re_v0_putc(v, '_');
    }
    if (re_v0_peek(v) == 'B') {
        size_t bpos = v->pos;
        v->pos++;
        if (!re_v0_base62(v, &raw))
            return false;
        target = raw + v->base;
        keep = v->pos;
        if (target >= v->n || target >= bpos) {
            v->bad = true;
            return false;
        }
        v->pos = (size_t)target;
        if (!re_v0_const(v)) {
            v->pos = keep;
            return false;
        }
        v->pos = keep;
        return true;
    }
    tag = re_v0_peek(v);
    // The type is what the value is, and the generic argument prints the value. Printing
    // the type as well would turn 42 into i3242.
    {
        bool shown = v->skip;
        bool ok;
        v->skip = true;
        ok = re_v0_type(v) && const_data(v, &c);
        v->skip = shown;
        if (!ok)
            return false;
    }
    return const_print(v, tag, &c);
}

// A reference or a pointer. The lifetime is not displayed for the erased case, which is
// what Rust prints for a reference whose lifetime does not matter.
bool re_v0_ref_type(re_v0_t *v, const char *prefix, bool lifetime_optional) {
    uint64_t idx = 0;
    bool has_lifetime = lifetime_optional && re_v0_peek(v) == 'L';
    if (has_lifetime && !re_v0_lifetime(v, &idx))
        return false;
    if (!re_v0_puts(v, prefix))
        return false;
    if (has_lifetime && idx != 0 && (!re_v0_lifetime_print(v, idx) || !re_v0_putc(v, ' ')))
        return false;
    v->value = false;
    return re_v0_type(v);
}

// A tuple: the fields in order, comma separated. An empty tuple is encoded as a basic type
// instead, so an empty list here is refused rather than printed as something.
static bool tuple_type(re_v0_t *v) {
    unsigned n = 0;
    if (!re_v0_putc(v, '('))
        return false;
    while (re_v0_peek(v) != 'E') {
        if (n && !re_v0_puts(v, ", "))
            return false;
        v->value = false;
        if (!re_v0_type(v))
            return false;
        n++;
    }
    v->pos++; // 'E'
    // A one-element tuple is a tuple only because of its trailing comma: the same text
    // without it is a parenthesized type, which in Rust is not a tuple at all.
    if (n == 1 && !re_v0_putc(v, ','))
        return false;
    return re_v0_putc(v, ')');
}

static bool array_type(re_v0_t *v, bool sized) {
    if (!re_v0_putc(v, '['))
        return false;
    v->value = false;
    if (!re_v0_type(v))
        return false;
    if (!sized)
        return re_v0_putc(v, ']');
    if (!re_v0_puts(v, "; ") || !re_v0_const(v))
        return false;
    return re_v0_putc(v, ']');
}

// A generic argument list. A value path separates its arguments with "::", a type path
// does not, because that is the difference between a call to a generic function and the
// name of a generic type.
bool re_v0_generic_args(re_v0_t *v) {
    bool value = false;
    unsigned n = 0;
    uint64_t idx = 0;
    v->pos++; // 'I'
    if (!re_v0_path(v, &value))
        return false;
    if (value && !re_v0_puts(v, "::"))
        return false;
    if (!re_v0_putc(v, '<'))
        return false;
    while (re_v0_peek(v) != 'E') {
        if (n && !re_v0_puts(v, ", "))
            return false;
        if (re_v0_peek(v) == 'L') {
            if (!re_v0_lifetime(v, &idx) || !re_v0_lifetime_print(v, idx))
                return false;
        } else if (re_v0_eat(v, 'K')) {
            if (!re_v0_const(v))
                return false;
        } else {
            v->value = false;
            if (!re_v0_type(v))
                return false;
        }
        n++;
    }
    v->pos++; // 'E'
    v->value = false;
    return re_v0_putc(v, '>');
}

// A backref in type position is a type, including a basic type. Parsing it as a path
// refuses every backref whose target is not a path tag.
static bool type_backref(re_v0_t *v) {
    uint64_t raw = 0;
    uint64_t target;
    size_t keep;
    size_t bpos = v->pos;
    v->pos++;
    if (!re_v0_base62(v, &raw))
        return false;
    target = raw + v->base;
    keep = v->pos;
    if (target >= v->n || target >= bpos) {
        v->bad = true;
        return false;
    }
    v->pos = (size_t)target;
    if (!re_v0_type(v)) {
        v->pos = keep;
        return false;
    }
    v->pos = keep;
    return true;
}

static bool type_body(re_v0_t *v) {
    uint8_t c;
    bool value = false;
    c = re_v0_peek(v);
    if (c >= 'a' && c <= 'z') {
        const char *name = kBasic[(size_t)(c - 'a')];
        v->pos++;
        if (!name) {
            v->bad = true;
            return false;
        }
        return re_v0_puts(v, name);
    }
    if (c == 'A')
        return v->pos++, array_type(v, true);
    if (c == 'S')
        return v->pos++, array_type(v, false);
    if (c == 'T')
        return v->pos++, tuple_type(v);
    if (c == 'R')
        return v->pos++, re_v0_ref_type(v, "&", true);
    if (c == 'Q')
        return v->pos++, re_v0_ref_type(v, "&mut ", true);
    if (c == 'P')
        return v->pos++, re_v0_ref_type(v, "*const ", false);
    if (c == 'O')
        return v->pos++, re_v0_ref_type(v, "*mut ", false);
    if (c == 'B')
        return type_backref(v);
    if (!re_v0_path(v, &value))
        return false;
    v->value = false;
    return true;
}

// A type. Only the productions a symbol can carry into a name are read; a function type,
// a trait object, or a splatted type is refused, because printing one wrongly would name
// the wrong thing, and a refused symbol still shows what the linker wrote.
bool re_v0_type(re_v0_t *v) {
    bool ok;
    if (v->bad || v->depth >= RE_V0_MAX_DEPTH) {
        v->bad = true;
        return false;
    }
    v->depth++;
    ok = type_body(v);
    v->depth--;
    return ok && !v->bad;
}

static bool puny_digit(uint8_t c, uint32_t *d) {
    if (c >= 'a' && c <= 'z')
        *d = (uint32_t)(c - 'a');
    else if (c >= 'A' && c <= 'Z')
        *d = (uint32_t)(c - 'A');
    else if (c >= '0' && c <= '9')
        *d = (uint32_t)(c - '0') + 26u;
    else
        return false;
    return true;
}

static uint32_t puny_adapt(uint32_t delta, uint32_t npoints, bool first) {
    uint32_t k = 0;
    delta = first ? delta / 700u : delta / 2u;
    delta += delta / npoints;
    while (delta > 455u) {
        delta /= 35u;
        k += 36u;
    }
    return k + (36u * delta) / (delta + 38u);
}

static bool puny_utf8(uint32_t cp, char *dst, size_t cap, size_t *n) {
    unsigned need = 1;
    char tmp[4];
    if (cp >= 0xD800u && cp <= 0xDFFFu)
        return false;
    if (cp < 0x80u)
        tmp[0] = (char)cp;
    else if (cp < 0x800u) {
        need = 2;
        tmp[0] = (char)(0xC0u | (cp >> 6));
        tmp[1] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x10000u) {
        need = 3;
        tmp[0] = (char)(0xE0u | (cp >> 12));
        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[2] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x110000u) {
        need = 4;
        tmp[0] = (char)(0xF0u | (cp >> 18));
        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[3] = (char)(0x80u | (cp & 0x3Fu));
    } else
        return false;
    if (*n + need > cap)
        return false;
    memcpy(dst + *n, tmp, need);
    *n += need;
    return true;
}

static bool puny_basic(const uint8_t *p, size_t n, size_t *cut, uint32_t *cps, uint32_t *ncp) {
    size_t i;
    size_t hy = n;
    for (i = 0; i < n; i++) {
        if (p[i] == (uint8_t)'-')
            hy = i;
    }
    *ncp = 0;
    if (hy == n) {
        *cut = 0;
        return true;
    }
    if (hy > 64u)
        return false;
    for (i = 0; i < hy; i++) {
        if (p[i] >= 0x80u)
            return false;
        cps[i] = p[i];
    }
    *ncp = (uint32_t)hy;
    *cut = hy + 1u;
    return true;
}

static bool puny_one(const uint8_t *p, size_t n, size_t *cut, uint32_t *i, uint32_t bias) {
    uint32_t w = 1;
    uint32_t k = 36;
    for (;;) {
        uint32_t digit;
        uint32_t t;
        if (*cut >= n || !puny_digit(p[*cut], &digit))
            return false;
        (*cut)++;
        if (digit > (0xffffffffu - *i) / w)
            return false;
        *i += digit * w;
        t = k <= bias ? 1u : (k >= bias + 26u ? 26u : k - bias);
        if (digit < t)
            return true;
        if (w > 0xffffffffu / (36u - t))
            return false;
        w *= 36u - t;
        k += 36u;
    }
    return false;
}

static bool puny_insert(uint32_t *cps, uint32_t *ncp, uint32_t at, uint32_t cp) {
    uint32_t n;
    if (*ncp >= 64u || at > *ncp)
        return false;
    n = *ncp - at;
    if (n)
        memmove(cps + at + 1u, cps + at, (size_t)n * sizeof(uint32_t));
    cps[at] = cp;
    *ncp += 1u;
    return true;
}

static bool puny_loop(const uint8_t *p, size_t n, size_t cut, uint32_t *cps, uint32_t *ncp) {
    uint32_t bias = 72;
    uint32_t nn = 128;
    uint32_t i = 0;
    bool first = true;
    while (cut < n) {
        uint32_t old = i;
        uint32_t len;
        if (!puny_one(p, n, &cut, &i, bias))
            return false;
        len = *ncp + 1u;
        bias = puny_adapt(i - old, len, first);
        first = false;
        if (nn > 0xffffffffu - i / len)
            return false;
        nn += i / len;
        i %= len;
        if (!puny_insert(cps, ncp, i, nn))
            return false;
        i += 1u;
    }
    return true;
}

bool re_v0_puny(re_v0_t *v, re_str_t raw, re_str_t *decoded) {
    uint32_t cps[64];
    uint32_t ncp = 0;
    uint32_t i;
    size_t cut = 0;
    size_t n = 0;
    char buf[256];
    char *copy;
    if (!raw.p || raw.n == 0 || raw.n > 128u)
        return false;
    if (!puny_basic((const uint8_t *)raw.p, raw.n, &cut, cps, &ncp))
        return false;
    if (!puny_loop((const uint8_t *)raw.p, raw.n, cut, cps, &ncp) || ncp == 0)
        return false;
    for (i = 0; i < ncp; i++) {
        if (!puny_utf8(cps[i], buf, sizeof(buf), &n))
            return false;
    }
    copy = re_arena_strndup(v->out.arena, buf, n);
    if (!copy)
        return false;
    decoded->p = copy;
    decoded->n = n;
    return true;
}
