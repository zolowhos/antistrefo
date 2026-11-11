// re_rust.c - rustc hash, cargo crates, and the flavor the bytes themselves state.
// Module: feature (C11).
// Owns: opening one image into re_rust_t. Paths stay on the file list.
// Depends: re_rust.h and the panic, shape, and vtable scanners. No guessed version.
#include "features/rust/re_rust.h"

#include "features/rust/panic/re_rust_panic.h"
#include "features/rust/shape/re_rust_shape.h"
#include "features/rust/shape/re_rust_vt.h"
#include "utils/text/re_str.h"

#include <string.h>

static const struct {
    const char *hash;
    const char *ver;
} kRustc[] = {
    {"7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c", "1.60.0"},
    {"90c541806f23a127002de5b4038be731ba1458ca", "1.70.0"},
    {"82e1608dfa6e0b5569232559e3d385fea5a93112", "1.75.0"},
    {"051478957371ee0084a7c0913941d2a8c4757bb9", "1.80.0"},
    {"58cf8f9c35b355199727627d07ae34a4e2846d67", "1.99.1"},
};

void re_rust_init(re_rust_t *r) {
    memset(r, 0, sizeof(*r));
    re_vec_init(&r->crates, sizeof(re_rust_crate_t));
    re_vec_init(&r->files, sizeof(re_str_t));
    re_vec_init(&r->locs, sizeof(re_rust_loc_t));
    re_vec_init(&r->lits, sizeof(re_rust_lit_t));
    re_vec_init(&r->vts, sizeof(re_rust_vt_t));
    re_vec_init(&r->meths, sizeof(uint64_t));
    re_vec_init(&r->shapes, sizeof(re_rust_shape_t));
    re_vec_init(&r->names, sizeof(re_str_t));
}

static bool path_like(re_str_t s) {
    size_t i;
    if (s.n == 0 || !s.p)
        return true;
    if (re_str_ends_cstr(s, ".rs"))
        return true;
    for (i = 0; i < s.n; i++) {
        if (s.p[i] == '/' || s.p[i] == '\\')
            return true;
    }
    return false;
}

bool re_rust_add_name(re_rust_t *r, re_arena_t *a, re_str_t name) {
    char *p;
    re_str_t copy;
    if (!r || path_like(name))
        return false;
    p = re_arena_strndup(a, name.p, name.n);
    if (!p)
        return false;
    copy = re_strn(p, name.n);
    return RE_VEC_PUSH(&r->names, a, copy);
}

static bool find_at(re_span_t img, re_str_t needle, uint64_t from, uint64_t *off) {
    long at;
    re_str_t hay;
    if (!img.p || from > img.n)
        return false;
    hay = re_strn((const char *)img.p + from, (size_t)(img.n - from));
    at = re_str_find(hay, needle, 0);
    if (at < 0)
        return false;
    *off = from + (uint64_t)at;
    return true;
}

static bool has_text(re_span_t img, const char *s) {
    uint64_t off = 0;
    return find_at(img, re_str(s), 0, &off);
}

static bool hex40(const uint8_t *p) {
    size_t i;
    for (i = 0; i < 40u; i++) {
        char c = (char)p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

static const char *ver_of(const uint8_t *hash) {
    size_t i;
    for (i = 0; i < sizeof(kRustc) / sizeof(kRustc[0]); i++) {
        if (memcmp(hash, kRustc[i].hash, 40) == 0)
            return kRustc[i].ver;
    }
    return NULL;
}

static bool path_byte(uint8_t c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    return c == '/' || c == '\\' || c == '.' || c == '_' || c == '-' || c == '+';
}

static bool have_file(const re_rust_t *r, re_str_t s) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&r->files); i++) {
        if (re_str_eq(*RE_VEC_PTR(&r->files, re_str_t, i), s))
            return true;
    }
    return false;
}

static bool push_file(re_rust_t *r, re_arena_t *a, re_str_t s) {
    if (s.n == 0 || s.n > 1024u || have_file(r, s))
        return true;
    return RE_VEC_PUSH(&r->files, a, s);
}

static re_str_t span_path(re_span_t img, uint64_t at) {
    uint64_t lo = at;
    uint64_t hi = at;
    uint8_t c = 0;
    while (lo > 0 && re_rd8(img, lo - 1u, &c) && path_byte(c))
        lo--;
    while (hi < img.n && re_rd8(img, hi, &c) && path_byte(c))
        hi++;
    if (hi <= lo || hi - lo > 1024u)
        return re_strn(NULL, 0);
    return re_strn((const char *)img.p + lo, (size_t)(hi - lo));
}

static bool note_hash(re_rust_t *r, re_span_t img, uint64_t at) {
    const char *ver;
    if (r->hash.n || at + 41u > img.n || !hex40(img.p + at))
        return false;
    if (img.p[at + 40u] != '/' && img.p[at + 40u] != '\\')
        return false;
    r->hash = re_strn((const char *)img.p + at, 40u);
    ver = ver_of(img.p + at);
    if (ver)
        r->version = re_str(ver);
    return true;
}

static bool next_rustc(re_span_t img, uint64_t from, uint64_t *off) {
    uint64_t slash = 0;
    uint64_t back = 0;
    bool fs = find_at(img, re_str("/rustc/"), from, &slash);
    bool fb = find_at(img, re_str("\\rustc\\"), from, &back);
    if (!fs && !fb)
        return false;
    if (fs && fb)
        *off = slash < back ? slash : back;
    else
        *off = fs ? slash : back;
    return true;
}

static bool scan_rustc(re_span_t img, re_arena_t *a, re_rust_t *r) {
    uint64_t from = 0;
    uint64_t off = 0;
    while (next_rustc(img, from, &off)) {
        uint64_t hash = off + 7u;
        re_str_t path = span_path(img, off);
        if (hash + 41u <= img.n)
            note_hash(r, img, hash);
        if (!push_file(r, a, path))
            return false;
        from = off + 7u;
    }
    return true;
}

static bool is_ver(const char *p, size_t n) {
    size_t i;
    bool dot = true;
    bool any = false;
    if (n == 0)
        return false;
    for (i = 0; i < n; i++) {
        if (p[i] == '.') {
            if (dot)
                return false;
            dot = true;
        } else if (p[i] >= '0' && p[i] <= '9') {
            dot = false;
            any = true;
        } else
            return false;
    }
    return any && !dot;
}

static bool split_crate(re_str_t comp, re_str_t *name, re_str_t *ver) {
    size_t i = comp.n;
    while (i > 0 && comp.p[i - 1u] != '-')
        i--;
    if (i == 0 || i >= comp.n)
        return false;
    if (!is_ver(comp.p + i, comp.n - i))
        return false;
    *name = re_strn(comp.p, i - 1u);
    *ver = re_strn(comp.p + i, comp.n - i);
    return name->n > 0;
}

static bool have_crate(const re_rust_t *r, re_str_t name, re_str_t ver) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&r->crates); i++) {
        const re_rust_crate_t *c = RE_VEC_PTR(&r->crates, re_rust_crate_t, i);
        if (re_str_eq(c->name, name) && re_str_eq(c->version, ver))
            return true;
    }
    return false;
}

static bool take_comp(re_span_t img, uint64_t *at, re_str_t *comp) {
    uint64_t s = *at;
    uint64_t i = s;
    uint8_t c = 0;
    while (i < img.n && re_rd8(img, i, &c) && c != '/' && c != '\\' && path_byte(c))
        i++;
    if (i == s)
        return false;
    *comp = re_strn((const char *)img.p + s, (size_t)(i - s));
    *at = i;
    return true;
}

static bool scan_one_cargo(re_span_t img, uint64_t at, re_arena_t *a, re_rust_t *r) {
    uint64_t end = at + 256u < img.n ? at + 256u : img.n;
    re_str_t path = span_path(img, at);
    if (!push_file(r, a, path))
        return false;
    while (at < end) {
        re_str_t comp;
        re_str_t name;
        re_str_t ver;
        uint8_t c = 0;
        if (re_rd8(img, at, &c) && (c == '/' || c == '\\')) {
            at++;
            continue;
        }
        if (!take_comp(img, &at, &comp))
            break;
        if (!split_crate(comp, &name, &ver) || have_crate(r, name, ver))
            continue;
        {
            re_rust_crate_t row;
            row.name = name;
            row.version = ver;
            if (!RE_VEC_PUSH(&r->crates, a, row))
                return false;
        }
    }
    return true;
}

static bool scan_cargo(re_span_t img, re_arena_t *a, re_rust_t *r) {
    static const char *const kMark[] = {".cargo/registry/", ".cargo\\registry\\"};
    size_t m;
    for (m = 0; m < 2u; m++) {
        uint64_t from = 0;
        uint64_t off = 0;
        re_str_t mark = re_str(kMark[m]);
        while (find_at(img, mark, from, &off)) {
            if (!scan_one_cargo(img, off + mark.n, a, r))
                return false;
            from = off + mark.n;
        }
    }
    return true;
}

static bool pdb_mark(re_span_t img) {
    uint64_t from = 0;
    uint64_t off = 0;
    while (find_at(img, re_str("RSDS"), from, &off)) {
        int k;
        bool ok = off + 28u <= img.n;
        for (k = 0; ok && k < 4; k++) {
            uint8_t b = 0;
            if (!re_rd8(img, off + 24u + (uint64_t)k, &b) || b < 0x20u || b > 0x7eu)
                ok = false;
        }
        if (ok)
            return true;
        from = off + 1u;
    }
    return false;
}

static void scan_flavor(re_span_t img, re_rust_t *r) {
    bool gnu = has_text(img, "rust_eh_personality");
    bool msvc = has_text(img, "__CxxFrameHandler3") || has_text(img, "__CxxFrameHandler4");
    bool dwarf = has_text(img, ".debug_info") || has_text(img, ".debug_abbrev");
    bool pdb = pdb_mark(img);
    if (gnu)
        r->flavor = RE_RUST_FLAVOR_GNU;
    else if (msvc)
        r->flavor = RE_RUST_FLAVOR_MSVC;
    else if (dwarf)
        r->flavor = RE_RUST_FLAVOR_GNU;
    else if (pdb)
        r->flavor = RE_RUST_FLAVOR_MSVC;
    if (pdb)
        r->debug = RE_RUST_DBG_PDB;
    else if (dwarf)
        r->debug = RE_RUST_DBG_DWARF;
}

static bool files_from_locs(re_rust_t *r, re_arena_t *a) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&r->locs); i++) {
        re_rust_loc_t *loc = RE_VEC_PTR(&r->locs, re_rust_loc_t, i);
        if (!push_file(r, a, loc->file))
            return false;
    }
    return true;
}

bool re_rust_open(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out) {
    if (!in || !a || !out || !re_span_valid(in->img))
        return false;
    re_rust_init(out);
    if (!scan_rustc(in->img, a, out) || !scan_cargo(in->img, a, out))
        return false;
    scan_flavor(in->img, out);
    if (!re_rust_panic_scan(in, a, out) || !files_from_locs(out, a))
        return false;
    if (!re_rust_shape_scan(in, a, out) || !re_rust_vt_scan(in, a, out))
        return false;
    return true;
}
