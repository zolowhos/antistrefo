// re_rust_wire.c - image sections, interned shapes, fat strings, and unwind scopes.
// Module: feature (C11).
// Owns: the calls into image, type, eh, and fatstr. Rust does not reimplement them.
// Depends: re_rust_wire.h, re_eh, re_fatstr. Cleanup scopes are dropped unless asked.
#include "features/rust/re_rust_wire.h"

#include "features/eh/re_eh.h"
#include "features/str/re_fatstr.h"
#include "utils/text/re_strbuf.h"

#include <string.h>

static bool is_ro(const re_image_sec_t *s) {
    uint32_t f = s->flags;
    return (f & RE_IMAGE_READ) && !(f & RE_IMAGE_WRITE) && !(f & RE_IMAGE_EXEC) &&
           !(f & RE_IMAGE_CODE);
}

static bool is_code(const re_image_sec_t *s) {
    return (s->flags & RE_IMAGE_EXEC) || (s->flags & RE_IMAGE_CODE);
}

static bool sec_span(const re_image_t *im, const re_image_sec_t *s, re_span_t *out) {
    return re_rd(im->bytes, s->off, s->raw_n, out);
}

static bool fill_in(const re_image_t *im, const re_image_sec_t *ro, const re_image_sec_t *code,
                    re_rust_in_t *in) {
    memset(in, 0, sizeof(*in));
    in->img = im->bytes;
    in->base = im->base;
    if (ro && !sec_span(im, ro, &in->ro))
        return false;
    if (ro)
        in->ro_va = ro->va;
    if (code && !sec_span(im, code, &in->code))
        return false;
    if (code)
        in->code_va = code->va;
    return true;
}

bool re_rust_wire_open(const re_image_t *im, re_arena_t *a, re_rust_t *out) {
    re_rust_in_t in;
    uint16_t i;
    const re_image_sec_t *code = NULL;
    bool saw_ro = false;
    if (!im || !a || !out)
        return false;
    memset(&in, 0, sizeof(in));
    in.img = im->bytes;
    in.base = im->base;
    re_rust_init(out);
    if (!re_span_valid(im->bytes))
        return false;
    for (i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        if (s && is_code(s) && !code)
            code = s;
    }
    for (i = 0; i < re_image_n_sec(im); i++) {
        const re_image_sec_t *s = re_image_sec(im, i);
        re_rust_t part;
        if (!s || !is_ro(s))
            continue;
        if (!fill_in(im, s, code, &in))
            return false;
        if (!re_rust_open(&in, a, &part))
            return false;
        if (!saw_ro) {
            *out = part;
            saw_ro = true;
            continue;
        }
        out->flavor = part.flavor ? part.flavor : out->flavor;
        out->debug = part.debug ? part.debug : out->debug;
    }
    if (!saw_ro) {
        if (!fill_in(im, NULL, code, &in) || !re_rust_open(&in, a, out))
            return false;
    }
    return true;
}

bool re_rust_wire_str(const re_image_t *im, uint64_t va, size_t n, re_span_t *out) {
    if (!im)
        return false;
    return re_fatstr(im->bytes, va, im->base, n, out);
}

static bool intern_one(const re_rust_shape_t *s, re_tys_t *tys, re_arena_t *a) {
    uint32_t id;
    if (s->kind == RE_RUST_OPTION || s->kind == RE_RUST_RESULT || s->size == 0)
        return true;
    id = re_ty_intern(tys, RE_TY_STRUCT, s->size, s->kind, false, a);
    if (!id)
        return false;
    if (!re_ty_field(tys, 0, 8, false, "ptr", a))
        return false;
    if (s->size >= 16 && !re_ty_field(tys, 8, 8, false, "len", a))
        return false;
    if (s->size >= 24 && !re_ty_field(tys, 16, 8, false, "cap", a))
        return false;
    return true;
}

bool re_rust_wire_types(const re_rust_t *r, re_tys_t *tys, re_arena_t *a) {
    size_t i;
    uint8_t seen[8];
    if (!r || !tys)
        return false;
    memset(seen, 0, sizeof(seen));
    for (i = 0; i < RE_VEC_LEN(&r->shapes); i++) {
        const re_rust_shape_t *s = RE_VEC_PTR(&r->shapes, re_rust_shape_t, i);
        if (s->kind >= 8u || seen[s->kind])
            continue;
        seen[s->kind] = 1;
        if (!intern_one(s, tys, a))
            return false;
    }
    return true;
}

bool re_rust_wire_fact(const re_rust_t *r, re_arena_t *a, re_tc_fact_t *out) {
    re_strbuf_t b;
    char *t;
    if (!r || !out)
        return false;
    memset(out, 0, sizeof(*out));
    out->kind = RE_RUST_TC_KIND;
    re_strbuf_init(&b, a);
    if (!re_strbuf_puts(&b, "rustc "))
        return false;
    if (r->version.n) {
        if (!re_strbuf_put_re_str(&b, r->version))
            return false;
    } else if (!re_strbuf_puts(&b, "unknown"))
        return false;
    if (r->hash.n && (!re_strbuf_putc(&b, ' ') || !re_strbuf_put_re_str(&b, r->hash)))
        return false;
    t = re_strbuf_detach(&b);
    if (!t)
        return false;
    out->text = re_str(t);
    return true;
}

static bool keep_fmt(uint8_t flavor, uint8_t fmt) {
    if (flavor == RE_RUST_FLAVOR_GNU)
        return fmt == RE_EH_FMT_LSDA;
    if (flavor == RE_RUST_FLAVOR_MSVC)
        return fmt == RE_EH_FMT_FH3 || fmt == RE_EH_FMT_FH4;
    return false;
}

bool re_rust_eh_filter(const re_vec_t *in, uint8_t flavor, bool keep_cleanup, re_arena_t *a,
                       re_vec_t *out) {
    size_t i;
    if (!out)
        return false;
    if (out->esz != sizeof(re_eh_try_t))
        re_vec_init(out, sizeof(re_eh_try_t));
    if (!in)
        return true;
    for (i = 0; i < RE_VEC_LEN(in); i++) {
        re_eh_try_t row = *RE_VEC_PTR(in, re_eh_try_t, i);
        if (!keep_fmt(flavor, row.fmt))
            continue;
        if (row.kind == RE_EH_CLEANUP && !keep_cleanup)
            continue;
        if (!RE_VEC_PUSH(out, a, row))
            return false;
    }
    return true;
}

static bool personality(const re_image_t *im, uint8_t flavor) {
    re_str_t hay;
    if (!im || !im->bytes.p)
        return false;
    hay = re_strn((const char *)im->bytes.p, im->bytes.n);
    if (flavor == RE_RUST_FLAVOR_GNU)
        return re_str_find(hay, re_str("rust_eh_personality"), 0) >= 0;
    if (flavor == RE_RUST_FLAVOR_MSVC) {
        if (re_str_find(hay, re_str("__CxxFrameHandler3"), 0) >= 0)
            return true;
        return re_str_find(hay, re_str("__CxxFrameHandler4"), 0) >= 0;
    }
    return false;
}

bool re_rust_wire_unwind(const re_image_t *im, uint8_t flavor, bool keep_cleanup, re_arena_t *a,
                         re_vec_t *out) {
    re_vec_t raw;
    if (!out)
        return false;
    re_eh_init(&raw);
    if (!personality(im, flavor))
        return re_rust_eh_filter(NULL, flavor, keep_cleanup, a, out);
    if (!re_eh_collect(im, a, &raw))
        return false;
    return re_rust_eh_filter(&raw, flavor, keep_cleanup, a, out);
}
