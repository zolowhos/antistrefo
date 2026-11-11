// re_goitab.c - read itablinks and print one slot as a method call.
// Module: feature (C11).
// Owns: the itab walk and the C-like method line.
// Depends: re_goitab.h, re_strbuf. fun[n] is recorded only when it is in text.
#include "features/golang/type/re_goitab.h"

#include "utils/text/re_strbuf.h"

static const re_gotype_t *ty_at(const re_vec_t *types, uint64_t va) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(types); i++) {
        const re_gotype_t *t = RE_VEC_PTR(types, re_gotype_t, i);
        if (t->va == va)
            return t;
    }
    return NULL;
}

static bool one_itab(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                     const re_vec_t *types, const re_vec_t *methods, uint64_t va, re_arena_t *a,
                     re_vec_t *itabs) {
    uint64_t off = 0;
    uint64_t inter = 0;
    uint64_t conc = 0;
    const re_gotype_t *iface;
    const re_gotype_t *concrete;
    uint32_t i;
    uint32_t ptr = md->ptr;
    if (!re_golay_off(img, map, va, &off))
        return false;
    if (!re_golay_u(img, off, ptr, &inter) || !re_golay_u(img, off + ptr, ptr, &conc))
        return false;
    iface = ty_at(types, inter);
    concrete = ty_at(types, conc);
    if (!iface || (iface->kind & 31u) != RE_GO_K_INTERFACE || iface->n_meth == 0)
        return false;
    for (i = 0; i < iface->n_meth; i++) {
        uint64_t fun = 0;
        re_goitab_t row;
        const re_gometh_t *m;
        if (iface->meth0 + i >= RE_VEC_LEN(methods))
            break;
        if (!re_golay_u(img, off + (uint64_t)ptr * 2u + 8u + (uint64_t)i * ptr, ptr, &fun))
            break;
        if (fun < md->text || fun >= md->etext)
            continue;
        m = RE_VEC_PTR(methods, re_gometh_t, iface->meth0 + i);
        row.iface = iface->name.n ? iface->name : re_str("iface");
        row.method = m->name;
        row.concrete = concrete && concrete->name.n ? concrete->name : re_str("");
        row.fun = fun;
        if (!RE_VEC_PUSH(itabs, a, row))
            return false;
    }
    return true;
}

bool re_goitab_load(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                    const re_vec_t *types, const re_vec_t *methods, re_arena_t *a,
                    re_vec_t *itabs) {
    uint64_t off = 0;
    uint64_t i;
    if (!md || !md->ok || !itabs)
        return false;
    if (md->itablinks_n == 0)
        return true;
    if (!re_golay_off(img, map, md->itablinks, &off))
        return false;
    for (i = 0; i < md->itablinks_n; i++) {
        uint64_t va = 0;
        if (!re_golay_u(img, off + i * md->ptr, md->ptr, &va))
            return false;
        one_itab(img, map, md, types, methods, va, a, itabs);
    }
    return true;
}

bool re_goitab_text(const re_goitab_t *it, re_strbuf_t *out) {
    char hex[20];
    uint64_t v;
    uint32_t n = 0;
    uint32_t i;
    char rev[16];
    if (!it || !out || it->method.n == 0)
        return false;
    if (!re_strbuf_put_re_str(out, it->iface) || !re_strbuf_putc(out, '.'))
        return false;
    if (!re_strbuf_put_re_str(out, it->method) || !re_strbuf_puts(out, "()\n"))
        return false;
    if (it->concrete.n == 0)
        return true;
    v = it->fun;
    if (v == 0)
        rev[n++] = '0';
    while (v && n < sizeof(rev)) {
        uint32_t d = (uint32_t)(v & 0xfu);
        rev[n++] = (char)(d < 10u ? '0' + d : 'a' + (d - 10u));
        v >>= 4;
    }
    for (i = 0; i < n; i++)
        hex[i] = rev[n - 1u - i];
    if (!re_strbuf_puts(out, "/* ") || !re_strbuf_put_re_str(out, it->concrete))
        return false;
    if (!re_strbuf_puts(out, " at 0x") || !re_strbuf_append(out, hex, n))
        return false;
    return re_strbuf_puts(out, " */\n");
}
