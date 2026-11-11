// re_rust_vt.c - a vtable is drop or null, a size, a power-of-two align, then methods.
// Module: feature (C11).
// Owns: the record and the dynamic-call spelling. A bad align drops the whole record.
// Depends: re_rust_vt.h, re_bits. Method pointers that leave the code range stop the list.
#include "features/rust/shape/re_rust_vt.h"

#include "utils/mem/re_bits.h"
#include "utils/text/re_strbuf.h"

static bool code_or_null(const re_rust_in_t *in, uint64_t va, bool allow_null) {
    if (va == 0)
        return allow_null;
    return re_rust_in_code(in, va);
}

bool re_rust_vt_ok(const re_rust_in_t *in, uint64_t vt_va, re_rust_vt_t *out, re_vec_t *meths,
                   re_arena_t *a) {
    uint64_t off;
    uint64_t drop = 0;
    uint64_t size = 0;
    uint64_t align = 0;
    uint32_t n = 0;
    uint32_t at = 0;
    if (!in || !in->ro.p || vt_va < in->ro_va)
        return false;
    off = vt_va - in->ro_va;
    if (off + 24u > in->ro.n)
        return false;
    if (!re_rd64(in->ro, off, &drop) || !re_rd64(in->ro, off + 8u, &size))
        return false;
    if (!re_rd64(in->ro, off + 16u, &align))
        return false;
    if (!code_or_null(in, drop, true) || size > (1u << 20) || align > 4096u)
        return false;
    if (!re_bits_is_pow2((size_t)align) || (align != 0 && size % align != 0))
        return false;
    if (meths)
        at = (uint32_t)RE_VEC_LEN(meths);
    off += 24u;
    while (off + 8u <= in->ro.n) {
        uint64_t m = 0;
        if (!re_rd64(in->ro, off, &m) || !re_rust_in_code(in, m))
            break;
        if (meths && !RE_VEC_PUSH(meths, a, m))
            return false;
        n++;
        off += 8u;
    }
    if (!out)
        return true;
    out->va = vt_va;
    out->drop_va = drop;
    out->size = size;
    out->align = align;
    out->meth_at = at;
    out->n_meth = n;
    return true;
}

bool re_rust_vt_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out) {
    uint64_t off;
    if (!in || !in->ro.p)
        return true;
    for (off = 0; off + 24u <= in->ro.n; off += 8u) {
        re_rust_vt_t vt;
        if (!re_rust_vt_ok(in, in->ro_va + off, &vt, &out->meths, a))
            continue;
        if (!RE_VEC_PUSH(&out->vts, a, vt))
            return false;
    }
    return true;
}

bool re_rust_vt_call(uint32_t method, re_strbuf_t *out) {
    if (!out)
        return false;
    if (!re_strbuf_puts(out, "obj.vtable->method_"))
        return false;
    if (!re_strbuf_put_u64(out, method))
        return false;
    return re_strbuf_puts(out, "(obj.data)");
}
