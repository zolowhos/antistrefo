// re_eh_table.c - catch, unwind, filter and finally addresses out of one table.
// Module: feature (C11).
// Owns: FuncInfo (magic 0x19930520..22), FuncInfo4, and the x64 scope table.
// Depends: re_eh_table.h, re_eh_priv.h. ehdata.h and ehdata4_export.h are the layouts.
#include "features/eh/re_eh_table.h"

#include "features/eh/re_eh_priv.h"

#define EH_MAX_STATES 65536u
#define EH_MAX_TRIES 4096u
#define EH_MAX_CATCH 64

bool re_eh_tab_add(re_eh_tab_t *t, uint32_t at, uint8_t kind) {
    re_eh_piece_t p;
    p.va = t->wide ? t->im->base + at : at;
    p.parent = t->parent;
    p.ordinal = 0;
    p.kind = kind;
    return re_code_in_code(t->code, p.va) && RE_VEC_PUSH(t->out, t->a, p);
}

static uint64_t to_va(const re_eh_tab_t *t, uint32_t v) {
    return t->wide ? t->im->base + v : v;
}

bool re_eh_tab_magic(const re_eh_tab_t *t, uint64_t va) {
    uint64_t off = 0;
    uint32_t v = 0;
    if (!re_eh_off(t->im, va, &off) || !re_rd32(t->im->bytes, off, &v))
        return false;
    v &= 0x1fffffffu;
    return v >= 0x19930520u && v <= 0x19930522u;
}

// The unwind map: for each state, the state below it and the code that leaves it.
static bool cxx_unwind(re_eh_tab_t *t, uint32_t n, uint32_t map) {
    uint64_t off = 0;
    if (n == 0)
        return true;
    if (n > EH_MAX_STATES || !re_eh_off(t->im, to_va(t, map), &off))
        return false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t action = 0;
        if (!re_rd32(t->im->bytes, off + (uint64_t)i * 8u + 4u, &action))
            return false;
        if (action != 0 && !re_eh_tab_add(t, action, RE_EHP_DTOR))
            return false;
    }
    return true;
}

static bool cxx_tries(re_eh_tab_t *t, uint32_t n, uint32_t map) {
    uint64_t off = 0;
    uint64_t rec = t->wide ? 20u : 16u; // 64-bit handlers also say where their frame is
    if (n == 0)
        return true;
    if (n > EH_MAX_TRIES || !re_eh_off(t->im, to_va(t, map), &off))
        return false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t count = 0;
        uint32_t list = 0;
        uint64_t at = 0;
        if (!re_rd32(t->im->bytes, off + (uint64_t)i * 20u + 12u, &count) ||
            !re_rd32(t->im->bytes, off + (uint64_t)i * 20u + 16u, &list))
            return false;
        if (count == 0 || count > EH_MAX_CATCH || !re_eh_off(t->im, to_va(t, list), &at))
            return false;
        for (uint32_t k = 0; k < count; k++) {
            uint32_t body = 0;
            if (!re_rd32(t->im->bytes, at + k * rec + 12u, &body) ||
                !re_eh_tab_add(t, body, RE_EHP_CATCH))
                return false;
        }
    }
    return true;
}

bool re_eh_tab_cxx(re_eh_tab_t *t, uint64_t va) {
    uint64_t off = 0;
    uint32_t f[4] = {0};
    size_t mark = RE_VEC_LEN(t->out);
    if (!re_eh_tab_magic(t, va) || !re_eh_off(t->im, va, &off))
        return false;
    for (uint32_t i = 0; i < 4u; i++)
        if (!re_rd32(t->im->bytes, off + 4u + i * 4u, &f[i]))
            return false;
    if (cxx_unwind(t, f[0], f[1]) && cxx_tries(t, f[2], f[3]))
        return true;
    re_vec_truncate(t->out, mark);
    return false;
}

// Of the four kinds of entry only the last names code made for this function. The other
// two that carry an address name the destructor itself, which belongs to its class.
static bool cxx4_unwind(re_eh_tab_t *t, uint32_t map) {
    re_span_t s = t->im->bytes;
    uint64_t at = 0;
    uint32_t n = 0;
    if (!re_eh_off(t->im, to_va(t, map), &at) || !re_eh_net(s, &at, &n) || n > EH_MAX_STATES)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t link = 0;
        uint32_t action = 0;
        uint32_t skip = 0;
        if (!re_eh_net(s, &at, &link))
            return false;
        if ((link & 3u) == 0)
            continue;
        if (!re_eh_u32(s, &at, &action))
            return false;
        if ((link & 3u) != 3u && !re_eh_net(s, &at, &skip))
            return false;
        if ((link & 3u) == 3u && !re_eh_tab_add(t, action, RE_EHP_DTOR))
            return false;
    }
    return true;
}

static bool cxx4_catch(re_eh_tab_t *t, uint64_t *at) {
    re_span_t s = t->im->bytes;
    uint8_t hdr = 0;
    uint32_t skip = 0;
    uint32_t body = 0;
    if (!re_rd8(s, *at, &hdr))
        return false;
    *at += 1u;
    if (((hdr & 1u) && !re_eh_net(s, at, &skip)) || ((hdr & 2u) && !re_eh_u32(s, at, &skip)) ||
        ((hdr & 4u) && !re_eh_net(s, at, &skip)) || !re_eh_u32(s, at, &body))
        return false;
    for (uint32_t i = 0; i < ((hdr >> 4) & 3u); i++)
        if (!((hdr & 8u) ? re_eh_u32(s, at, &skip) : re_eh_net(s, at, &skip)))
            return false;
    return re_eh_tab_add(t, body, RE_EHP_CATCH);
}

static bool cxx4_tries(re_eh_tab_t *t, uint32_t map) {
    re_span_t s = t->im->bytes;
    uint64_t at = 0;
    uint32_t n = 0;
    if (!re_eh_off(t->im, to_va(t, map), &at) || !re_eh_net(s, &at, &n) || n > EH_MAX_TRIES)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t skip = 0;
        uint32_t list = 0;
        uint32_t count = 0;
        uint64_t h = 0;
        if (!re_eh_net(s, &at, &skip) || !re_eh_net(s, &at, &skip) || !re_eh_net(s, &at, &skip) ||
            !re_eh_u32(s, &at, &list) || !re_eh_off(t->im, to_va(t, list), &h) ||
            !re_eh_net(s, &h, &count) || count == 0 || count > EH_MAX_CATCH)
            return false;
        for (uint32_t k = 0; k < count; k++)
            if (!cxx4_catch(t, &h))
                return false;
    }
    return true;
}

bool re_eh_tab_cxx4(re_eh_tab_t *t, uint64_t va) {
    re_span_t s = t->im->bytes;
    uint64_t at = 0;
    uint8_t hdr = 0;
    uint32_t skip = 0;
    uint32_t unwind = 0;
    uint32_t tries = 0;
    size_t mark = RE_VEC_LEN(t->out);
    if (!re_eh_off(t->im, va, &at) || !re_rd8(s, at, &hdr) || (hdr & 0x80u) || !(hdr & 0x18u))
        return false;
    at += 1u;
    if (((hdr & 4u) && !re_eh_net(s, &at, &skip)) || ((hdr & 8u) && !re_eh_u32(s, &at, &unwind)) ||
        ((hdr & 16u) && !re_eh_u32(s, &at, &tries)))
        return false;
    if ((!unwind || cxx4_unwind(t, unwind)) && (!tries || cxx4_tries(t, tries)))
        return true;
    re_vec_truncate(t->out, mark);
    return false;
}

// The 64-bit scope table. An __except body is part of the function it is in, so only
// the filter in front of it is a piece; a __finally body always is one.
bool re_eh_tab_seh(re_eh_tab_t *t, uint64_t off) {
    re_span_t s = t->im->bytes;
    uint32_t n = 0;
    size_t mark = RE_VEC_LEN(t->out);
    if (!re_rd32(s, off, &n) || n == 0 || n > EH_MAX_TRIES)
        return false;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t f[4] = {0};
        for (uint32_t k = 0; k < 4u; k++)
            if (!re_rd32(s, off + 4u + (uint64_t)i * 16u + k * 4u, &f[k]))
                goto bad;
        if (f[0] >= f[1] || !re_code_in_code(t->code, to_va(t, f[0])) ||
            (f[3] && !re_code_in_code(t->code, to_va(t, f[3]))))
            goto bad;
        if (f[2] > 1u && !re_eh_tab_add(t, f[2], f[3] ? RE_EHP_FILTER : RE_EHP_FINALLY))
            goto bad;
    }
    return true;
bad:
    re_vec_truncate(t->out, mark);
    return false;
}
