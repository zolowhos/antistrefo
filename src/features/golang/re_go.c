// re_go.c - open a Go image from the pclntab outward.
// Module: feature (C11).
// Owns: buildinfo, the module link, and the order of the readers.
// Depends: re_go.h, re_goabi, re_goname. Go 1.2 through 1.4 report types
//           unavailable. An unknown pclntab stops after the names.
#include "features/golang/re_go.h"

#include "features/golang/abi/re_goabi.h"
#include "features/golang/abi/re_goname.h"
#include "features/golang/pcln/re_golay.h"

#include <string.h>

static void init_out(re_go_t *out) {
    memset(out, 0, sizeof(*out));
    re_vec_init(&out->syms, sizeof(re_gosym_t));
    re_vec_init(&out->funcs, sizeof(re_gofunc_t));
    re_vec_init(&out->inls, sizeof(re_goinl_t));
    re_vec_init(&out->files, sizeof(re_str_t));
    re_vec_init(&out->types, sizeof(re_gotype_t));
    re_vec_init(&out->fields, sizeof(re_gofield_t));
    re_vec_init(&out->methods, sizeof(re_gometh_t));
    re_vec_init(&out->itabs, sizeof(re_goitab_t));
}

static bool bi_at(re_span_t img, uint64_t off) {
    static const char k[] = "\xff Go buildinf:";
    size_t i;
    for (i = 0; i + 1u < sizeof(k); i++) {
        uint8_t b = 0;
        if (!re_rd8(img, off + i, &b) || b != (uint8_t)k[i])
            return false;
    }
    return true;
}

static uint32_t minor_of(re_str_t s) {
    size_t i = 4;
    uint32_t v = 0;
    if (!re_str_starts_cstr(s, "go1."))
        return 0;
    while (i < s.n && s.p[i] >= '0' && s.p[i] <= '9') {
        v = v * 10u + (uint32_t)(s.p[i] - '0');
        i++;
    }
    return v;
}

static bool read_bi(re_span_t img, re_goinfo_t *info, uint32_t *minor) {
    uint64_t i;
    *minor = 0;
    for (i = 0; i + 32u <= img.n; i += 16u) {
        uint8_t ptr = 0;
        uint8_t flags = 0;
        uint64_t at;
        uint32_t n = 0;
        re_span_t s;
        if (!bi_at(img, i))
            continue;
        if (!re_rd8(img, i + 14u, &ptr) || (ptr != 4u && ptr != 8u))
            continue;
        if (!re_rd8(img, i + 15u, &flags))
            continue;
        info->found_buildinfo = true;
        if ((flags & 2u) == 0)
            return true;
        at = i + 32u;
        if (!re_golay_uvar(img, &at, img.n, &n) || n < 4u || n > 32u)
            return true;
        if (!re_rd(img, at, n, &s))
            return true;
        info->toolchain = re_strn((const char *)s.p, s.n);
        if (!re_str_starts_cstr(info->toolchain, "go1.")) {
            info->toolchain = re_str("");
            return true;
        }
        *minor = minor_of(info->toolchain);
        return true;
    }
    return true;
}

static uint32_t abi_ver(const re_go_head_t *h, uint32_t minor) {
    if (h->names_only)
        return 0;
    // Magic 0xFFFFFFFA covers 1.16 and 1.17. The buildinfo minor is what
    // moves 1.17 onto the register ABI. Without it, 16 stays on the stack.
    if (h->ver == 16u && minor >= 17u)
        return minor;
    return h->ver;
}

static size_t copy_syms(re_go_t *out, uint32_t minor, re_arena_t *a) {
    size_t i;
    size_t named = 0;
    uint32_t ver = abi_ver(&out->head, minor);
    for (i = 0; i < RE_VEC_LEN(&out->funcs); i++) {
        re_gofunc_t *fn = RE_VEC_PTR(&out->funcs, re_gofunc_t, i);
        re_gosym_t s;
        re_go_name_t nm;
        re_go_name_split(fn->name, &nm);
        fn->abi = re_go_abi_of(ver, fn->func_id, fn->flag, true);
        s.va = fn->va;
        s.name = fn->name;
        s.flags = nm.flags;
        if (s.name.n)
            named++;
        if (!RE_VEC_PUSH(&out->syms, a, s))
            return named;
    }
    return named;
}

static void note_mod(re_go_t *out) {
    out->info.found_module = out->mod.ok;
    out->info.text_va = out->mod.text;
    out->info.etext_va = out->mod.etext;
    out->info.data_va = out->mod.data;
    out->info.edata_va = out->mod.edata;
    out->info.types_va = out->mod.types;
    out->info.etypes_va = out->mod.etypes;
    out->info.typelinks_va = out->mod.typelinks;
    out->info.typelinks_n = out->mod.typelinks_n;
    out->info.itablinks_va = out->mod.itablinks;
    out->info.itablinks_n = out->mod.itablinks_n;
}

static uint64_t pcln_va(const re_go_head_t *h, const re_go_map_t *map) {
    uint64_t va = 0;
    if (map && map->off2va && map->off2va(map->ctx, h->at, &va))
        return va;
    return (map ? map->base : 0) + h->at;
}

bool re_go_open(re_span_t img, uint64_t text_lo, uint64_t text_hi, uint64_t entry_va,
                const re_go_map_t *map, re_arena_t *a, re_go_t *out) {
    uint32_t minor = 0;
    bool old;
    re_go_map_t flat;
    if (!out || !a || !re_span_valid(img) || text_hi <= text_lo)
        return false;
    init_out(out);
    if (!map) {
        memset(&flat, 0, sizeof(flat));
        map = &flat;
    }
    if (!re_golay_find(img, &out->head))
        return false;
    if (!re_pcln_read(img, &out->head, text_lo, text_hi, entry_va, a, &out->funcs, &out->inls))
        return false;
    re_pcln_files(img, &out->head, a, &out->files);
    read_bi(img, &out->info, &minor);
    out->info.n_named = copy_syms(out, minor, a);
    out->info.version = out->head.names_only ? 0u : out->head.ver;
    out->info.ptr_size = out->head.ptr;
    out->info.n_funcs = RE_VEC_LEN(&out->funcs);
    out->info.text_start = text_lo;
    out->info.magic = out->head.magic;
    out->info.quantum = out->head.quantum;
    out->info.names_only = out->head.names_only;
    out->info.pcln_off = out->head.at;
    old = minor == 2u || minor == 3u || minor == 4u;
    if (!out->head.names_only && !old &&
        re_gomod_find(img, map, pcln_va(&out->head, map), out->head.ver, out->head.ptr,
                      &out->mod)) {
        note_mod(out);
        re_gotype_load(img, map, &out->mod, minor, a, &out->types, &out->fields, &out->methods);
        re_goitab_load(img, map, &out->mod, &out->types, &out->methods, a, &out->itabs);
    }
    if (old || out->head.names_only || (out->head.ver == 12u && !out->mod.ok))
        out->info.types_unavailable = true;
    return true;
}
