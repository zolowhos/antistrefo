// re_gomod.c - find moduledata by the pointer it stores to the pclntab.
// Module: feature (C11).
// Owns: the layout table and the agreement checks.
// Depends: re_gomod.h. A future layout that does not agree yields no module.
#include "features/golang/type/re_gomod.h"

typedef struct {
    uint16_t ver;
    uint8_t text, etext, data, edata, types, etypes;
    uint8_t tlink, tln, ilink, iln, gofunc;
} md_lay_t;

// Pointer indexes from the start of moduledata. gofunc 255 means that generation
// has no gofunc slot. 1.20 and later insert coverage counters before types.
static const md_lay_t k_md[] = {
    {16, 22, 23, 26, 27, 35, 36, 40, 41, 43, 44, 255},
    {18, 22, 23, 26, 27, 35, 36, 40, 41, 43, 44, 255},
    {20, 22, 23, 26, 27, 37, 38, 44, 45, 47, 48, 40},
};

static bool slot(re_span_t img, uint64_t md, uint32_t ptr, uint8_t i, uint64_t *o) {
    if (i == 255)
        return false;
    return re_golay_u(img, md + (uint64_t)i * ptr, ptr, o);
}

static bool in_image(re_span_t img, const re_go_map_t *map, uint64_t va) {
    uint64_t off = 0;
    return re_golay_off(img, map, va, &off);
}

static bool ranges_ok(re_span_t img, const re_go_map_t *map, uint64_t data, uint64_t edata,
                      uint64_t types, uint64_t etypes) {
    if (data > edata)
        return false;
    if (data != 0 && !in_image(img, map, data))
        return false;
    if (types > etypes)
        return false;
    if (types != etypes && (!in_image(img, map, types) || !in_image(img, map, etypes - 1u)))
        return false;
    return true;
}

static bool links_ok(re_span_t img, const re_go_map_t *map, uint64_t tp, uint64_t tn, uint64_t ip,
                     uint64_t in) {
    if (tn > 1000000u || in > 1000000u)
        return false;
    if (tn != 0 && !in_image(img, map, tp))
        return false;
    if (in != 0 && !in_image(img, map, ip))
        return false;
    return true;
}

static bool take(re_span_t img, const re_go_map_t *map, uint64_t md, uint32_t ptr,
                 const md_lay_t *lay, uint64_t pcln_va, re_gomod_t *out) {
    uint64_t pch = 0;
    uint64_t text = 0;
    uint64_t etext = 0;
    uint64_t data = 0;
    uint64_t edata = 0;
    uint64_t types = 0;
    uint64_t etypes = 0;
    uint64_t tp = 0;
    uint64_t tn = 0;
    uint64_t ip = 0;
    uint64_t in = 0;
    uint64_t pcln = 0;
    uint64_t plen = 0;
    uint64_t gf = 0;
    if (!slot(img, md, ptr, 0, &pch) || pch != pcln_va)
        return false;
    if (!slot(img, md, ptr, lay->text, &text) || !slot(img, md, ptr, lay->etext, &etext))
        return false;
    if (text >= etext || !in_image(img, map, text) || !in_image(img, map, etext - 1u))
        return false;
    if (!slot(img, md, ptr, 13, &pcln) || pcln != pcln_va)
        return false;
    if (!slot(img, md, ptr, 14, &plen) || plen == 0)
        return false;
    if (!slot(img, md, ptr, lay->data, &data) || !slot(img, md, ptr, lay->edata, &edata))
        return false;
    if (!slot(img, md, ptr, lay->types, &types) || !slot(img, md, ptr, lay->etypes, &etypes))
        return false;
    if (!ranges_ok(img, map, data, edata, types, etypes))
        return false;
    if (!slot(img, md, ptr, lay->tlink, &tp) || !slot(img, md, ptr, lay->tln, &tn))
        return false;
    if (!slot(img, md, ptr, lay->ilink, &ip) || !slot(img, md, ptr, lay->iln, &in))
        return false;
    if (!links_ok(img, map, tp, tn, ip, in))
        return false;
    out->gofunc = 0;
    if (lay->gofunc != 255 && slot(img, md, ptr, lay->gofunc, &gf))
        out->gofunc = gf;
    out->off = md;
    out->text = text;
    out->etext = etext;
    out->data = data;
    out->edata = edata;
    out->types = types;
    out->etypes = etypes;
    out->typelinks = tp;
    out->typelinks_n = tn;
    out->itablinks = ip;
    out->itablinks_n = in;
    out->ptr = ptr;
    out->ok = true;
    return true;
}

bool re_gomod_find(re_span_t img, const re_go_map_t *map, uint64_t pcln_va, uint32_t ver,
                   uint32_t ptr, re_gomod_t *out) {
    uint64_t off;
    int li;
    if (!out || (ptr != 4u && ptr != 8u) || pcln_va == 0)
        return false;
    out->ok = false;
    for (off = 0; off + ptr <= img.n; off += ptr) {
        uint64_t v = 0;
        if (!re_golay_u(img, off, ptr, &v) || v != pcln_va)
            continue;
        for (li = (int)(sizeof(k_md) / sizeof(k_md[0])) - 1; li >= 0; li--) {
            if (ver >= 16u && k_md[li].ver > ver)
                continue;
            if (take(img, map, off, ptr, &k_md[li], pcln_va, out))
                return true;
        }
    }
    return false;
}
