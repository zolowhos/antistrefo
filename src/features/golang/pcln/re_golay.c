// re_golay.c - the pclntab version table and the header that matches it.
// Module: feature (C11).
// Owns: magic lookup, header fields, and the per-version _func offsets.
// Depends: re_golay.h, re_buf, re_gopath.h. An unknown magic uses the newest
//           layout for names only, and a header whose rows do not fit is refused.
#include "features/golang/pcln/re_golay.h"

#include "features/golang/re_gopath.h"

typedef struct {
    uint32_t magic;
    uint16_t ver;
    uint8_t fword;
    uint8_t nword;
    uint8_t cword;
    uint8_t filew;
    uint8_t pword;
    uint8_t tword;
    uint8_t field4;
    uint8_t entry_off;
    uint8_t entry_u32;
} go_lay_t;

// Word indexes are pointer-sized slots starting at byte 8. 255 means the field
// is not in the header: ver12 keeps the functab inline and the names in place.
static const go_lay_t k_lay[] = {
    {0xfffffffb, 12, 255, 255, 255, 255, 255, 255, 0, 0, 0},
    {0xfffffffa, 16, 6, 2, 3, 4, 5, 255, 0, 0, 0},
    {0xfffffff0, 18, 7, 3, 4, 5, 6, 2, 1, 1, 1},
    {0xfffffff1, 20, 7, 3, 4, 5, 6, 2, 1, 1, 1},
};

static const re_go_floc_t k_floc[] = {
    {8, 12, RE_GO_ABSENT, 20, 24, 28, 32, RE_GO_ABSENT, RE_GO_ABSENT, RE_GO_ABSENT, RE_GO_ABSENT,
     36, 40, 8, 1},
    {4, 8, RE_GO_ABSENT, 16, 20, 24, 28, RE_GO_ABSENT, RE_GO_ABSENT, RE_GO_ABSENT, RE_GO_ABSENT, 32,
     36, 4, 1},
    {8, 12, 16, 20, 24, 28, 32, RE_GO_ABSENT, RE_GO_ABSENT, 36, RE_GO_ABSENT, 39, 40, 8, 0},
    {4, 8, 12, 16, 20, 24, 28, RE_GO_ABSENT, RE_GO_ABSENT, 32, RE_GO_ABSENT, 35, 36, 4, 0},
    {4, 8, 12, 16, 20, 24, 28, RE_GO_ABSENT, RE_GO_ABSENT, 32, RE_GO_ABSENT, 35, 36, 4, 0},
    {4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 41, 43, 44, 4, 0},
};

static const uint16_t k_floc_ver[] = {12, 12, 16, 16, 18, 20};
static const uint8_t k_floc_ptr[] = {8, 4, 8, 4, 0, 0};

bool re_golay_u(re_span_t img, uint64_t off, uint32_t width, uint64_t *out) {
    uint32_t v = 0;
    if (width == 4) {
        if (!re_rd32(img, off, &v))
            return false;
        *out = v;
        return true;
    }
    if (width == 8)
        return re_rd64(img, off, out);
    return false;
}

bool re_golay_uvar(re_span_t img, uint64_t *off, uint64_t end, uint32_t *out) {
    uint32_t v = 0;
    uint32_t shift = 0;
    if (!off || !out)
        return false;
    for (;;) {
        uint8_t b = 0;
        if (*off >= end || shift > 28u || !re_rd8(img, *off, &b))
            return false;
        *off += 1u;
        v |= (uint32_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            *out = v;
            return true;
        }
        shift += 7u;
    }
}

bool re_golay_off(re_span_t img, const re_go_map_t *m, uint64_t va, uint64_t *off) {
    uint64_t o = 0;
    uint64_t base = m ? m->base : 0;
    if (m && m->va2off) {
        if (!m->va2off(m->ctx, va, &o))
            return false;
    } else {
        if (va < base)
            return false;
        o = va - base;
    }
    if (o >= img.n)
        return false;
    *off = o;
    return true;
}

static bool word_at(re_span_t img, uint64_t at, uint32_t ptr, uint32_t w, uint64_t *o) {
    return re_golay_u(img, at + 8u + (uint64_t)w * ptr, ptr, o);
}

static bool prefix_ok(re_span_t img, uint64_t at, uint32_t *ptr, uint32_t *q) {
    uint8_t b4 = 0;
    uint8_t b5 = 0;
    uint8_t b6 = 0;
    uint8_t b7 = 0;
    if (!re_rd8(img, at + 4u, &b4) || !re_rd8(img, at + 5u, &b5))
        return false;
    if (!re_rd8(img, at + 6u, &b6) || !re_rd8(img, at + 7u, &b7))
        return false;
    if (b4 != 0 || b5 != 0)
        return false;
    if (b6 != 1u && b6 != 2u && b6 != 4u)
        return false;
    if (b7 != 4u && b7 != 8u)
        return false;
    *ptr = b7;
    *q = b6;
    return true;
}

static const go_lay_t *lay_of(uint32_t magic, bool *names_only) {
    size_t i;
    *names_only = false;
    for (i = 0; i < sizeof(k_lay) / sizeof(k_lay[0]); i++) {
        if (k_lay[i].magic == magic)
            return &k_lay[i];
    }
    if (magic >= 0xfffffff2u && magic <= 0xfffffffeu) {
        *names_only = true;
        return &k_lay[sizeof(k_lay) / sizeof(k_lay[0]) - 1u];
    }
    return NULL;
}

static bool sec_off(re_span_t img, uint64_t at, uint32_t ptr, uint8_t word, uint64_t self,
                    uint64_t *out) {
    uint64_t rel = 0;
    if (word == RE_GO_WORD_NONE) {
        *out = self;
        return true;
    }
    if (!word_at(img, at, ptr, word, &rel))
        return false;
    if (rel > img.n || at > img.n - rel)
        return false;
    *out = at + rel;
    return true;
}

static bool functab_fits(re_span_t img, const re_go_head_t *h) {
    uint64_t nbytes = ((uint64_t)h->nfunc * 2u + 1u) * h->field;
    if (h->functab > img.n || nbytes > img.n - h->functab)
        return false;
    return true;
}

static bool fill_head(re_span_t img, uint64_t at, uint32_t magic, const go_lay_t *lay,
                      bool names_only, uint32_t ptr, uint32_t quantum, re_go_head_t *h) {
    uint64_t nf = 0;
    uint64_t nfiles = 0;
    if (!word_at(img, at, ptr, 0, &nf) || nf == 0 || nf > RE_GO_NFUNC_MAX)
        return false;
    h->magic = magic;
    h->ver = names_only ? 20u : lay->ver;
    h->ptr = ptr;
    h->quantum = quantum;
    h->nfunc = (uint32_t)nf;
    h->field = lay->field4 ? 4u : ptr;
    h->entry_size = lay->entry_u32 ? 4u : ptr;
    h->entry_off = lay->entry_off != 0;
    h->names_only = names_only;
    h->at = at;
    h->nfiles = 0;
    h->text_hdr = 0;
    if (lay->fword == RE_GO_WORD_NONE)
        h->functab = at + 8u + ptr;
    else if (!sec_off(img, at, ptr, lay->fword, at, &h->functab))
        return false;
    if (!functab_fits(img, h))
        return false;
    h->func_base = lay->ver == 12 && !names_only ? at : h->functab;
    if (!sec_off(img, at, ptr, lay->nword, at, &h->names))
        return false;
    if (!sec_off(img, at, ptr, lay->cword, at, &h->cutab))
        return false;
    if (!sec_off(img, at, ptr, lay->filew, at, &h->filetab))
        return false;
    if (!sec_off(img, at, ptr, lay->pword, at, &h->pctab))
        return false;
    if (lay->tword != RE_GO_WORD_NONE && !word_at(img, at, ptr, lay->tword, &h->text_hdr))
        return false;
    if (lay->ver != 12 && word_at(img, at, ptr, 1, &nfiles) && nfiles <= RE_GO_NFUNC_MAX)
        h->nfiles = (uint32_t)nfiles;
    return true;
}

static bool header_at(re_span_t img, uint64_t at, uint32_t magic, re_go_head_t *h) {
    const go_lay_t *lay;
    bool names_only = false;
    uint32_t ptr = 0;
    uint32_t quantum = 0;
    uint32_t stored = 0;
    if (!re_rd32(img, at, &stored) || stored != magic)
        return false;
    lay = lay_of(magic, &names_only);
    if (!lay || !prefix_ok(img, at, &ptr, &quantum))
        return false;
    return fill_head(img, at, magic, lay, names_only, ptr, quantum, h);
}

bool re_golay_find(re_span_t img, re_go_head_t *out) {
    uint64_t i;
    if (!out || !re_span_valid(img))
        return false;
    for (i = 0; i + 8u <= img.n; i += 4u) {
        uint8_t b = 0;
        uint32_t magic = 0;
        if (!re_rd8(img, i, &b) || b < 0xf0u || b == 0xffu)
            continue;
        if (!re_rd32(img, i, &magic))
            return false;
        if ((magic & 0xffffff00u) != 0xffffff00u)
            continue;
        if (!header_at(img, i, magic, out))
            continue;
        return true;
    }
    return false;
}

bool re_golay_floc(const re_go_head_t *h, re_go_floc_t *out) {
    size_t i;
    if (!h || !out)
        return false;
    for (i = 0; i < sizeof(k_floc) / sizeof(k_floc[0]); i++) {
        if (k_floc_ver[i] != h->ver)
            continue;
        if (k_floc_ptr[i] != 0 && k_floc_ptr[i] != h->ptr)
            continue;
        *out = k_floc[i];
        return true;
    }
    return false;
}

bool re_golay_row(re_span_t img, const re_go_head_t *h, uint32_t i, uint64_t *entry,
                  uint64_t *foff) {
    uint64_t at;
    if (!h || !entry || !foff)
        return false;
    at = h->functab + (uint64_t)i * h->field * 2u;
    return re_golay_u(img, at, h->field, entry) && re_golay_u(img, at + h->field, h->field, foff);
}
