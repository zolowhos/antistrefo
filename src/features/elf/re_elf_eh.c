// re_elf_eh.c - .eh_frame FDE ranges as function-bound evidence.
// Module: feature (C11).
// Owns: CIE pointer encoding and the FDE pc range. Unknown encodings are skipped.
// Depends: re_elf.h, re_buf. A bad FDE adds no range.
#include "features/elf/re_elf.h"

#define DW_EH_PE_omit 0xffu
#define DW_EH_PE_pcrel 0x10u
#define DW_EH_PE_udata2 0x02u
#define DW_EH_PE_udata4 0x03u
#define DW_EH_PE_udata8 0x04u
#define DW_EH_PE_sdata2 0x0au
#define DW_EH_PE_sdata4 0x0bu
#define DW_EH_PE_sdata8 0x0cu

static bool uleb(re_span_t s, uint64_t *at, uint64_t *out) {
    uint64_t v = 0;
    unsigned shift = 0;
    for (int i = 0; i < 10; i++) {
        uint8_t b = 0;
        if (!re_rd8(s, *at, &b))
            return false;
        *at += 1;
        v |= (uint64_t)(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            *out = v;
            return true;
        }
        shift += 7;
    }
    return false;
}

static bool read_encoded(re_span_t s, uint64_t *at, uint8_t enc, uint64_t field_va, uint64_t *out) {
    uint8_t fmt = (uint8_t)(enc & 0x0fu);
    uint64_t base = (enc & DW_EH_PE_pcrel) ? field_va : 0;
    uint64_t n = 0;
    int64_t rel = 0;
    if (enc == DW_EH_PE_omit)
        return false;
    if (fmt == 0 || fmt == DW_EH_PE_udata8 || fmt == DW_EH_PE_sdata8)
        n = 8;
    else if (fmt == DW_EH_PE_udata4 || fmt == DW_EH_PE_sdata4)
        n = 4;
    else if (fmt == DW_EH_PE_udata2 || fmt == DW_EH_PE_sdata2)
        n = 2;
    else
        return false;
    if (n == 8 && !re_rd64(s, *at, (uint64_t *)&rel))
        return false;
    if (n == 4) {
        uint32_t v = 0;
        if (!re_rd32(s, *at, &v))
            return false;
        rel = (fmt == DW_EH_PE_sdata4) ? (int64_t)(int32_t)v : (int64_t)v;
    }
    if (n == 2) {
        uint16_t v = 0;
        if (!re_rd16(s, *at, &v))
            return false;
        rel = (fmt == DW_EH_PE_sdata2) ? (int64_t)(int16_t)v : (int64_t)v;
    }
    *at += n;
    *out = base + (uint64_t)rel;
    return true;
}

static bool cie_encoding(re_span_t sec, uint64_t body, uint64_t end, uint8_t *enc) {
    uint8_t ver = 0;
    uint64_t at = body;
    uint64_t skip = 0;
    uint8_t auglen_b = 0;
    char aug[8];
    size_t n = 0;
    *enc = 0;
    if (!re_rd8(sec, at, &ver) || ver == 0 || ver > 3)
        return false;
    at++;
    while (n + 1 < sizeof(aug)) {
        uint8_t b = 0;
        if (!re_rd8(sec, at, &b))
            return false;
        at++;
        aug[n++] = (char)b;
        if (b == 0)
            break;
    }
    aug[n] = 0;
    if (!uleb(sec, &at, &skip) || !uleb(sec, &at, &skip) || !uleb(sec, &at, &skip))
        return false;
    if (aug[0] != 'z')
        return at <= end;
    if (!uleb(sec, &at, &skip))
        return false;
    for (size_t i = 1; aug[i]; i++) {
        if (aug[i] == 'R') {
            if (!re_rd8(sec, at, enc))
                return false;
            return true;
        }
        if (!re_rd8(sec, at, &auglen_b))
            return false;
        at++;
        (void)auglen_b;
    }
    return at <= end;
}

// One record covers a whole PLT section. Every entry there is a stub of its own, and
// taking the section for one function hides all of them.
static bool is_plt(const re_image_sec_t *s) {
    return s->name[0] == '.' && s->name[1] == 'p' && s->name[2] == 'l' && s->name[3] == 't';
}

static bool push_fde(re_image_t *im, re_arena_t *a, uint64_t va, uint64_t n) {
    re_image_bound_t b;
    bool exec = false;
    if (n == 0)
        return true;
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *s = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if (!(s->flags & RE_IMAGE_EXEC) || va < s->va || va - s->va >= s->virt_n)
            continue;
        if (is_plt(s))
            return true;
        exec = true;
    }
    if (!exec)
        return true;
    b.va = va;
    b.end = va + n;
    b.reach = 0;
    return RE_VEC_PUSH(&im->bounds, a, b);
}

static bool walk_fde(re_span_t sec, uint64_t sec_va, uint64_t at, uint64_t end, uint8_t enc,
                     re_image_t *im, re_arena_t *a) {
    uint64_t pc = 0;
    uint64_t range = 0;
    uint64_t field = sec_va + at;
    if (!read_encoded(sec, &at, enc, field, &pc))
        return true;
    if (!read_encoded(sec, &at, (uint8_t)(enc & 0x0fu), 0, &range))
        return true;
    if (at > end)
        return true;
    return push_fde(im, a, pc, range);
}

re_err_code_t re_elf_eh_bounds(re_span_t img, re_arena_t *a, re_image_t *im) {
    re_span_t sec;
    uint64_t sec_va = 0;
    uint64_t at = 0;
    const re_image_sec_t *s = NULL;
    for (size_t i = 0; i < RE_VEC_LEN(&im->sections); i++) {
        const re_image_sec_t *c = RE_VEC_PTR(&im->sections, re_image_sec_t, i);
        if (re_str_eq_cstr(re_str(c->name), ".eh_frame")) {
            s = c;
            break;
        }
    }
    if (!s || !re_rd(img, s->off, s->raw_n, &sec))
        return RE_OK;
    sec_va = s->va;
    {
        uint8_t enc = 0xff;
        while (at + 4 < sec.n) {
            uint32_t len32 = 0;
            uint64_t len = 0;
            uint64_t body;
            uint32_t id = 0;
            if (!re_rd32(sec, at, &len32))
                return RE_OK;
            at += 4;
            if (len32 == 0)
                return RE_OK;
            if (len32 == 0xffffffffu) {
                if (!re_rd64(sec, at, &len))
                    return RE_OK;
                at += 8;
            } else {
                len = len32;
            }
            if (len > sec.n - at)
                return RE_OK;
            body = at;
            if (!re_rd32(sec, at, &id))
                return RE_OK;
            if (id == 0) {
                if (!cie_encoding(sec, at + 4, at + len, &enc))
                    enc = 0xff;
            } else if (enc != 0xff) {
                if (!walk_fde(sec, sec_va, at + 4, at + len, enc, im, a))
                    return RE_E_NOMEM;
            }
            at = body + len;
        }
    }
    return RE_OK;
}
