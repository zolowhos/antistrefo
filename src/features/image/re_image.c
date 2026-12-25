// re_image.c - open a PE or ELF64 image into one record.
// Module: feature (C11).
// Owns: format dispatch and the PE-backed fill of the shared tables.
// Depends: re_image.h, re_elf, re_coff, re_format. Failure wipes the record.
#include "features/image/re_image.h"

#include "features/elf/re_elf.h"
#include "features/pe/re_coff.h"
#include "features/pe/re_format.h"

#include <string.h>

static void init_vecs(re_image_t *im) {
    re_vec_init(&im->sections, sizeof(re_image_sec_t));
    re_vec_init(&im->imports, sizeof(re_image_imp_t));
    re_vec_init(&im->exports, sizeof(re_image_exp_t));
    re_vec_init(&im->symbols, sizeof(re_image_sym_t));
    re_vec_init(&im->bounds, sizeof(re_image_bound_t));
}

static re_err_code_t fail_image(re_image_t *out, re_err_code_t e) {
    memset(out, 0, sizeof(*out));
    out->err.code = e;
    init_vecs(out);
    return e;
}

static bool push_sec(re_image_t *im, re_arena_t *a, const re_image_sec_t *s) {
    re_image_sec_t c = *s;
    return RE_VEC_PUSH(&im->sections, a, c);
}

static bool fill_sections(re_image_t *im, re_arena_t *a, const re_pe_t *pe) {
    for (uint16_t i = 0; i < pe->n_sec; i++) {
        const re_pe_section_t *s = &pe->sec[i];
        re_image_sec_t d;
        uint32_t virt = s->vsize > s->rsize ? s->vsize : s->rsize;
        memset(&d, 0, sizeof(d));
        memcpy(d.name, s->name, 8);
        d.va = pe->image_base + s->vaddr;
        d.virt_n = virt;
        d.raw_n = s->rsize;
        d.off = s->rptr;
        if (s->chars & (RE_SEC_EXEC | RE_SEC_CODE))
            d.flags |= RE_IMAGE_EXEC | RE_IMAGE_CODE;
        if (s->chars & RE_SEC_WRITE)
            d.flags |= RE_IMAGE_WRITE;
        if (s->chars & RE_SEC_READ)
            d.flags |= RE_IMAGE_READ;
        if (!push_sec(im, a, &d))
            return false;
    }
    return true;
}

static bool fill_imports(re_image_t *im, re_arena_t *a, const re_pe_t *pe) {
    uint32_t width = pe->pe32plus ? 8u : 4u;
    for (size_t i = 0; i < RE_VEC_LEN(&pe->imports); i++) {
        const re_pe_imp_t *imp = RE_VEC_PTR(&pe->imports, re_pe_imp_t, i);
        for (uint32_t k = 0; k < imp->n_syms; k++) {
            re_image_imp_t slot;
            re_str_t name;
            if ((size_t)imp->first_sym + k >= RE_VEC_LEN(&pe->syms))
                break;
            name = RE_VEC_AT(&pe->syms, re_str_t, (size_t)imp->first_sym + k);
            memset(&slot, 0, sizeof(slot));
            slot.slot = pe->image_base + (uint64_t)imp->first_thunk + (uint64_t)k * width;
            slot.dll = imp->dll;
            slot.name = name;
            if (!RE_VEC_PUSH(&im->imports, a, slot))
                return false;
        }
    }
    return true;
}

static bool fill_exports(re_image_t *im, re_arena_t *a, const re_pe_t *pe) {
    for (size_t i = 0; i < RE_VEC_LEN(&pe->exports); i++) {
        const re_pe_exp_t *e = RE_VEC_PTR(&pe->exports, re_pe_exp_t, i);
        re_image_exp_t x;
        memset(&x, 0, sizeof(x));
        x.va = pe->image_base + e->rva;
        x.name = e->name;
        x.ordinal = e->ordinal;
        if (!RE_VEC_PUSH(&im->exports, a, x))
            return false;
    }
    return true;
}

static bool fill_bounds(re_image_t *im, re_arena_t *a, const re_pe_t *pe) {
    for (size_t i = 0; i < RE_VEC_LEN(&pe->unwind); i++) {
        const re_pe_unwind_t *u = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        re_image_bound_t b;
        // A chained continuation is inside its function's bound, not a new one.
        if (u->end <= u->begin || re_pe_unwind_is_part(u))
            continue;
        b.va = pe->image_base + u->begin;
        b.end = pe->image_base + re_pe_unwind_fn_end(u);
        b.reach = 0;
        if (!RE_VEC_PUSH(&im->bounds, a, b))
            return false;
    }
    re_image_index_bounds(im);
    return true;
}

static bool fill_pe(re_image_t *im, re_arena_t *a, const re_pe_t *pe) {
    im->base = pe->image_base;
    im->machine = pe->machine;
    im->entry_rva = pe->entry_rva;
    im->entry_va = pe->image_base + pe->entry_rva;
    im->is_dll = pe->is_dll;
    im->pe32plus = pe->pe32plus;
    im->n_entry = 0;
    if (pe->entry_rva && im->n_entry < 8) {
        im->entries[im->n_entry++] = im->entry_va;
    }
    return fill_sections(im, a, pe) && fill_imports(im, a, pe) && fill_exports(im, a, pe) &&
           fill_bounds(im, a, pe);
}

bool re_image_bind_pe(re_image_t *out, re_span_t img, const re_pe_t *pe, re_arena_t *a) {
    if (!out || !pe || !a)
        return false;
    memset(out, 0, sizeof(*out));
    init_vecs(out);
    out->bytes = img;
    out->kind = pe->valid ? RE_IMAGE_PE : RE_IMAGE_NONE;
    out->pe = pe;
    if (!pe->valid)
        return false;
    return fill_pe(out, a, pe);
}

re_err_code_t re_image_open(re_span_t img, re_arena_t *a, re_image_t *out) {
    re_format_t fmt;
    re_err_code_t e;
    if (!out || !a)
        return RE_E_INTERNAL;
    memset(out, 0, sizeof(*out));
    init_vecs(out);
    out->bytes = img;
    fmt = re_format_detect(img);
    if (fmt == RE_FMT_PE) {
        e = re_pe_parse(img, a, &out->pe_store);
        if (e != RE_OK)
            return fail_image(out, e);
        out->kind = RE_IMAGE_PE;
        out->pe = &out->pe_store;
        if (!fill_pe(out, a, &out->pe_store))
            return fail_image(out, RE_E_NOMEM);
        re_coff_apply(out, a);
        return RE_OK;
    }
    if (fmt == RE_FMT_ELF)
        return re_elf_load(img, a, out);
    return fail_image(out, RE_E_NOTBIN);
}

const re_pe_t *re_image_pe(const re_image_t *im) {
    if (!im || im->kind != RE_IMAGE_PE || !im->pe || !im->pe->valid)
        return NULL;
    return im->pe;
}
