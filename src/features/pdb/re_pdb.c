// re_pdb.c - open a PDB span, match its GUID, then read what the pages hold.
// Module: feature (C11).
// Owns: the status, the info stream check, and copying names onto the image.
// Depends: re_msf, re_dbi, re_syms, re_tpi. Mismatch returns before any symbol is kept.
#include "features/pdb/re_pdb.h"

#include "features/pdb/dbi/re_dbi.h"
#include "features/pdb/msf/re_msf.h"
#include "features/pdb/syms/re_syms.h"
#include "features/pdb/tpi/re_tpi.h"

#include <string.h>

void re_pdb_init(re_pdb_t *p) {
    memset(p, 0, sizeof(*p));
    p->rec_stream = 0xFFFFu;
    re_vec_init(&p->publics, sizeof(re_pdb_pub_t));
    re_vec_init(&p->procs, sizeof(re_pdb_proc_t));
    re_vec_init(&p->locals, sizeof(re_pdb_local_t));
    re_vec_init(&p->globals, sizeof(re_pdb_pub_t));
    re_vec_init(&p->mods, sizeof(re_pdb_mod_t));
    re_vec_init(&p->contribs, sizeof(re_pdb_contrib_t));
    re_vec_init(&p->types, sizeof(re_pdb_type_t));
    re_vec_init(&p->fields, sizeof(re_pdb_field_t));
}

const char *re_pdb_status_name(re_pdb_status_t status) {
    switch (status) {
        case RE_PDB_OK:
            return "ok";
        case RE_PDB_NOT_FOUND:
            return "not_found";
        case RE_PDB_MISMATCH:
            return "mismatch";
        case RE_PDB_BAD:
            return "bad";
        case RE_PDB_ASK:
            return "ask";
        default:
            return "none";
    }
}

static bool read_info(const re_msf_t *m, const re_msf_stream_t *st, uint32_t n, re_pdb_t *out) {
    const re_msf_stream_t *s;
    int i;
    if (n < 2u)
        return false;
    s = &st[1];
    if (s->size < 28u || !re_msf_u32(m, s, 8, &out->age))
        return false;
    for (i = 0; i < 16; i++) {
        if (!re_msf_u8(m, s, 12u + (uint32_t)i, &out->guid[i]))
            return false;
    }
    out->dbi_age = out->age;
    if (n > 3u && st[3].size >= 64u)
        re_msf_u32(m, &st[3], 8, &out->dbi_age);
    return true;
}

static bool guid_ok(const re_pdb_t *p, const uint8_t *guid, uint32_t age, bool check, bool force) {
    if (!check || !guid || force)
        return true;
    if (p->age != age && p->dbi_age != age)
        return false;
    return memcmp(p->guid, guid, 16) == 0;
}

static void apply_one(re_image_t *im, re_arena_t *a, uint64_t va, uint32_t size, re_str_t name,
                      uint8_t kind) {
    re_image_sym_t sym;
    re_image_bound_t bound;
    if (!im || va == 0 || !name.p || im->symbols.esz != sizeof(sym))
        return;
    memset(&sym, 0, sizeof(sym));
    sym.va = va;
    sym.size = size;
    sym.name = name;
    sym.kind = kind;
    if (!RE_VEC_PUSH(&im->symbols, a, sym) || size == 0 || im->bounds.esz != sizeof(bound))
        return;
    bound.va = va;
    bound.end = va + size;
    bound.reach = 0;
    RE_VEC_PUSH(&im->bounds, a, bound);
}

static void apply_image(re_image_t *im, re_arena_t *a, const re_pdb_t *p) {
    size_t i;
    if (!im)
        return;
    for (i = 0; i < RE_VEC_LEN(&p->publics); i++) {
        const re_pdb_pub_t *s = RE_VEC_PTR(&p->publics, re_pdb_pub_t, i);
        apply_one(im, a, s->va, s->size, s->name, 2u);
    }
    for (i = 0; i < RE_VEC_LEN(&p->procs); i++) {
        const re_pdb_proc_t *s = RE_VEC_PTR(&p->procs, re_pdb_proc_t, i);
        apply_one(im, a, s->va, s->size, s->name, 1u);
    }
    re_image_index_bounds(im);
}

static void read_body(const re_msf_t *m, re_msf_stream_t *st, uint32_t n, re_image_t *im,
                      re_arena_t *a, re_pdb_t *out) {
    size_t i;
    if (n > 2u && !out->names_only)
        re_tpi_read(m, &st[2], a, out);
    if (n > 4u && !out->names_only)
        re_tpi_read(m, &st[4], a, out);
    if (n > 3u)
        re_dbi_read(m, &st[3], a, out);
    if (out->rec_stream != 0xFFFFu && out->rec_stream < n)
        re_syms_records(m, &st[out->rec_stream], im, a, out);
    for (i = 0; i < RE_VEC_LEN(&out->mods); i++) {
        const re_pdb_mod_t *mod = RE_VEC_PTR(&out->mods, re_pdb_mod_t, i);
        if (mod->stream != 0xFFFFu && mod->stream < n)
            re_syms_module(m, &st[mod->stream], mod->sym_bytes, im, a, out);
    }
    if (!out->names_only)
        apply_image(im, a, out);
}

static re_err_code_t read_as(re_span_t bytes, const uint8_t *guid, uint32_t age, bool check,
                             bool force, bool names, re_image_t *im, re_arena_t *a, re_pdb_t *out) {
    re_msf_t msf;
    re_msf_stream_t *st = NULL;
    uint32_t n = 0;
    re_pdb_init(out);
    if (!a || !re_msf_open(bytes, &msf) || !re_msf_streams(&msf, a, &st, &n) ||
        !read_info(&msf, st, n, out)) {
        re_pdb_init(out);
        out->status = RE_PDB_BAD;
        return RE_E_MALFORMED;
    }
    if (!guid_ok(out, guid, age, check, force)) {
        re_pdb_init(out);
        out->status = RE_PDB_MISMATCH;
        return RE_E_MALFORMED;
    }
    out->names_only = names;
    read_body(&msf, st, n, im, a, out);
    out->status = RE_PDB_OK;
    return RE_OK;
}

re_err_code_t re_pdb_read(re_span_t bytes, const uint8_t *expect_guid, uint32_t expect_age,
                          bool check_id, bool force, re_image_t *im, re_arena_t *a, re_pdb_t *out) {
    return read_as(bytes, expect_guid, expect_age, check_id, force, false, im, a, out);
}

re_err_code_t re_pdb_read_names(re_span_t bytes, const uint8_t *expect_guid, uint32_t expect_age,
                                bool check_id, bool force, re_image_t *im, re_arena_t *a,
                                re_pdb_t *out) {
    return read_as(bytes, expect_guid, expect_age, check_id, force, true, im, a, out);
}

void re_pdb_emit(re_jw_t *w, const re_pdb_t *p) {
    re_pdb_status_t status = p ? p->status : RE_PDB_NONE;
    re_jw_key(w, "pdb");
    re_jw_obj(w);
    re_jw_kcstr(w, "status", re_pdb_status_name(status));
    if (p && status == RE_PDB_OK) {
        re_jw_ku64(w, "publics", RE_VEC_LEN(&p->publics));
        re_jw_ku64(w, "procs", RE_VEC_LEN(&p->procs));
        re_jw_ku64(w, "types", RE_VEC_LEN(&p->types));
    }
    re_jw_obj_end(w);
}
