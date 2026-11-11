// re_type.c - interned types and field notes that refuse to clobber a PDB type.
// Module: feature (C11).
// Owns: the intern table and the one-struct field list.
// Depends: re_type.h. An inferred note does not replace an authoritative field.
#include "features/type/re_type.h"

#include <string.h>

void re_tys_init(re_tys_t *t) {
    re_vec_init(&t->types, sizeof(re_ty_t));
    re_vec_init(&t->fields, sizeof(re_ty_field_t));
}

uint32_t re_ty_intern(re_tys_t *t, re_ty_kind_t kind, uint16_t size, uint32_t elem, bool auth,
                      re_arena_t *a) {
    re_ty_t row;
    for (size_t i = 0; i < RE_VEC_LEN(&t->types); i++) {
        re_ty_t *e = RE_VEC_PTR(&t->types, re_ty_t, i);
        if (e->kind == kind && e->size == size && e->elem == elem) {
            if (auth)
                e->auth = true;
            return e->id;
        }
    }
    memset(&row, 0, sizeof(row));
    row.id = (uint32_t)RE_VEC_LEN(&t->types) + 1u;
    row.kind = (uint8_t)kind;
    row.size = size;
    row.elem = elem;
    row.auth = auth;
    if (!RE_VEC_PUSH(&t->types, a, row))
        return 0;
    return row.id;
}

static void copy_name(char *dst, const char *src) {
    size_t i = 0;
    if (!src) {
        dst[0] = 0;
        return;
    }
    for (; i + 1u < 16u && src[i]; i++)
        dst[i] = src[i];
    dst[i] = 0;
}

bool re_ty_field(re_tys_t *t, int32_t offset, uint16_t size, bool auth, const char *name,
                 re_arena_t *a) {
    re_ty_field_t row;
    for (size_t i = 0; i < RE_VEC_LEN(&t->fields); i++) {
        re_ty_field_t *f = RE_VEC_PTR(&t->fields, re_ty_field_t, i);
        if (f->offset != offset)
            continue;
        if (f->auth && !auth)
            return true;
        f->size = size;
        f->auth = auth || f->auth;
        if (name)
            copy_name(f->name, name);
        return true;
    }
    memset(&row, 0, sizeof(row));
    row.offset = offset;
    row.size = size;
    row.auth = auth;
    copy_name(row.name, name);
    return RE_VEC_PUSH(&t->fields, a, row);
}

const re_ty_field_t *re_ty_field_at(const re_tys_t *t, int32_t offset) {
    for (size_t i = 0; i < RE_VEC_LEN(&t->fields); i++) {
        const re_ty_field_t *f = RE_VEC_PTR(&t->fields, re_ty_field_t, i);
        if (f->offset == offset)
            return f;
    }
    return NULL;
}
