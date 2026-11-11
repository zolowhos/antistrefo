// re_type.h - interned types, and the rule that a PDB type beats inference.
// Module: feature (C11).
// Owns: the type table, field layouts, and authoritative versus inferred marks.
// Depends: re_arena and re_vec. Inference never overwrites an authoritative field.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

typedef enum {
    RE_TY_VOID = 0,
    RE_TY_INT,
    RE_TY_FLOAT,
    RE_TY_PTR,
    RE_TY_ARRAY,
    RE_TY_STRUCT,
    RE_TY_UNION,
    RE_TY_ENUM,
    RE_TY_FUNC,
    RE_TY_TYPEDEF,
} re_ty_kind_t;

typedef struct {
    uint32_t id;
    uint8_t kind;
    uint16_t size;
    uint32_t elem; // pointee, element, or return type; 0 when none
    bool auth;
} re_ty_t;

typedef struct {
    int32_t offset;
    uint16_t size;
    bool auth;
    char name[16];
} re_ty_field_t;

typedef struct {
    re_vec_t types;  // re_ty_t
    re_vec_t fields; // re_ty_field_t, one struct under construction
} re_tys_t;

void re_tys_init(re_tys_t *t);

// The same kind, size, and element intern to one id.
uint32_t re_ty_intern(re_tys_t *t, re_ty_kind_t kind, uint16_t size, uint32_t elem, bool auth,
                      re_arena_t *a);

// Record a field. An authoritative field already at this offset is kept when
// the new note is only inferred.
bool re_ty_field(re_tys_t *t, int32_t offset, uint16_t size, bool auth, const char *name,
                 re_arena_t *a);

const re_ty_field_t *re_ty_field_at(const re_tys_t *t, int32_t offset);
#ifdef __cplusplus
}
#endif
