// re_gotype.h - Go type descriptors, kept only when the header validates.
// Module: feature (C11).
// Owns: kinds, struct fields, method sets, and the string and slice shapes.
// Depends: re_gomod, re_arena, re_vec, re_str. A bad kind is skipped, not invented.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/golang/type/re_gomod.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

#define RE_GO_K_ARRAY 17u
#define RE_GO_K_CHAN 18u
#define RE_GO_K_FUNC 19u
#define RE_GO_K_INTERFACE 20u
#define RE_GO_K_MAP 21u
#define RE_GO_K_PTR 22u
#define RE_GO_K_SLICE 23u
#define RE_GO_K_STRING 24u
#define RE_GO_K_STRUCT 25u

#define RE_GO_TY_NONE 0xffffffffu

typedef struct {
    int32_t offset;
    uint32_t type_index;
    re_str_t name;
    bool auth;
} re_gofield_t;

typedef struct {
    re_str_t name;
    uint64_t va;
    uint32_t type_index;
} re_gometh_t;

typedef struct {
    uint64_t va;
    uint8_t kind;
    uint8_t tflag;
    uint32_t size;
    uint32_t field0;
    uint32_t n_fields;
    uint32_t meth0;
    uint32_t n_meth;
    uint32_t elem;
    uint32_t key;
    re_str_t name;
    bool auth;
    bool opaque;
} re_gotype_t;

// go_ver is the buildinfo minor (20 for go1.20). Maps at 24 and later are opaque.
bool re_gotype_load(re_span_t img, const re_go_map_t *map, const re_gomod_t *md, uint32_t go_ver,
                    re_arena_t *a, re_vec_t *types, re_vec_t *fields, re_vec_t *methods);

bool re_go_map_opaque(uint32_t go_ver, uint8_t kind);

bool re_go_string(re_span_t img, const re_go_map_t *map, uint64_t header_va, uint32_t ptr,
                  re_span_t *out);
#ifdef __cplusplus
}
#endif
