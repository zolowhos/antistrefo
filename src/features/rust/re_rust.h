// re_rust.h - rustc version, crates, panic sites, and shapes in one image.
// Module: feature (C11).
// Owns: the rust info struct. A path is stored as a file, never as a function name.
// Depends: re_arena, re_vec, re_buf. triage does not call this. No name is invented.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

#define RE_RUST_FLAVOR_NONE 0u
#define RE_RUST_FLAVOR_MSVC 1u
#define RE_RUST_FLAVOR_GNU 2u

#define RE_RUST_DBG_NONE 0u
#define RE_RUST_DBG_PDB 1u
#define RE_RUST_DBG_DWARF 2u

#define RE_RUST_STR 1u
#define RE_RUST_SLICE 2u
#define RE_RUST_VEC 3u
#define RE_RUST_STRING 4u
#define RE_RUST_DYN 5u
#define RE_RUST_OPTION 6u
#define RE_RUST_RESULT 7u

// Toolchain has no language kind. A caller that wants the fact on the toolchain
// list pushes this value; re_tc_scan does not emit it.
#define RE_RUST_TC_KIND 5u

typedef struct {
    uint64_t va;
    uint64_t end;
} re_rust_fn_t;

typedef struct {
    re_span_t img;
    uint64_t base;
    re_span_t ro;
    uint64_t ro_va;
    re_span_t code;
    uint64_t code_va;
    const re_rust_fn_t *fns;
    size_t n_fns;
} re_rust_in_t;

typedef struct {
    re_str_t name;
    re_str_t version;
} re_rust_crate_t;

typedef struct {
    uint64_t va;
    uint64_t fn_va;
    re_str_t file;
    re_str_t note;
    uint32_t line;
    uint32_t col;
} re_rust_loc_t;

typedef struct {
    uint64_t va;
    re_str_t text;
} re_rust_lit_t;

typedef struct {
    uint64_t va;
    uint64_t drop_va;
    uint64_t size;
    uint64_t align;
    uint32_t meth_at;
    uint32_t n_meth;
} re_rust_vt_t;

typedef struct {
    uint8_t kind;
    uint64_t va;
    uint64_t aux;
    uint16_t size;
} re_rust_shape_t;

typedef struct {
    re_str_t hash;
    re_str_t version;
    uint8_t flavor;
    uint8_t debug;
    bool show_checks;
    re_vec_t crates; // re_rust_crate_t
    re_vec_t files;  // re_str_t
    re_vec_t locs;   // re_rust_loc_t
    re_vec_t lits;   // re_rust_lit_t
    re_vec_t vts;    // re_rust_vt_t
    re_vec_t meths;  // uint64_t
    re_vec_t shapes; // re_rust_shape_t
    re_vec_t names;  // re_str_t, never a path
} re_rust_t;

void re_rust_init(re_rust_t *r);

// False when the image span is unusable. An unknown hash is kept with an empty version.
bool re_rust_open(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out);

// False when name is empty or looks like a path. The scan never calls this with a path.
bool re_rust_add_name(re_rust_t *r, re_arena_t *a, re_str_t name);

static inline bool re_rust_in_code(const re_rust_in_t *in, uint64_t va) {
    return in && in->code.n && va >= in->code_va && va < in->code_va + in->code.n;
}
#ifdef __cplusplus
}
#endif
