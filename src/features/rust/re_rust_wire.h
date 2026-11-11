// re_rust_wire.h - the only Rust file that calls image, type, unwind, and fatstr.
// Module: feature (C11).
// Owns: section walks, type interning, and the unwind filter.
// Depends: re_rust.h, re_image, re_type, re_eh, re_tc. A failed shape is not interned.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/image/re_image.h"
#include "features/rust/re_rust.h"
#include "features/toolchain/re_tc.h"
#include "features/type/re_type.h"

bool re_rust_wire_open(const re_image_t *im, re_arena_t *a, re_rust_t *out);
bool re_rust_wire_types(const re_rust_t *r, re_tys_t *tys, re_arena_t *a);
bool re_rust_wire_str(const re_image_t *im, uint64_t va, size_t n, re_span_t *out);
bool re_rust_wire_fact(const re_rust_t *r, re_arena_t *a, re_tc_fact_t *out);

// GNU keeps LSDA. MSVC keeps FH3 and FH4. Cleanup is dropped unless keep_cleanup.
bool re_rust_eh_filter(const re_vec_t *in, uint8_t flavor, bool keep_cleanup, re_arena_t *a,
                       re_vec_t *out);
bool re_rust_wire_unwind(const re_image_t *im, uint8_t flavor, bool keep_cleanup, re_arena_t *a,
                         re_vec_t *out);
#ifdef __cplusplus
}
#endif
