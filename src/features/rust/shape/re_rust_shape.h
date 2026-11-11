// re_rust_shape.h - slices, Vec, String, trait objects, Option, and Result.
// Module: feature (C11).
// Owns: the structural checks. Field order is chosen per binary, then validated.
// Depends: re_rust.h, re_rust_vt.h. A shape that does not validate is not stored.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "features/rust/re_rust.h"

bool re_rust_shape_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out);
#ifdef __cplusplus
}
#endif
