// re_rust_panic.h - panic location records in read-only data.
// Module: feature (C11).
// Owns: the field order for one binary, and the file:line:col note.
// Depends: re_rust.h. A record that fails a check is left out, not repaired.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "features/rust/re_rust.h"

bool re_rust_panic_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out);
#ifdef __cplusplus
}
#endif
