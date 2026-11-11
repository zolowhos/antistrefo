// re_rust_vt.h - trait-object vtables in read-only data.
// Module: feature (C11).
// Owns: drop, size, alignment, and the method pointers that follow.
// Depends: re_rust.h. An alignment that is not a power of two is not a vtable.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "features/rust/re_rust.h"
#include "utils/text/re_strbuf.h"

bool re_rust_vt_ok(const re_rust_in_t *in, uint64_t vt_va, re_rust_vt_t *out, re_vec_t *meths,
                   re_arena_t *a);
bool re_rust_vt_scan(const re_rust_in_t *in, re_arena_t *a, re_rust_t *out);
bool re_rust_vt_call(uint32_t method, re_strbuf_t *out);
#ifdef __cplusplus
}
#endif
