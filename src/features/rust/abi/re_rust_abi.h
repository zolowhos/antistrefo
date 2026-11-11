// re_rust_abi.h - return and argument shape from liveness, not from a rustc version.
// Module: feature (C11).
// Owns: the C register order, a two-register return, and the hidden return pointer.
// Depends: none. A callee that disagrees with its caller is refused.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#define RE_RUST_CC_SYSV 1u
#define RE_RUST_CC_WIN 2u

#define RE_RUST_RET_NONE 0u
#define RE_RUST_RET_SCALAR 1u
#define RE_RUST_RET_PAIR 2u
#define RE_RUST_RET_SRET 3u

typedef struct {
    uint8_t n_arg;
    bool rax;
    bool rdx;
    bool sret;
} re_rust_live_t;

typedef struct {
    uint8_t cc;
    uint8_t n_arg;
    uint8_t ret;
} re_rust_abi_t;

// caller may be NULL when there is no caller to check. Both sides must agree when it
// is set. n_arg is a prefix of the C register order; a hole is not representable.
bool re_rust_abi_infer(uint8_t cc, const re_rust_live_t *callee, const re_rust_live_t *caller,
                       re_rust_abi_t *out);
#ifdef __cplusplus
}
#endif
