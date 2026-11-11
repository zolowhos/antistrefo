// re_rust_abi.c - two registers or a hidden return pointer, checked against the caller.
// Module: feature (C11).
// Owns: the inference. The rustc version is not an input.
// Depends: re_rust_abi.h. A hole in the C register prefix is refused by the live count.
#include "features/rust/abi/re_rust_abi.h"

static uint8_t ret_of(const re_rust_live_t *s) {
    if (s->sret)
        return RE_RUST_RET_SRET;
    if (s->rax && s->rdx)
        return RE_RUST_RET_PAIR;
    if (s->rax)
        return RE_RUST_RET_SCALAR;
    return RE_RUST_RET_NONE;
}

static bool args_ok(uint8_t cc, uint8_t n) {
    if (cc == RE_RUST_CC_SYSV)
        return n <= 16u;
    if (cc == RE_RUST_CC_WIN)
        return n <= 16u;
    return false;
}

bool re_rust_abi_infer(uint8_t cc, const re_rust_live_t *callee, const re_rust_live_t *caller,
                       re_rust_abi_t *out) {
    uint8_t ret;
    if (!callee || !out || !args_ok(cc, callee->n_arg))
        return false;
    ret = ret_of(callee);
    if (caller) {
        if (!args_ok(cc, caller->n_arg) || caller->n_arg != callee->n_arg)
            return false;
        if (ret_of(caller) != ret)
            return false;
    }
    out->cc = cc;
    out->n_arg = callee->n_arg;
    out->ret = ret;
    return true;
}
