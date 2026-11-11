// re_goabi.h - ABI0, ABIInternal, and the platform C ABI for cgo.
// Module: feature (C11).
// Owns: the per-function choice and the register assignment.
// Depends: re_arena, re_vec. A signature that is missing is not filled in.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

#define RE_GO_ABI_UNKNOWN 0u
#define RE_GO_ABI0 1u
#define RE_GO_ABI_INT 2u
#define RE_GO_ABI_C 3u

#define RE_GO_CLS_STACK 0u
#define RE_GO_CLS_INT 1u
#define RE_GO_CLS_FLOAT 2u

#define RE_GO_FUNCID_WRAPPER 22u
#define RE_GO_FLAG_ASM 4u

#define RE_GO_C_SYSV 0
#define RE_GO_C_WIN 1

typedef struct {
    uint8_t cls;
    uint8_t reg;
    uint16_t size;
    int32_t off;
    bool auth;
    bool result;
} re_go_slot_t;

typedef struct {
    uint16_t size;
    uint8_t align;
    uint8_t n_int;
    uint8_t n_float;
} re_go_arg_t;

uint8_t re_go_abi_of(uint32_t ver, uint32_t func_id, uint32_t flag, bool in_pcln);

bool re_go_abi_assign(uint8_t abi, int c_kind, const re_go_arg_t *args, uint32_t n_args,
                      const re_go_arg_t *rets, uint32_t n_rets, bool auth, re_arena_t *a,
                      re_vec_t *slots);

// Live bits are the registers that are live at entry. Bit 0 is the first integer
// register. No bits means there is nothing to infer.
bool re_go_abi_infer(uint32_t int_live, uint32_t float_live, re_arena_t *a, re_vec_t *slots);

const char *re_go_reg_name(uint8_t abi, int c_kind, uint8_t cls, uint8_t reg);
#ifdef __cplusplus
}
#endif
