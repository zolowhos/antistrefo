// re_ptrregs.h - which known pointer each x64 register holds.
// Module: feature (C11).
// Owns: the sixteen register values and what one instruction does to them.
// Depends: re_disasm. An instruction it does not know empties every register.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/meta/re_disasm.h"
#include "utils/text/re_str.h"

#define RE_PTR_REGS 16u

typedef enum {
    RE_PTR_NONE = 0,
    RE_PTR_IMPORT,
    RE_PTR_FUNC,
    RE_PTR_ADDR,
    RE_PTR_LOOKUP,
} re_ptr_kind_t;

typedef struct {
    uint8_t kind;
    uint64_t to;
    uint64_t from;
    re_str_t name;
} re_ptrval_t;

typedef struct {
    re_ptrval_t r[RE_PTR_REGS];
    uint32_t live;
} re_ptrregs_t;

void re_ptrregs_clear(re_ptrregs_t *s);

void re_ptrregs_put(re_ptrregs_t *s, unsigned reg, const re_ptrval_t *v);

re_ptrval_t re_ptrregs_get(const re_ptrregs_t *s, unsigned reg);

void re_ptrregs_call(re_ptrregs_t *s);

void re_ptrregs_step(re_ptrregs_t *s, const re_insn_t *in);
#ifdef __cplusplus
}
#endif
