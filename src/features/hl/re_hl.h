// re_hl.h - CFG, SSA, and the AST tags the later printer fills in.
// Module: feature (C11).
// Owns: re_hl_cfg, re_hl_ssa, re_hl_opt, and the reserved AST tags.
// Depends: re_ir and re_arena. No block cap. Allocation failure is an error.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/dec/re_ir.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

// Reserved for the C++ emitter. The C printer does not emit them yet.
typedef enum {
    RE_HL_RET_MULTI = 1, // a return of more than one value
    RE_HL_SET_MULTI,     // a store of more than one value
    RE_HL_GO,            // a goto used only when the source shape is gone
} re_hl_ast_t;

// A branch's extra field is the taken block index. A conditional also falls
// through to the next block. A block with no terminator falls through.
typedef struct {
    re_vec_t succ; // uint32_t
    re_vec_t pred;
} re_hl_blk_t;

typedef struct {
    re_hl_blk_t *blk;
    uint32_t n;
    uint8_t *seen; // one byte per block, 1 when the entry can reach it
    uint32_t *rpo; // reverse postorder of the reachable blocks
    uint32_t n_rpo;
    uint32_t *idom; // n when unknown; the entry dominates itself
} re_hl_cfg_t;

bool re_hl_cfg(const re_ir_func_t *f, re_hl_cfg_t *out, re_arena_t *a);
bool re_hl_ssa(re_ir_func_t *f, re_arena_t *a);
bool re_hl_opt(re_ir_func_t *f, re_arena_t *a);
#ifdef __cplusplus
}
#endif
