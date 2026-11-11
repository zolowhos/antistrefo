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
#include "utils/text/re_strbuf.h"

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

// A callee summary. Kept in the caller's cache for the process. The sidecar
// section table cannot grow without a version bump, so this is not written out.
typedef struct {
    uint64_t entry;
    bool returns_arg;
    uint16_t arg;
    bool noreturn;
    uint16_t preserved; // low 16 registers the body does not write
} re_hl_sum_t;

typedef struct {
    re_vec_t items; // re_hl_sum_t
} re_hl_cache_t;

void re_hl_cache_init(re_hl_cache_t *c);

// Callees before callers. A function already in the cache is reused.
bool re_hl_sums(re_ir_func_t **fns, size_t n, re_hl_cache_t *c, re_arena_t *a);

// One variable after SSA. A stack slot is keyed by its offset. A phi web shares
// one id. An offset no instruction addresses is absent.
typedef struct {
    uint8_t space;
    uint16_t offset;
    uint32_t id;
} re_hl_name_t;

bool re_hl_leave(re_ir_func_t *f, re_vec_t *names, re_arena_t *a);

typedef enum {
    RE_HL_RG_LOOP = 1,
    RE_HL_RG_SWITCH,
    RE_HL_RG_GOTO,
} re_hl_rg_t;

typedef struct {
    uint8_t kind;
    int64_t cond;
    int64_t cases[4];
    uint32_t n_cases;
} re_hl_region_t;

// Loops and switches from the CFG. A branch that is neither is a goto.
bool re_hl_structure(const re_ir_func_t *f, re_vec_t *regions, re_arena_t *a);

typedef enum {
    RE_HL_AST_LOCAL = 1,
    RE_HL_AST_FIELD,
    RE_HL_AST_CALL,
    RE_HL_AST_RET,
    RE_HL_AST_STORE,
} re_hl_ast_k_t;

typedef struct {
    uint8_t kind;
    const char *a;
    const char *b;
    int64_t val;
    uint64_t addr;
} re_hl_node_t;

typedef struct {
    uint32_t off;
    uint32_t n;
    uint64_t addr;
    uint8_t kind;
} re_hl_tok_t;

bool re_hl_print(const re_hl_node_t *nodes, size_t n, re_strbuf_t *out, re_vec_t *toks,
                 re_arena_t *a);

// The printed return and store match the IR ops on the same inputs.
bool re_hl_agree(const re_ir_func_t *f, const char *text);
#ifdef __cplusplus
}
#endif
