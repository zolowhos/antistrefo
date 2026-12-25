// re_fgraph.h - the control flow graph the decompiler builds, for a reader to look at.
// Module: feature (C11).
// Owns: the block, edge and instruction tables of one function, copied out of the core.
// Depends: re_decompile, re_code, re_vec. Read only. Never invents an edge.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_func.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

// As many blocks as a drawn graph keeps by default. Past this a picture stops helping,
// and the caller says the rest was left out rather than drawing part as if it were all.
#define RE_FGRAPH_MAX 1024u

typedef enum {
    RE_FG_FLOW = 0, // the only way out: a jump, or running into the next block
    RE_FG_TAKEN,    // a conditional branch that is taken
    RE_FG_NOT,      // the same branch when it is not
    RE_FG_CASE,     // one or more entries of a jump table
} re_fg_kind_t;

// How a block ends when no edge says it already.
typedef enum {
    RE_FG_END_NONE = 0, // every way out is an edge
    RE_FG_END_RET,      // returns to the caller
    RE_FG_END_LEAVE,    // jumps to an address outside this function
    RE_FG_END_HALT,     // a trap, or a call that never returns
    RE_FG_END_UNKNOWN,  // an indirect jump whose targets are not known
} re_fg_end_t;

typedef struct {
    uint64_t va;
    uint64_t end;   // one past the last byte
    uint32_t i0;    // first instruction, an index into insns
    uint32_t n;     // how many
    uint32_t lost;  // blocks it leads to that are past the block cap
    uint8_t ending; // re_fg_end_t
} re_fg_block_t;

typedef struct {
    uint32_t from;
    uint32_t to;
    uint32_t n_case; // table entries behind a RE_FG_CASE edge, else 0
    uint8_t kind;    // re_fg_kind_t
} re_fg_edge_t;

typedef struct {
    re_vec_t insns;  // re_insn_t, ascending by address
    re_vec_t blocks; // re_fg_block_t, ascending by address. The entry is not always first
    re_vec_t edges;  // re_fg_edge_t, grouped by source block
    uint32_t entry;  // the block at the function's own address
    size_t n_all;    // blocks the function has, more than blocks holds when truncated
    bool truncated;  // the cap was hit. The blocks kept are the ones nearest the entry
} re_fgraph_t;

// Build the graph of f. Everything it returns lives in a. max_blocks of zero asks for
// RE_FGRAPH_MAX. False when nothing decoded, when the backend has no lifter, or when
// memory ran out: the caller has no graph and says so.
bool re_fgraph_build(const re_decomp_t *d, const re_func_t *f, size_t max_blocks, re_arena_t *a,
                     re_fgraph_t *out);

// The block holding va, or -1.
long re_fgraph_block_of(const re_fgraph_t *g, uint64_t va);
#ifdef __cplusplus
}
#endif
