// re_eh_piece.h - the code an exception table points at, and whose code it is.
// Module: feature (C11).
// Owns: one record per catch, unwind, filter, finally and handler entry point.
// Depends: re_code, re_func. A piece without a table that names it is not reported.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

typedef enum {
    RE_EHP_CATCH = 0, // the body of a C++ catch
    RE_EHP_DTOR,      // destroys what a frame holds while it is unwound
    RE_EHP_FILTER,    // decides whether an __except takes the exception
    RE_EHP_FINALLY,   // the body of a __finally
    RE_EHP_EXCEPT,    // the body of an __except, only where it was split off
    RE_EHP_HANDLER,   // 32-bit: hands the function's table to the C++ runtime
    RE_EHP_KINDS,
} re_ehp_kind_t;

// ordinal counts the pieces of one kind within one parent, in address order.
typedef struct {
    uint64_t va;
    uint64_t parent;
    uint32_t ordinal;
    uint8_t kind; // re_ehp_kind_t
} re_eh_piece_t;

// Every piece of every function, sorted by address, one record per address. A piece the
// linker folded for several functions is given to the first of them.
bool re_eh_pieces(const re_code_t *c, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out);

// "catch", "dtor", "filt", "fin", "except" or "ehhandler", the spelling Microsoft uses.
const char *re_ehp_name(uint8_t kind);
#ifdef __cplusplus
}
#endif
