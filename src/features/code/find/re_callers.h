// re_callers.h - who calls a function, and what it calls.
// Module: feature (C11).
// Owns: telling a function's own jumps from the references that enter or leave it.
// Depends: re_func, re_xref. Read only over both.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>

#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

// Index of the function va is in, or -1: the one the unwind table names when the scan has it,
// and the plain lookup otherwise. pe may be NULL.
long re_func_home(const re_fscan_t *scan, const re_pe_t *pe, uint64_t va);

// The same, with a part answered by the function it belongs to. Compilers move the rarely run
// part of a function far away, where the scan lists it as a function of its own.
long re_func_whole(const re_fscan_t *scan, const re_pe_t *pe, uint64_t va);

// References into fn from outside it, as indices into fwd: calls, tail jumps, and places
// that only hold its address, which the kind of each tells apart. A function that calls
// itself is its own caller too. The far away parts of fn count as fn. out gets the first max of
// them, all when max is 0; the result is how many there are.
size_t re_callers_of(const re_xrefset_t *xs, const re_fscan_t *scan, const re_pe_t *pe,
                     re_arena_t *a, const re_func_t *fn, size_t max, re_vec_t *out);

// Calls and jumps that leave fn, and its calls to itself, in the same form. A string or a
// variable it touches is not among them.
size_t re_callees_of(const re_xrefset_t *xs, const re_fscan_t *scan, const re_pe_t *pe,
                     re_arena_t *a, const re_func_t *fn, size_t max, re_vec_t *out);
#ifdef __cplusplus
}
#endif
