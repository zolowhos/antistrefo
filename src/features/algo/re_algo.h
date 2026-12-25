// re_algo.h - which published algorithms a file carries, and where.
// Module: feature (C11).
// Owns: recognising ciphers, hashes, checksums and compression by their constants.
// Depends: re_code, re_func, re_xref. Names no function: it says what one works with.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

typedef enum {
    RE_ALGO_TABLE = 0, // a constant table in the data
    RE_ALGO_VALUES,    // constants inside one function's instructions
    RE_ALGO_INSNS,     // processor instructions made for the algorithm
} re_algo_how_t;

typedef struct {
    const char *algo; // "SHA-256"
    const char *kind; // "hash"
    const char *what; // "round constants"
    uint64_t va;      // the table, or the first piece of evidence in the function
    uint32_t size;    // of the table in bytes, 0 for the other two
    uint32_t n_funcs;
    const uint32_t *funcs; // into re_fscan_t.funcs: who uses the table, or who holds the rest
    uint8_t how;           // re_algo_how_t
} re_algo_hit_t;

// Every constant table in the image's sections, by address. Needs no function table, so
// the functions are left empty.
size_t re_algo_tables(const re_image_t *im, re_arena_t *a, re_vec_t *out);

// The tables with the functions that use them, and what the code itself gives away. Sorted
// by algorithm, then by address.
size_t re_algo_scan(const re_code_t *code, const re_fscan_t *scan, const re_xrefset_t *xs,
                    re_arena_t *a, re_vec_t *out);

#define RE_ALGO_LABEL 64u

// What to call the table that starts at va: AES_round_table_0. tables is what re_algo_tables
// filled, or NULL. Returns the length, 0 when no table starts there.
size_t re_algo_label(const re_vec_t *tables, uint64_t va, char *out, size_t cap);

const char *re_algo_how_name(uint8_t how);
#ifdef __cplusplus
}
#endif
