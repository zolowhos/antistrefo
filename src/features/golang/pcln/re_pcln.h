// re_pcln.h - function rows, pc-value tables, files, and inline trees.
// Module: feature (C11).
// Owns: row checks, pc-value decode, file names, and inline trees.
// Depends: re_golay, re_arena, re_vec, re_str. A bad row is not a function.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/golang/pcln/re_golay.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

typedef struct {
    re_str_t name;
    int32_t parent_pc;
    int32_t line;
    uint8_t func_id;
} re_goinl_t;

typedef struct {
    uint64_t va;
    uint64_t end_va;
    re_str_t name;
    re_str_t file;
    int32_t line;
    int32_t sp;
    uint32_t args;
    uint32_t func_id;
    uint32_t flag;
    uint32_t pcsp_off;
    uint32_t pcfile_off;
    uint32_t pcln_off;
    uint32_t inl0;
    uint32_t n_inl;
    bool has_sp;
    bool has_line;
    bool has_file;
    uint8_t abi;
} re_gofunc_t;

// funcs is re_gofunc_t. inls is re_goinl_t and may be NULL. On failure the
// vectors are left as the caller passed them; the caller discards them.
bool re_pcln_read(re_span_t img, const re_go_head_t *h, uint64_t text_lo, uint64_t text_hi,
                  uint64_t entry_va, re_arena_t *a, re_vec_t *funcs, re_vec_t *inls);

bool re_pcln_files(re_span_t img, const re_go_head_t *h, re_arena_t *a, re_vec_t *files);

bool re_pcln_value(re_span_t img, const re_go_head_t *h, uint32_t off, uint64_t entry,
                   uint64_t target, int32_t *out);
#ifdef __cplusplus
}
#endif
