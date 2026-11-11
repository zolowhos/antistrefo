// re_go.h - one Go module: pclntab, moduledata, types, and itabs.
// Module: feature (C11).
// Owns: the open that ties the pieces together. triage does not call it.
// Depends: re_gopath, re_pcln, re_gomod, re_gotype, re_goitab. A failed check
//           leaves types empty rather than a partial invention.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/golang/pcln/re_pcln.h"
#include "features/golang/re_gopath.h"
#include "features/golang/type/re_goitab.h"

typedef struct {
    re_goinfo_t info;
    re_go_head_t head;
    re_gomod_t mod;
    re_vec_t syms;    // re_gosym_t
    re_vec_t funcs;   // re_gofunc_t
    re_vec_t inls;    // re_goinl_t
    re_vec_t files;   // re_str_t
    re_vec_t types;   // re_gotype_t
    re_vec_t fields;  // re_gofield_t
    re_vec_t methods; // re_gometh_t
    re_vec_t itabs;   // re_goitab_t
} re_go_t;

bool re_go_open(re_span_t img, uint64_t text_lo, uint64_t text_hi, uint64_t entry_va,
                const re_go_map_t *map, re_arena_t *a, re_go_t *out);
#ifdef __cplusplus
}
#endif
