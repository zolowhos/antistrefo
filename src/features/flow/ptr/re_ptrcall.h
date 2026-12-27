// re_ptrcall.h - calls through a pointer, and the ones whose target is certain.
// Module: feature (C11).
// Owns: the pointer call sites of an image, and a proof of where some of them go.
// Depends: re_code, re_func, re_xref, re_jtable. Any doubt leaves a site without a target.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

typedef struct {
    uint64_t at;
    uint64_t to;
    re_str_t name;
} re_ptrsite_t;

typedef struct {
    const re_code_t *code;
    const re_pe_t *pe;
    const re_fscan_t *scan;
    const re_xrefset_t *xs;
    const re_vec_t *jtables;
    re_arena_t *a;
    uint64_t dispatch[3];
    re_vec_t config;
    re_vec_t cases;
    uint8_t *wild;
} re_ptrcall_t;

void re_ptrcall_init(re_ptrcall_t *p, const re_code_t *code, const re_fscan_t *scan,
                     const re_xrefset_t *xs, const re_vec_t *jtables, re_arena_t *a);

static inline bool re_ptrsite_known(const re_ptrsite_t *s) {
    return s->to != 0 || s->name.n != 0;
}

bool re_ptrcall_is_helper(const re_ptrcall_t *p, uint64_t va);

bool re_ptrcall_image(re_ptrcall_t *p, re_vec_t *out);

bool re_ptrcall_insns(re_ptrcall_t *p, const re_insn_t *in, size_t n, re_vec_t *out);

const re_ptrsite_t *re_ptrcall_at(const re_vec_t *sites, uint64_t at);
#ifdef __cplusplus
}
#endif
