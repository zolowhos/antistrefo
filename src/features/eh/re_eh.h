// re_eh.h - try and catch ranges from FH3, FH4, SEH, and Itanium LSDA.
// Module: feature (C11).
// Owns: one scope per handler whose table bytes pass their length checks.
// Depends: re_image, re_buf. A short or unmatched record adds nothing.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/image/re_image.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"

#define RE_EH_EXCEPT 1u
#define RE_EH_FINALLY 2u
#define RE_EH_CATCH 3u
#define RE_EH_CLEANUP 4u

#define RE_EH_FMT_SEH 1u
#define RE_EH_FMT_FH3 2u
#define RE_EH_FMT_FH4 3u
#define RE_EH_FMT_LSDA 4u

// begin and end are the protected range. handler is the catch, except, or
// finally body. filter is the SEH filter field as stored, including the
// constant 1. parent is the function the funclet belongs to.
typedef struct {
    uint64_t begin;
    uint64_t end;
    uint64_t handler;
    uint64_t parent;
    uint32_t filter;
    uint8_t kind;
    uint8_t fmt;
} re_eh_try_t;

void re_eh_init(re_vec_t *v);

// False only when the arena cannot hold a scope that did validate.
// A NULL image, a missing table, or a record that does not fit adds nothing.
bool re_eh_collect(const re_image_t *im, re_arena_t *a, re_vec_t *out);
#ifdef __cplusplus
}
#endif
