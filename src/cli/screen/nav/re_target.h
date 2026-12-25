// re_target.h - what an address or a name in a pane refers to.
// Module: cli (C11).
// Owns: sorting an address into code, import or data, naming it, and finding it by name.
// Depends: re_analyze. Read only. Answers none rather than something near.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/analysis/re_analyze.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_map.h"

typedef enum {
    RE_TGT_NONE = 0, // not in this image
    RE_TGT_FUNC,     // the start of a function
    RE_TGT_CODE,     // inside a function
    RE_TGT_IMPORT,   // a slot the loader fills: the code is in another file
    RE_TGT_DATA,     // mapped, and not part of any known function
} re_tgt_kind_t;

typedef struct {
    uint64_t va;
    long func;                 // index into the function table, -1 unless FUNC or CODE
    const re_image_imp_t *imp; // set for IMPORT
    uint8_t kind;              // re_tgt_kind_t
} re_target_t;

// The function whose body holds va, or -1. A start always wins over a body that runs over
// it, which happens when two functions share a tail.
long re_target_func(const re_fscan_t *scan, uint64_t va);

re_target_t re_target_of(const re_analysis_t *an, uint64_t va);

// The mapped range va belongs to: a section, or the headers in front of the first one.
// name gets the section's own, at most 16 bytes with the terminator.
bool re_target_range(const re_analysis_t *an, uint64_t va, uint64_t *lo, uint64_t *hi,
                     char name[16]);

#define RE_TARGET_NAME 64u

// The name the pseudo-code would print: the function's, the import's, or one made from the
// address. Always terminated, and cut with ".." when it does not fit.
void re_target_name(const re_analysis_t *an, uint64_t va, char out[RE_TARGET_NAME]);

// Names back to addresses. Rebuilt whenever the function table is replaced.
typedef struct {
    re_arena_t arena;
    re_map_t map;
    bool ready;
} re_nameidx_t;

void re_nameidx_build(re_nameidx_t *x, const re_analysis_t *an);
void re_nameidx_free(re_nameidx_t *x);

// The address a word of a function's pseudo-code names. A word made from an address is
// that address. A real name is looked up, and when several things carry it the one that
// `in` refers to is meant. False when none or more than one is left: no guess is made.
bool re_nameidx_find(const re_nameidx_t *x, const re_analysis_t *an, const re_func_t *in,
                     const char *s, size_t n, uint64_t *va);

// What a person typed: 0x140001000, 140001000, sub_140001000, an offset from the image
// base, or a name. False when it is nowhere in the image.
bool re_target_parse(const re_nameidx_t *x, const re_analysis_t *an, const char *s, uint64_t *va);
#ifdef __cplusplus
}
#endif
