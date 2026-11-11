// re_gomod.h - the moduledata struct, accepted only when its fields agree.
// Module: feature (C11).
// Owns: the pointer search and the versioned field indexes.
// Depends: re_golay. A pointer to the pclntab is not enough on its own.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/golang/pcln/re_golay.h"

typedef struct {
    uint64_t off;
    uint64_t text;
    uint64_t etext;
    uint64_t data;
    uint64_t edata;
    uint64_t types;
    uint64_t etypes;
    uint64_t typelinks;
    uint64_t typelinks_n;
    uint64_t itablinks;
    uint64_t itablinks_n;
    uint64_t gofunc;
    uint32_t ptr;
    bool ok;
} re_gomod_t;

// pcln_va is the address of the pclntab magic. ver is the pclntab generation.
// False when no layout's text, pclntable, types, and link slices agree.
bool re_gomod_find(re_span_t img, const re_go_map_t *map, uint64_t pcln_va, uint32_t ver,
                   uint32_t ptr, re_gomod_t *out);
#ifdef __cplusplus
}
#endif
