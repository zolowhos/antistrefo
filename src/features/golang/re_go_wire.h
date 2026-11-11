// re_go_wire.h - the only Go file that calls image, type, and the AST tags.
// Module: feature (C11).
// Owns: VA translation, type interning, and the tag values the emitter uses.
// Depends: re_go, re_image, re_type, re_hl. Missing fields are named in the .c.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/golang/re_go.h"
#include "features/image/re_image.h"
#include "features/type/re_type.h"

bool re_go_wire_open(const re_image_t *im, uint64_t text_lo, uint64_t text_hi, uint64_t entry_va,
                     re_arena_t *a, re_go_t *out);

bool re_go_wire_types(const re_go_t *g, re_tys_t *tys, re_arena_t *a);

bool re_go_wire_str(const re_image_t *im, uint64_t va, size_t n, re_span_t *out);

uint8_t re_go_wire_tag(uint8_t pat);
uint8_t re_go_wire_multi(bool store);
#ifdef __cplusplus
}
#endif
