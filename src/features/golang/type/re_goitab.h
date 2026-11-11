// re_goitab.h - itabs, and the iface.Method() text an indirect call prints.
// Module: feature (C11).
// Owns: the itab rows and the concrete candidates for one slot.
// Depends: re_gotype. A slot whose interface type does not validate is skipped.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/golang/type/re_gotype.h"
#include "utils/text/re_strbuf.h"

typedef struct {
    re_str_t iface;
    re_str_t method;
    re_str_t concrete;
    uint64_t fun;
} re_goitab_t;

bool re_goitab_load(re_span_t img, const re_go_map_t *map, const re_gomod_t *md,
                    const re_vec_t *types, const re_vec_t *methods, re_arena_t *a, re_vec_t *itabs);

bool re_goitab_text(const re_goitab_t *it, re_strbuf_t *out);
#ifdef __cplusplus
}
#endif
