// re_tc.h - compiler and language evidence that the bytes themselves state.
// Module: feature (C11).
// Owns: the fact list. A missing signature adds nothing.
// Depends: re_image, re_vec. No guessed compiler when the record does not check.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>
#include <stdint.h>

#include "features/image/re_image.h"
#include "utils/mem/re_vec.h"
#include "utils/sys/re_err.h"

#define RE_TC_RICH 1u
#define RE_TC_COMMENT 2u
#define RE_TC_SECTION 3u
#define RE_TC_STARTUP 4u

typedef struct {
    uint8_t kind;
    uint16_t prod;
    uint16_t build;
    uint32_t count;
    re_str_t text;
} re_tc_fact_t;

// facts is a re_tc_fact_t vector the caller inited. NOTBIN when nothing validates.
re_err_code_t re_tc_scan(re_span_t img, re_arena_t *a, re_vec_t *facts);
#ifdef __cplusplus
}
#endif
