// re_unwind.h - frame size from UNWIND_INFO and .eh_frame CFA rules.
// Module: feature (C11).
// Owns: one record per function whose unwind bytes pass their length check.
// Depends: re_image, re_buf. A short record is omitted, not given a guessed frame.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/image/re_image.h"

typedef struct {
    uint64_t va;
    uint64_t end;
    uint32_t frame;
    uint8_t frame_reg;
    uint8_t nsaved;
    uint8_t saved[8];
    bool has_frame;
    bool chained;
} re_uw_t;

void re_uw_init(re_vec_t *v);

// Decode one UNWIND_INFO at off. False when the version or the codes do not fit.
bool re_uw_info(re_span_t bytes, uint64_t off, re_uw_t *out);

// FDE ranges in one .eh_frame section. has_frame is set only by a parsed def_cfa.
bool re_uw_eh_span(re_span_t sec, uint64_t sec_va, re_arena_t *a, re_vec_t *out);

// PE entries and ELF FDEs for this image. Either side may add nothing.
bool re_uw_collect(const re_image_t *im, re_arena_t *a, re_vec_t *out);
#ifdef __cplusplus
}
#endif
