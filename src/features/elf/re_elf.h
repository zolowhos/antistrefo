// re_elf.h - ELF64 header, sections, symbols, PLT names, and .eh_frame ranges.
// Module: feature (C11).
// Owns: the ELF64 parse that fills a re_image_t. No second query API.
// Depends: re_image, re_buf. Hostile counts are refused, not truncated into facts.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdint.h>

#include "features/image/re_image.h"

// Parse ELF64 into out. On failure out is empty. Returns the error code.
re_err_code_t re_elf_load(re_span_t img, re_arena_t *a, re_image_t *out);
#ifdef __cplusplus
}
#endif
