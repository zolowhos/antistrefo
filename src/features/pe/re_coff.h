// re_coff.h - COFF symbol table and the CodeView RSDS record on a PE image.
// Module: feature (C11).
// Owns: function symbols and the PDB identity the debug directory states.
// Depends: re_image, re_buf. A missing table adds nothing; a torn one adds nothing.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

#include "features/image/re_image.h"

// Read the COFF symbol table and the RSDS debug record into im. Never fails the
// image: a PE without symbols is still a PE. Malformed records are skipped.
void re_coff_apply(re_image_t *im, re_arena_t *a);
#ifdef __cplusplus
}
#endif
