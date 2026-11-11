// re_fatstr.h - a string whose length is stated, not found by a terminator.
// Module: feature (C11).
// Owns: the exact-length read of a pointer and a length inside an image.
// Depends: re_buf. A length that runs past the image fails. Nothing is guessed.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "utils/mem/re_buf.h"

// img is the mapped file. ptr_va is the address of the first byte and base is the
// address of img.p[0]. length must fall entirely inside the image. A length of zero
// is the empty string and does not read ptr_va, which is how a Go nil string is stored.
bool re_fatstr(re_span_t img, uint64_t ptr_va, uint64_t base, size_t length, re_span_t *out);
#ifdef __cplusplus
}
#endif
