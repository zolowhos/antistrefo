// re_fatstr.c - read a length-prefixed literal without scanning for NUL.
// Module: feature (C11).
// Owns: the bounds check and the sized read.
// Depends: re_fatstr.h, re_buf. Past-the-end is a failure, not a shorter string.
#include "features/str/re_fatstr.h"

bool re_fatstr(re_span_t img, uint64_t ptr_va, uint64_t base, size_t length, re_span_t *out) {
    uint64_t off;
    if (!out)
        return false;
    *out = re_span_none();
    if (!re_span_valid(img))
        return false;
    if (length == 0)
        return true;
    if (ptr_va < base)
        return false;
    off = ptr_va - base;
    if (off > img.n || (uint64_t)length > img.n - off)
        return false;
    return re_rd(img, off, (uint64_t)length, out);
}
