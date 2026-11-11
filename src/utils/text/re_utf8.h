// re_utf8.h - well-formed UTF-8 over a sized span.
// Module: util (C11).
// Owns: the check that a byte span is UTF-8. It does not decode.
// Depends: none. A truncated or overlong sequence is false. No allocation.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Sequence length, or 0 when the bytes at p are not one well-formed sequence.
static inline size_t re_utf8_len(const uint8_t *p, size_t n) {
    uint8_t c;
    if (!p || n == 0)
        return 0;
    c = p[0];
    if (c < 0x80u)
        return 1;
    if (c >= 0xC2u && c <= 0xDFu && n >= 2u && (p[1] & 0xC0u) == 0x80u)
        return 2;
    if (n >= 3u && (p[1] & 0xC0u) == 0x80u && (p[2] & 0xC0u) == 0x80u) {
        if (c == 0xE0u && p[1] >= 0xA0u)
            return 3;
        if (c == 0xEDu && p[1] <= 0x9Fu)
            return 3;
        if ((c >= 0xE1u && c <= 0xECu) || (c >= 0xEEu && c <= 0xEFu))
            return 3;
    }
    if (n < 4u || (p[1] & 0xC0u) != 0x80u || (p[2] & 0xC0u) != 0x80u || (p[3] & 0xC0u) != 0x80u)
        return 0;
    if (c == 0xF0u && p[1] >= 0x90u)
        return 4;
    if (c == 0xF4u && p[1] <= 0x8Fu)
        return 4;
    if (c >= 0xF1u && c <= 0xF3u)
        return 4;
    return 0;
}

static inline bool re_utf8_ok(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    size_t i = 0;
    if (!p && n)
        return false;
    while (i < n) {
        size_t k = re_utf8_len(b + i, n - i);
        if (k == 0)
            return false;
        i += k;
    }
    return true;
}
