// re_stamp.h - what a file looks like right now, cheaply, to notice that it changed.
// Module: util (C11).
// Owns: the size and modification time of a path, and the comparison of two of them.
// Depends: none. Opens nothing and reads no content, so it can run on every request.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

// A missing file is a stamp like any other: exists is false and the rest is zero, so
// a file that appears or goes away compares unequal to what was there before.
typedef struct {
    uint64_t size;
    uint64_t mtime; // the platform's finest unit; only ever compared for equality
    bool exists;
} re_stamp_t;

re_stamp_t re_stamp_of(const char *path);

static inline bool re_stamp_eq(re_stamp_t a, re_stamp_t b) {
    return a.exists == b.exists && a.size == b.size && a.mtime == b.mtime;
}
#ifdef __cplusplus
}
#endif
