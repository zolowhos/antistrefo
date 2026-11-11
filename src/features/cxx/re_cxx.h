// re_cxx.h - Itanium vtables and the virtual call printed from a slot.
// Module: feature (C11).
// Owns: typeinfo class names, symbol method names, and obj->method text.
// Depends: re_image, re_demangle. A missing symbol leaves the method empty.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/image/re_image.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"
#include "utils/text/re_strbuf.h"

typedef struct re_cxx_slot {
    uint64_t vt;
    uint64_t target;
    uint64_t store;
    uint32_t index;
    uint32_t n_base;
    re_str_t cls;
    re_str_t method;
    re_str_t ctor;
} re_cxx_slot_t;

// False only when the arena cannot hold a slot. A NULL image adds nothing.
bool re_cxx_collect(const re_image_t *im, re_arena_t *a, re_vec_t *slots);

// One line per named slot: "obj->" plus the demangled method. Unnamed slots
// are left out, so a stripped binary does not gain a method name.
bool re_cxx_print(const re_image_t *im, re_arena_t *a, re_strbuf_t *out);

// Displacements of [reg+disp8] loads in the method, stopping at ret. rbp and
// SIB forms are not fields. Empty when the address is not in the image.
bool re_cxx_fields(const re_image_t *im, uint64_t va, re_arena_t *a, re_vec_t *offs);

#ifdef __cplusplus
}
#endif
