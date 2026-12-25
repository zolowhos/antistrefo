// re_eh_table.h - the code addresses a C++ or SEH table names.
// Module: feature (C11).
// Owns: the piece readers for both widths and all three C++ table formats.
// Depends: re_eh_piece.h. A table with one bad address adds nothing at all.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/eh/re_eh_piece.h"

// One table being read: where it is, whose it is, and where its pieces go.
typedef struct {
    const re_code_t *code;
    const re_image_t *im;
    re_arena_t *a;
    re_vec_t *out; // re_eh_piece_t
    uint64_t parent;
    bool wide; // addresses are distances from the image base, as in every 64-bit table
} re_eh_tab_t;

bool re_eh_tab_add(re_eh_tab_t *t, uint32_t at, uint8_t kind);

// True when va holds the magic number every uncompressed C++ table starts with.
bool re_eh_tab_magic(const re_eh_tab_t *t, uint64_t va);

// Each returns false, and leaves out as it was, when the table does not hold together.
bool re_eh_tab_cxx(re_eh_tab_t *t, uint64_t va);
bool re_eh_tab_cxx4(re_eh_tab_t *t, uint64_t va);
bool re_eh_tab_seh(re_eh_tab_t *t, uint64_t off);

// The 32-bit walk: a function names its table in its first instructions.
void re_eh_x86_pieces(re_eh_tab_t *t, const re_fscan_t *scan);
#ifdef __cplusplus
}
#endif
