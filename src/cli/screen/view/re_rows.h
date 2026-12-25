// re_rows.h - one row of each list the view shows about a file.
// Module: cli (C11).
// Owns: the text and the links of a hex, import, export, class, reference or string row.
// Depends: re_rline, re_target, re_vtable. Every row stands alone, so a list of any
//           length costs the rows on screen.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "features/data/re_vtable.h"
#include "cli/screen/nav/re_rline.h"
#include "cli/screen/nav/re_target.h"

// Sixteen bytes from va, stopping at end. The byte at mark stands out. Eight bytes that
// hold an address of this image can be followed, which is how a table of pointers reads.
re_rline_t re_rows_hex(re_rb_t *rb, const re_analysis_t *an, uint64_t va, uint64_t end,
                       uint64_t mark);

// The i-th import. Following it lists the code that refers to its slot.
re_rline_t re_rows_import(re_rb_t *rb, const re_analysis_t *an, size_t i);

// The i-th export. One forwarded to another file leads nowhere in this one.
re_rline_t re_rows_export(re_rb_t *rb, const re_analysis_t *an, size_t i);

// The i-th reference to an address: where it is, what kind, and the instruction.
re_rline_t re_rows_xref(re_rb_t *rb, const re_analysis_t *an, uint64_t to, size_t i);

// The i-th string. The address leads to the bytes and the text to what refers to it.
re_rline_t re_rows_string(re_rb_t *rb, const re_analysis_t *an, size_t i);

// The class page is a list of three kinds of row: a table, its bases, its slots.
typedef struct {
    uint32_t table;
    uint32_t k;
    uint8_t kind; // 0 the table, 1 a base, 2 a slot
} re_class_row_t;

bool re_rows_classes(const re_vset_t *vs, re_arena_t *a, re_vec_t *out);
re_rline_t re_rows_class(re_rb_t *rb, const re_analysis_t *an, const re_vset_t *vs,
                         const re_class_row_t *r);

// Whether the pass that finds references has run. Before it, none is not an answer.
bool re_rows_xrefs_known(const re_analysis_t *an);
#ifdef __cplusplus
}
#endif
