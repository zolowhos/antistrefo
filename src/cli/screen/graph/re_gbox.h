// re_gbox.h - the text inside each box of the function graph.
// Module: cli (C11).
// Owns: turning a function into boxes of lines and the links between them.
// Depends: re_fgraph, re_itext, re_glayout. Positions are the layout's business.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "features/dec/graph/re_fgraph.h"
#include "cli/screen/graph/re_glayout.h"
#include "cli/screen/nav/re_rline.h"
#include "cli/screen/nav/re_target.h"

// Lines 0 is the label. The instructions follow one to a line, then any notes.
typedef struct {
    re_rline_t *line;
    size_t n;
    uint64_t va;
    uint64_t end;
} re_gbox_t;

typedef struct {
    re_fgraph_t fg;
    re_gbox_t *box; // one per block of fg
    size_t n;
    re_glayout_t lay;
} re_gdraw_t;

// Everything for one function, allocated from a. max_blocks zero is the default cap. On
// false *why says what is missing, in words for the reader.
bool re_gbox_build(re_gdraw_t *out, re_analysis_t *an, const re_func_t *f, size_t max_blocks,
                   re_arena_t *a, const char **why);

// The box and the line holding an address. False when no box does.
bool re_gbox_find(const re_gdraw_t *d, uint64_t va, uint32_t *box, uint32_t *line);
#ifdef __cplusplus
}
#endif
