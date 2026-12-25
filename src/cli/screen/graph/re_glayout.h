// re_glayout.h - layered layout of a flow graph on a character grid.
// Module: cli (C11).
// Owns: box positions, edge routes, and the size of the drawing. Knows no function.
// Depends: re_arena. Pure: the same boxes and links always give the same picture.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"

// A box to place, in cells, frame included.
typedef struct {
    int32_t w;
    int32_t h;
} re_gl_node_t;

// Edge kinds only matter here for which lines may share a track: two edges into one box
// may when their kinds match, and the edges of one switch may because they share a source.
typedef enum {
    RE_GL_FLOW = 0,
    RE_GL_TAKEN,
    RE_GL_NOT,
    RE_GL_CASE,
} re_gl_kind_t;

typedef struct {
    uint32_t from;
    uint32_t to;
    uint8_t kind; // re_gl_kind_t
} re_gl_link_t;

typedef struct {
    int32_t x;
    int32_t y;
    int32_t w;
    int32_t h;
    uint32_t row; // the layer, 0 at the top
} re_gl_box_t;

typedef struct {
    int32_t x;
    int32_t y;
} re_gl_pt_t;

// One edge as a run of straight pieces. It starts in the cell under its source box and
// ends in the cell above its target box, where the arrow head goes.
#define RE_GL_PTS 6u
typedef struct {
    re_gl_pt_t pt[RE_GL_PTS];
    uint32_t from;
    uint32_t to;
    uint32_t net; // paths of one net may touch. Paths of two nets only ever cross
    uint8_t n;    // points used
    uint8_t kind;
    bool back; // goes up: the edge that closes a loop
} re_gl_path_t;

typedef struct {
    re_gl_box_t *box;
    size_t n_box;
    re_gl_path_t *path; // one per link, in link order
    size_t n_path;
    int32_t w;
    int32_t h;
    uint32_t n_row;
    uint32_t clash; // places where two nets had to share a cell run, 0 when readable
} re_glayout_t;

// Place n boxes and route m links. Box 0 to n-1 are the caller's numbering, and entry is
// the one drawn in the top layer. Everything returned lives in a. False on a link that
// names no box, on an entry that does not exist, or when memory ran out.
bool re_glayout_build(re_glayout_t *out, re_arena_t *a, const re_gl_node_t *node, size_t n,
                      const re_gl_link_t *link, size_t m, uint32_t entry);
#ifdef __cplusplus
}
#endif
