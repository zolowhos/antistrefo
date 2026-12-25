// re_links.h - what a click on a cell of this frame means.
// Module: cli (C11).
// Owns: the frame's table of clickable rectangles, and the lookup by cell.
// Depends: nothing. Rebuilt every frame. Not zones: a zone id is one byte, and a graph
//           or a page of pseudo-code has more links on screen than that.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RE_LINKS_MAX 4096u

typedef enum {
    RE_HIT_NONE = 0,
    RE_HIT_LINE,  // a line of the page: a click moves the cursor there
    RE_HIT_BLOCK, // a box of the graph: a click makes it the current one
    RE_HIT_EDGE,  // a graph edge: a click centres the box it leads to
    RE_HIT_LINK,  // a span with a target: a click follows it
} re_hit_kind_t;

typedef struct {
    uint64_t va;   // RE_HIT_LINK: the span's address
    uint32_t box;  // graph pages: which box
    uint32_t line; // which line of the page, or of the box
    uint32_t ord;  // RE_HIT_LINK: which of the line's links
    uint16_t row;
    uint16_t col;
    uint16_t w;
    uint16_t h;
    uint8_t kind; // re_hit_kind_t
    uint8_t link; // re_lk_t
} re_hit_t;

typedef struct {
    re_hit_t at[RE_LINKS_MAX];
    size_t n;
    bool full; // something on this frame has no entry, so it does not answer a click
} re_links_t;

void re_links_clear(re_links_t *t);

// Add one rectangle. A later one lies over an earlier one, as the cells do.
bool re_links_add(re_links_t *t, const re_hit_t *h);

// What is at a cell, or NULL.
const re_hit_t *re_links_at(const re_links_t *t, uint16_t row, uint16_t col);

// Whether two hits are the same thing, so a press and a release on it make a click even
// when the frame was redrawn in between.
bool re_hit_same(const re_hit_t *a, const re_hit_t *b);
#ifdef __cplusplus
}
#endif
