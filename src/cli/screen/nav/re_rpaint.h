// re_rpaint.h - drawing a line of a pane and recording what it can be clicked for.
// Module: cli (C11).
// Owns: clipping a line on both sides, its colours, and its entries in the link table.
// Depends: re_rline, re_links, re_screen. The one place a link becomes a rectangle.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "utils/tui/re_screen.h"
#include "cli/screen/nav/re_links.h"
#include "cli/screen/nav/re_rline.h"

typedef struct {
    int32_t x;     // where the text starts, which may be left of lo when it is scrolled
    int32_t lo;    // first column that may be drawn
    int32_t hi;    // one past the last
    uint16_t row;  // screen row
    uint32_t box;  // recorded with each link, see re_hit_t
    uint32_t line; // the same
    long sel;      // which link the keyboard is on, -1 for none
    bool syntax;   // colour the words no span covers as C
} re_rpaint_t;

void re_rpaint_line(re_screen_t *s, re_links_t *links, const re_rline_t *l, const re_rpaint_t *o);

// Show that the pointer is over something a click would act on.
void re_rpaint_hover(re_screen_t *s, const re_links_t *links, uint16_t row, uint16_t col);
#ifdef __cplusplus
}
#endif
