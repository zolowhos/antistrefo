// re_gview.h - the graph page: which function, where the camera is, what is selected.
// Module: cli (C11).
// Owns: the built graph of one function, panning, the cursor in it, and drawing it.
// Depends: re_gbox, re_glayout, re_links, re_screen. Reads no input itself.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "utils/tui/re_screen.h"
#include "cli/screen/graph/re_gbox.h"
#include "cli/screen/nav/re_links.h"

typedef struct {
    re_arena_t arena; // everything about the current function, dropped with it
    bool ready;
    bool has;        // d holds a graph
    const char *why; // when it does not
    uint64_t func;   // the function it is of, 0 for none
    re_gdraw_t d;
    int32_t cam_x; // the drawing's cell shown at the pane's top left
    int32_t cam_y;
    int32_t pane_w; // as last drawn
    int32_t pane_h;
    uint32_t box; // the cursor: a box, a line of it, and a link of that line
    uint32_t line;
    uint32_t ord;
    bool centre; // put the cursor's box in the middle on the next draw
    bool reveal; // scroll just enough to show the cursor's line
    size_t cap;  // blocks drawn at most, 0 for the default
} re_gview_t;

void re_gview_drop(re_gview_t *v);

// Show f, building its graph unless it is already the one shown. A new graph opens on its
// entry with the top of the box at the top of the pane.
void re_gview_open(re_gview_t *v, re_analysis_t *an, const re_func_t *f);

// Move the cursor to the line of an address and centre its box. False when the address is
// not in a box that was drawn.
bool re_gview_goto(re_gview_t *v, uint64_t va);

// Put the cursor on a box, as a click does. Out of range does nothing.
void re_gview_pick(re_gview_t *v, uint32_t box, uint32_t line);

void re_gview_pan(re_gview_t *v, int32_t dx, int32_t dy);

// Move the cursor by lines. It runs on into the next box by address, as the text would.
void re_gview_step(re_gview_t *v, int lines);

// Move among the links of the cursor's line, and on to the next line that has one.
void re_gview_next_link(re_gview_t *v, int dir);

// The link the keyboard would follow, or NULL. The address under the cursor, 0 for none.
const re_lspan_t *re_gview_link(const re_gview_t *v);
uint64_t re_gview_at(const re_gview_t *v);

typedef struct {
    uint16_t row;
    uint16_t col;
    uint16_t rows;
    uint16_t cols;
} re_rect_t;

// Draw into r and record what can be clicked. Scratch holds the frame's own tables.
void re_gview_draw(re_gview_t *v, re_screen_t *s, re_links_t *links, re_rect_t r, bool focused,
                   re_arena_t *scratch);
#ifdef __cplusplus
}
#endif
