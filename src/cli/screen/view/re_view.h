// re_view.h - input and drawing of the view's panes.
// Module: cli (C11).
// Owns: the page pane, the bottom row, the question it can ask, the keys, the pointer.
// Depends: re_nav.h. Each part is one file of this folder.
#pragma once

#include "cli/screen/view/re_nav.h"

// re_frame.c: the whole frame, and what each control on it does.
void re_view_frame(gui_t *g, re_screen_t *frame);

// re_page_draw.c: the right pane and the markers of the left one.
void re_view_page(gui_t *g, re_screen_t *s);

// Whether the page shown is the graph itself rather than a page of lines.
bool re_view_is_graph(const gui_t *g);

// Move the cursor of a page of lines, or scroll it without moving the cursor off it.
void re_view_step(gui_t *g, long lines);
void re_view_scroll(gui_t *g, long lines, long cols);
void re_view_next_link(gui_t *g, int dir);

// re_foot.c: the bottom row. Its buttons are zones the caller binds.
void re_view_foot(gui_t *g, re_screen_t *s);
void re_view_foot_bind(gui_t *g);

// The question on the bottom row. key returns true when it took the key.
void re_view_ask(gui_t *g, uint8_t kind);
bool re_view_ask_key(gui_t *g, const re_ev_t *ev);

// re_keys.c, re_pointer.c.
void re_view_key(gui_t *g, const re_ev_t *ev);
void re_view_pointer(gui_t *g, re_screen_t *s, const re_ev_t *ev);
