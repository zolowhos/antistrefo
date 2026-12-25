// re_nav.h - moving around the open file.
// Module: cli (C11).
// Owns: following a link, back and forward, and what each action does.
// Depends: re_gui_priv.h. Every move goes through here, so history cannot miss one.
#pragma once

#include "cli/screen/bg/re_gui_priv.h"

// A new analysis is open, or none. History, pages and the graph start over.
void re_nav_open(gui_t *g);

// Around a swap of the analysis under the view: leave drops everything that points into
// the old one, and land finds the same place, by address, in the new one.
re_loc_t re_nav_leave(gui_t *g);
void re_nav_land(gui_t *g, const re_loc_t *was);

// The selected function, or NULL.
const re_func_t *re_nav_func(const gui_t *g);

// Select a function without a step in the history, as the arrows do.
void re_nav_select(gui_t *g, size_t index);

// Go to an address: a function or a place in one is shown on the graph, an import on the
// page of its references, anything else mapped in the hex view. False, and nothing moves,
// when the address is not in the file.
bool re_nav_to(gui_t *g, uint64_t va);

// Do what a link does.
void re_nav_link(gui_t *g, uint8_t kind, uint64_t va);

// Open the page of a function from the list, which is a step in the history.
void re_nav_open_func(gui_t *g, size_t index);

void re_nav_page(gui_t *g, size_t tab);

// The link the cursor is on, or NULL. It lives in the frame's scratch arena.
const re_lspan_t *re_nav_cursor_link(gui_t *g);

// The address the cursor is on, or 0 when the page has none there.
uint64_t re_nav_cursor_at(gui_t *g);

void re_nav_act(gui_t *g, re_act_t act);
