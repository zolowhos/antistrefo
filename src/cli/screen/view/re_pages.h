// re_pages.h - what each page of the view shows, as numbered lines.
// Module: cli (C11).
// Owns: how many lines a page has, building any one of them, and the cursor on each.
// Depends: re_rows, re_ptext, re_itext, re_gui_model. Draws nothing, reads no input.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/screen/nav/re_rline.h"
#include "cli/screen/nav/re_target.h"
#include "cli/screen/re_gui_model.h"
#include "cli/screen/view/re_rows.h"

typedef enum {
    RE_PG_GRAPH = 0, // the graph, or the same function as a listing
    RE_PG_CODE,
    RE_PG_HEX,
    RE_PG_TYPES,
    RE_PG_IMPORTS,
    RE_PG_EXPORTS,
    RE_PG_XREFS,
    RE_PG_STRINGS,
    RE_PG_COUNT
} re_pg_t;

// Where a page of lines stands.
typedef struct {
    size_t cur;    // the line the cursor is on
    size_t top;    // the first line shown
    uint32_t ord;  // which link of the cursor's line
    uint32_t left; // columns scrolled off to the left
} re_pos_t;

typedef struct {
    re_analysis_t *an; // NULL when nothing is open
    re_nameidx_t names;
    re_pos_t pos[RE_PG_COUNT];

    re_arena_t farena; // everything about one function, dropped when it changes
    bool fready;
    bool listed; // rows is filled
    uint64_t func;
    re_vec_t rows; // re_lrow_t
    re_gui_pseudo_t text;

    re_arena_t carena; // the class tables, scanned on the first visit
    bool cready;
    re_vset_t classes;
    re_vec_t class_rows; // re_class_row_t

    uint64_t hex_at; // the address the hex page is about, and the section holding it
    uint64_t hex_lo;
    uint64_t hex_hi;
    char hex_name[16];
    uint64_t xref_at; // the address the reference page is about
} re_pages_t;

// Start over on an analysis, or on none. Nothing of the last one is kept: its strings
// and tables live in memory that is about to go, or has gone.
void re_pages_bind(re_pages_t *p, re_analysis_t *an);

// The function the first pages show. Changing it puts their cursors back to the top.
void re_pages_func(re_pages_t *p, const re_func_t *f);

// Drop the decompiled text, so that a rename shows the next time it is drawn.
void re_pages_stale(re_pages_t *p);

// Point the hex page at an address. False when nothing is mapped there.
bool re_pages_hex(re_pages_t *p, uint64_t va);
void re_pages_xrefs(re_pages_t *p, uint64_t va);

// How many lines a page has, building what it needs first. Page zero is the listing.
size_t re_pages_total(re_pages_t *p, size_t tab, const re_func_t *f);

// Line i of a page, from the builder's arena. i is below the total just asked for.
re_rline_t re_pages_line(re_pages_t *p, size_t tab, size_t i, re_rb_t *rb, const re_func_t *f);

// What the page is, for its first row, and why it is empty when it is.
void re_pages_head(re_pages_t *p, size_t tab, size_t total, re_rb_t *rb, const re_func_t *f);

// The listing line of an address: its instruction, or the one it falls inside. False when
// the function does not cover it.
bool re_pages_row_of(re_pages_t *p, const re_func_t *f, uint64_t va, size_t *row);
#ifdef __cplusplus
}
#endif
