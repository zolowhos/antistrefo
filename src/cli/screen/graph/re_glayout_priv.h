// re_glayout_priv.h - the working state the layout stages hand to each other.
// Module: cli (C11).
// Owns: gl_t, gl_mid_t and the stage entry points. Private to screen/graph.
// Depends: re_glayout.h. A stage reads what earlier ones wrote and never goes back.
#pragma once

#include "cli/screen/graph/re_glayout.h"

#define GL_NONE 0xFFFFFFFFu

// The long vertical part of an edge that passes other layers. It stands in one channel
// beside block layers r0..r1 and is reached from the gaps r0 and r1 + 1.
typedef struct {
    uint32_t net;
    uint32_t chan;
    uint32_t r0;
    uint32_t r1;
    int32_t rank; // order among the lines of one channel, nested loops outside in
    int32_t xa;   // the two boxes it joins, for pulling it between them
    int32_t xb;
    int32_t x;
} gl_mid_t;

typedef struct {
    re_arena_t *a;
    const re_gl_link_t *link;
    size_t n;
    size_t m;
    int32_t *w;
    int32_t *h;
    // layers: re_glayer.c
    uint32_t *row;
    uint32_t *col; // left of the two grid columns a box takes; its centre is col + 1
    uint32_t n_row;
    uint32_t n_col;
    uint8_t *back;
    uint32_t *net;    // per link
    uint32_t *out_at; // links leaving box b are out[out_at[b] .. out_at[b + 1]]
    uint32_t *out;
    // vertical runs: re_gchan.c
    gl_mid_t *mid;
    size_t n_mid;
    uint32_t *mid_of; // per link, GL_NONE when source and target are neighbours
    // positions: re_gplace.c
    int32_t *x; // box centres
    uint32_t clash;
} gl_t;

static inline int32_t gl_left(const gl_t *g, uint32_t b) {
    return g->x[b] - g->w[b] / 2;
}

static inline int32_t gl_right(const gl_t *g, uint32_t b) {
    return gl_left(g, b) + g->w[b] - 1;
}

bool gl_layers(gl_t *g, uint32_t entry); // rows, columns, back edges
bool gl_channels(gl_t *g);               // nets and the channel each long edge uses
bool gl_place(gl_t *g);                  // x of every box and vertical run
bool gl_route(gl_t *g, re_glayout_t *out);
