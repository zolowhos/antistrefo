// re_gpaint.c - draws the visible part of a function graph.
// Module: cli (C11).
// Owns: edge glyphs, arrow heads, box frames, the heading line, and their link entries.
// Depends: re_gview.h, re_rpaint. Colour repeats what the shapes already say.
#include "cli/screen/graph/re_gview.h"

#include "utils/tui/re_tui.h"
#include "cli/screen/nav/re_rpaint.h"

#include <stdio.h>

#define SEVERAL 0xFFFFFFFFu

enum { N = 1, S = 2, E = 4, W = 8 };

// One cell of the edge layer: which net is in it, and which sides its line leaves by.
typedef struct {
    uint32_t net; // net + 1, 0 when empty
    uint32_t to;  // the box its edges lead to + 1, SEVERAL when they part further on
    uint8_t side;
    uint8_t kind;
    uint8_t head; // 1 arrives at a box, 2 climbs a loop
} ecell_t;

typedef struct {
    re_gview_t *v;
    re_screen_t *s;
    re_links_t *links;
    re_rect_t r;
    ecell_t *cell; // r.rows * r.cols
    bool focused;
} paint_t;

// Box drawing by the sides a line leaves, one row per line weight. The weights are the
// ones every console font has, so an edge kind survives without its colour.
static const char *const kLight[16] = {" ",
                                       "\xe2\x94\x82",
                                       "\xe2\x94\x82",
                                       "\xe2\x94\x82",
                                       "\xe2\x94\x80",
                                       "\xe2\x94\x94",
                                       "\xe2\x94\x8c",
                                       "\xe2\x94\x9c",
                                       "\xe2\x94\x80",
                                       "\xe2\x94\x98",
                                       "\xe2\x94\x90",
                                       "\xe2\x94\xa4",
                                       "\xe2\x94\x80",
                                       "\xe2\x94\xb4",
                                       "\xe2\x94\xac",
                                       "\xe2\x94\xbc"};
static const char *const kDouble[16] = {" ",
                                        "\xe2\x95\x91",
                                        "\xe2\x95\x91",
                                        "\xe2\x95\x91",
                                        "\xe2\x95\x90",
                                        "\xe2\x95\x9a",
                                        "\xe2\x95\x94",
                                        "\xe2\x95\xa0",
                                        "\xe2\x95\x90",
                                        "\xe2\x95\x9d",
                                        "\xe2\x95\x97",
                                        "\xe2\x95\xa3",
                                        "\xe2\x95\x90",
                                        "\xe2\x95\xa9",
                                        "\xe2\x95\xa6",
                                        "\xe2\x95\xac"};

static const char *edge_glyph(const ecell_t *c, bool unicode) {
    bool vert = !(c->side & (E | W)), flat = !(c->side & (N | S));
    if (c->head)
        return unicode        ? (c->head == 1 ? "\xe2\x96\xbc" : "\xe2\x96\xb2")
               : c->head == 1 ? "v"
                              : "^";
    if (c->kind == (uint8_t)RE_GL_NOT && (vert || flat)) // dotted
        return vert ? ":" : unicode ? "\xc2\xb7" : ".";
    if (c->kind == (uint8_t)RE_GL_TAKEN || c->kind == (uint8_t)RE_GL_NOT)
        return unicode ? kLight[c->side] : vert ? "|" : flat ? "-" : "+";
    return unicode ? kDouble[c->side] : vert ? "#" : flat ? "=" : "#";
}

static void put_edge(re_screen_t *s, uint16_t row, uint16_t col, const char *g, uint8_t kind) {
    if (kind == (uint8_t)RE_GL_TAKEN)
        re_screen_put(s, row, col, g, (uint8_t)RE_ST_GOOD, RE_SCREEN_ZONE_NONE);
    else if (kind == (uint8_t)RE_GL_NOT)
        re_screen_put(s, row, col, g, (uint8_t)RE_ST_BAD, RE_SCREEN_ZONE_NONE);
    else if (kind == (uint8_t)RE_GL_CASE)
        re_screen_put(s, row, col, g, (uint8_t)RE_ST_ACCENT, RE_SCREEN_ZONE_NONE);
    else
        re_screen_put_rgb(s, row, col, g, 88, 156, 255, RE_SCREEN_ZONE_NONE);
}

// Record part of an edge in one cell. Where two nets cross, the vertical one is drawn over
// the other, so a crossing never looks like a junction.
static void ink(const paint_t *p, int32_t x, int32_t y, const re_gl_path_t *e, uint8_t side,
                uint8_t head) {
    int32_t cx = x - p->v->cam_x, cy = y - p->v->cam_y;
    if (cx < 0 || cy < 0 || cx >= p->r.cols || cy >= p->r.rows)
        return;
    ecell_t *c = &p->cell[(size_t)cy * p->r.cols + (size_t)cx];
    if (c->net && c->net != e->net + 1u && !(side & (N | S)))
        return;
    if (c->net != e->net + 1u)
        *c = (ecell_t){e->net + 1u, e->to + 1u, 0, e->kind, 0};
    if (c->to != e->to + 1u)
        c->to = SEVERAL;
    c->side |= side;
    c->head = head ? head : c->head;
}

static int32_t clip(int32_t v, int32_t lo, int32_t hi) {
    return v < lo ? lo : v > hi ? hi : v;
}

static void ink_piece(const paint_t *p, const re_gl_path_t *e, re_gl_pt_t a, re_gl_pt_t b) {
    int32_t x0 = a.x < b.x ? a.x : b.x, x1 = a.x < b.x ? b.x : a.x;
    int32_t y0 = a.y < b.y ? a.y : b.y, y1 = a.y < b.y ? b.y : a.y;
    int32_t vx = p->v->cam_x, vy = p->v->cam_y;
    if (x0 != x1 && y0 >= vy && y0 < vy + p->r.rows)
        for (int32_t x = clip(x0, vx - 1, x1); x <= clip(x1, x0, vx + p->r.cols); x++)
            ink(p, x, y0, e, (uint8_t)((x > x0 ? W : 0) | (x < x1 ? E : 0)), 0);
    if (y0 != y1 && x0 >= vx && x0 < vx + p->r.cols)
        for (int32_t y = clip(y0, vy - 1, y1); y <= clip(y1, y0, vy + p->r.rows); y++)
            ink(p, x0, y, e, (uint8_t)((y > y0 ? N : 0) | (y < y1 ? S : 0)),
                (uint8_t)(b.y < a.y && y > y0 && y < y1 && y % 8 == 4 ? 2 : 0));
}

static void ink_edges(const paint_t *p) {
    const re_glayout_t *L = &p->v->d.lay;
    for (size_t i = 0; i < L->n_path; i++) {
        const re_gl_path_t *e = &L->path[i];
        // The first cell joins the box above it, the last points at the one below.
        ink(p, e->pt[0].x, e->pt[0].y, e, N, 0);
        for (uint8_t k = 0; k + 1 < e->n; k++)
            ink_piece(p, e, e->pt[k], e->pt[k + 1]);
        ink(p, e->pt[e->n - 1].x, e->pt[e->n - 1].y, e, S, 1);
    }
}

// One entry per run of cells that lead to the same box. Where edges to different boxes
// still share a line there is none, because a click there would be a guess.
static void add_edge_hits(const paint_t *p, uint16_t y) {
    for (uint16_t x = 0; x < p->r.cols;) {
        const ecell_t *c = &p->cell[(size_t)y * p->r.cols + x];
        re_hit_t h = {0};
        h.col = (uint16_t)(p->r.col + x);
        for (; x < p->r.cols && p->cell[(size_t)y * p->r.cols + x].to == c->to; x++)
            h.w++;
        if (!c->to || c->to == SEVERAL)
            continue;
        h.box = c->to - 1u;
        h.row = (uint16_t)(p->r.row + y);
        h.h = 1;
        h.kind = (uint8_t)RE_HIT_EDGE;
        re_links_add(p->links, &h);
    }
}

static void draw_edges(const paint_t *p) {
    for (uint16_t y = 0; y < p->r.rows; y++) {
        for (uint16_t x = 0; x < p->r.cols; x++) {
            const ecell_t *c = &p->cell[(size_t)y * p->r.cols + x];
            if (c->net)
                put_edge(p->s, (uint16_t)(p->r.row + y), (uint16_t)(p->r.col + x),
                         edge_glyph(c, p->s->tui.unicode), c->kind);
        }
        add_edge_hits(p, y);
    }
}

static void cell(const paint_t *p, int32_t x, int32_t y, const char *g, uint8_t style) {
    int32_t cx = x - p->v->cam_x, cy = y - p->v->cam_y;
    if (cx >= 0 && cy >= 0 && cx < p->r.cols && cy < p->r.rows)
        re_screen_put(p->s, (uint16_t)(p->r.row + cy), (uint16_t)(p->r.col + cx), g, style,
                      RE_SCREEN_ZONE_NONE);
}

static void frame(const paint_t *p, const re_gl_box_t *b, bool on) {
    static const char *const kU[2][6] = {{"\xe2\x94\x8c", "\xe2\x94\x90", "\xe2\x94\x94",
                                          "\xe2\x94\x98", "\xe2\x94\x80", "\xe2\x94\x82"},
                                         {"\xe2\x95\x94", "\xe2\x95\x97", "\xe2\x95\x9a",
                                          "\xe2\x95\x9d", "\xe2\x95\x90", "\xe2\x95\x91"}};
    static const char *const kA[2][6] = {{"+", "+", "+", "+", "-", "|"},
                                         {"#", "#", "#", "#", "=", "|"}};
    const char *const *g = p->s->tui.unicode ? kU[on] : kA[on];
    uint8_t st = on ? (uint8_t)RE_ST_ACCENT : (uint8_t)RE_ST_NONE;
    int32_t x1 = b->x + b->w - 1, y1 = b->y + b->h - 1;
    for (int32_t x = b->x + 1; x < x1; x++) {
        cell(p, x, b->y, g[4], st);
        cell(p, x, y1, g[4], st);
    }
    for (int32_t y = b->y + 1; y < y1; y++) {
        cell(p, b->x, y, g[5], st);
        cell(p, x1, y, g[5], st);
    }
    cell(p, b->x, b->y, g[0], st);
    cell(p, x1, b->y, g[1], st);
    cell(p, b->x, y1, g[2], st);
    cell(p, x1, y1, g[3], st);
}

static void add_box_hit(const paint_t *p, const re_gl_box_t *b, uint32_t i) {
    int32_t x0 = clip(b->x - p->v->cam_x, 0, p->r.cols);
    int32_t x1 = clip(b->x + b->w - p->v->cam_x, 0, p->r.cols);
    re_hit_t h = {0};
    for (int32_t k = 0; k < b->h; k++) {
        int32_t cy = b->y + k - p->v->cam_y;
        if (cy < 0 || cy >= p->r.rows || x1 <= x0)
            continue;
        h.box = i;
        h.line = k < 1 ? 0u : (uint32_t)(k > b->h - 2 ? b->h - 3 : k - 1);
        h.row = (uint16_t)(p->r.row + cy);
        h.col = (uint16_t)(p->r.col + x0);
        h.w = (uint16_t)(x1 - x0);
        h.h = 1;
        h.kind = (uint8_t)RE_HIT_BLOCK;
        re_links_add(p->links, &h);
    }
}

static void draw_box(const paint_t *p, uint32_t i) {
    const re_gl_box_t *b = &p->v->d.lay.box[i];
    const re_gbox_t *t = &p->v->d.box[i];
    bool on = i == p->v->box;
    int32_t left = b->x - p->v->cam_x + p->r.col;
    if (b->x >= p->v->cam_x + p->r.cols || b->x + b->w <= p->v->cam_x ||
        b->y >= p->v->cam_y + p->r.rows || b->y + b->h <= p->v->cam_y)
        return;
    frame(p, b, on);
    add_box_hit(p, b, i);
    for (uint32_t k = 0; k < t->n; k++) {
        int32_t cy = b->y + 1 + (int32_t)k - p->v->cam_y;
        re_rpaint_t o = {0};
        if (cy < 0 || cy >= p->r.rows)
            continue;
        o.x = left + 2;
        o.lo = clip(left + 2, p->r.col, p->r.col + p->r.cols);
        o.hi = clip(left + b->w - 1, p->r.col, p->r.col + p->r.cols);
        o.row = (uint16_t)(p->r.row + cy);
        o.box = i;
        o.line = k;
        o.sel = on && p->focused && k == p->v->line ? (long)p->v->ord : -1;
        re_rpaint_line(p->s, p->links, &t->line[k], &o);
        if (on && k == p->v->line)
            cell(p, b->x + 1, b->y + 1 + (int32_t)k, p->focused ? ">" : "-", (uint8_t)RE_ST_ACCENT);
    }
}

// The way out of a box is lettered where it leaves: which branch a line is has to be
// readable before following it, and without colour.
static void letter_ports(const paint_t *p) {
    const re_glayout_t *L = &p->v->d.lay;
    for (size_t i = 0; i < L->n_path; i++) {
        const re_gl_path_t *e = &L->path[i];
        const char *g = e->kind == (uint8_t)RE_GL_TAKEN ? "T"
                        : e->kind == (uint8_t)RE_GL_NOT ? "F"
                                                        : NULL;
        uint8_t st = e->kind == (uint8_t)RE_GL_TAKEN ? (uint8_t)RE_ST_GOOD : (uint8_t)RE_ST_BAD;
        if (g)
            cell(p, e->pt[0].x, e->pt[0].y - 1, g, st);
    }
}

static void heading(const re_gview_t *v, re_screen_t *s, re_rect_t r) {
    char text[160];
    uint16_t end = (uint16_t)(r.col + r.cols), x;
    size_t kept = v->d.n;
    if (v->d.fg.truncated)
        snprintf(text, sizeof(text),
                 "first %zu of %zu blocks, the rest is not drawn: Space lists it all  ", kept,
                 v->d.fg.n_all);
    else
        snprintf(text, sizeof(text), "%zu block%s, %zu edge%s  ", kept, kept == 1 ? "" : "s",
                 v->d.lay.n_path, v->d.lay.n_path == 1 ? "" : "s");
    x = re_screen_put_run(s, r.row, r.col, end, text,
                          (uint8_t)(v->d.fg.truncated ? RE_ST_WARN : RE_ST_LABEL),
                          RE_SCREEN_ZONE_NONE);
    static const struct {
        const char *text;
        uint8_t kind;
    } kKey[] = {{"T taken", RE_GL_TAKEN},
                {"F not taken", RE_GL_NOT},
                {"jump", RE_GL_FLOW},
                {"switch", RE_GL_CASE}};
    size_t keys = v->d.lay.n_path ? sizeof(kKey) / sizeof(kKey[0]) : 0;
    for (size_t i = 0; i < keys && x + 16u < end; i++) {
        ecell_t c = {1, 0, E | W, kKey[i].kind, 0};
        for (int k = 0; k < 2; k++)
            put_edge(s, r.row, x++, edge_glyph(&c, s->tui.unicode), kKey[i].kind);
        x = re_screen_put_run(s, r.row, (uint16_t)(x + 1u), end, kKey[i].text, (uint8_t)RE_ST_LABEL,
                              RE_SCREEN_ZONE_NONE);
        x = (uint16_t)(x + 2u);
    }
}

// Where one axis of the camera goes to show a box well. A drawing that fits is shown
// whole. A box that does not fit is shown from its start, and so is the entry, because
// above it there is nothing to see.
static int32_t centred(int32_t at, int32_t n, int32_t all, int32_t pane, bool start) {
    if (all + 2 <= pane)
        return start ? -1 : (all - pane) / 2;
    if (start || n + 2 > pane)
        return at - 1;
    return at + n / 2 - pane / 2;
}

// Move the camera so the cursor shows: its whole box in view after a jump, or just far
// enough to bring its line into the pane after a step.
static void aim(re_gview_t *v) {
    const re_gl_box_t *b = &v->d.lay.box[v->box];
    int32_t y = b->y + 1 + (int32_t)v->line;
    bool whole = v->d.lay.h + 2 <= v->pane_h;
    if (v->centre) {
        v->cam_x = centred(b->x, b->w, v->d.lay.w, v->pane_w, false);
        v->cam_y = centred(b->y, b->h, v->d.lay.h, v->pane_h, whole || v->box == v->d.fg.entry);
    }
    if (v->centre || v->reveal) {
        if (y < v->cam_y + 1)
            v->cam_y = y - 1;
        if (y > v->cam_y + v->pane_h - 2)
            v->cam_y = y - v->pane_h + 2;
        if (b->x + b->w > v->cam_x + v->pane_w && b->w <= v->pane_w)
            v->cam_x = b->x + b->w - v->pane_w;
        if (b->x < v->cam_x || b->w > v->pane_w)
            v->cam_x = b->x;
    }
    v->centre = v->reveal = false;
}

void re_gview_draw(re_gview_t *v, re_screen_t *s, re_links_t *links, re_rect_t r, bool focused,
                   re_arena_t *scratch) {
    paint_t p = {v, s, links, r, NULL, focused};
    if (r.rows < 2u || r.cols < 4u)
        return;
    if (!v->has) {
        re_screen_put_run(s, r.row, r.col, (uint16_t)(r.col + r.cols), v->why ? v->why : "no graph",
                          (uint8_t)RE_ST_WARN, RE_SCREEN_ZONE_NONE);
        return;
    }
    heading(v, s, r);
    p.r.row++;
    p.r.rows--;
    if (v->pane_w != p.r.cols || v->pane_h != p.r.rows)
        v->centre = true; // another size of terminal is another place for the middle
    v->pane_w = p.r.cols;
    v->pane_h = p.r.rows;
    aim(v);
    p.cell = (ecell_t *)re_arena_calloc(scratch, (size_t)p.r.rows * p.r.cols, sizeof(ecell_t));
    if (!p.cell)
        return;
    ink_edges(&p);
    draw_edges(&p);
    for (uint32_t i = 0; i < v->d.n; i++)
        draw_box(&p, i);
    letter_ports(&p);
}
