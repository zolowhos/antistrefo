// test_glayout.c - the graph layout, checked by what a reader would see go wrong.
// Module: test (C11).
// Owns: box placement, edge routing, and which edges share a track, on known graphs.
// Depends: re_glayout.h only. The big cases are generated from a fixed seed.
#include "re_test.h"

#include <stdlib.h>

#include "utils/mem/re_arena.h"
#include "cli/screen/graph/re_glayout.h"

int re_test_count = 0;
int re_test_fail = 0;

#define MAX_LINK 4096u

typedef struct {
    re_gl_node_t node[1100];
    re_gl_link_t link[MAX_LINK];
    size_t n;
    size_t m;
} graph_t;

static graph_t g_in;

static void start(size_t n, int32_t w, int32_t h) {
    g_in.n = n;
    g_in.m = 0;
    for (size_t i = 0; i < n; i++)
        g_in.node[i] = (re_gl_node_t){w, h};
}

static void edge(uint32_t from, uint32_t to, uint8_t kind) {
    if (g_in.m < MAX_LINK)
        g_in.link[g_in.m++] = (re_gl_link_t){from, to, kind};
}

static bool build(re_glayout_t *L, re_arena_t *a) {
    return re_glayout_build(L, a, g_in.node, g_in.n, g_in.link, g_in.m, 0);
}

// Every way two boxes or a box and a line can collide, over the whole drawing. The canvas
// records the net and direction of each line cell, which is exactly what a reader sees.
typedef struct {
    int32_t w;
    int32_t h;
    int32_t *box; // box + 1
    uint32_t *net;
    uint8_t *dir; // 1 horizontal, 2 vertical, 4 a turn or an end
    size_t box_on_box;
    size_t line_on_box;
    size_t line_on_line;
    size_t crossed;
    size_t outside;
} canvas_t;

static void ink(canvas_t *c, int32_t x, int32_t y, uint32_t net, uint8_t dir) {
    if (x < 0 || y < 0 || x >= c->w || y >= c->h) {
        c->outside++;
        return;
    }
    size_t at = (size_t)y * (size_t)c->w + (size_t)x;
    if (c->box[at])
        c->line_on_box++;
    if (!c->dir[at] || c->net[at] == net) {
        c->net[at] = net;
        c->dir[at] |= dir;
        return;
    }
    // Two nets in one cell: fine only when one passes straight over the other.
    if ((c->dir[at] | dir) == 3u && c->dir[at] != dir)
        c->crossed++;
    else
        c->line_on_line++;
}

static void ink_path(canvas_t *c, const re_gl_path_t *p) {
    for (uint8_t k = 0; k < p->n; k++) {
        bool last = k + 1 == p->n;
        bool turn = k && !last && (p->pt[k - 1].x == p->pt[k].x) != (p->pt[k].x == p->pt[k + 1].x);
        ink(c, p->pt[k].x, p->pt[k].y, p->net, (uint8_t)(turn ? 4 : 2));
        if (last)
            return;
        int32_t dx = (p->pt[k + 1].x > p->pt[k].x) - (p->pt[k + 1].x < p->pt[k].x);
        int32_t dy = (p->pt[k + 1].y > p->pt[k].y) - (p->pt[k + 1].y < p->pt[k].y);
        RE_CHECK(!dx || !dy); // never diagonal
        if (dx && dy)
            return;
        for (int32_t x = p->pt[k].x + dx, y = p->pt[k].y + dy;
             x != p->pt[k + 1].x || y != p->pt[k + 1].y; x += dx, y += dy)
            ink(c, x, y, p->net, (uint8_t)(dx ? 1 : 2));
    }
}

static canvas_t paint(const re_glayout_t *L, re_arena_t *a) {
    canvas_t c = {0};
    size_t cells = (size_t)L->w * (size_t)L->h;
    c.w = L->w;
    c.h = L->h;
    c.box = (int32_t *)re_arena_calloc(a, cells, sizeof(int32_t));
    c.net = (uint32_t *)re_arena_calloc(a, cells, sizeof(uint32_t));
    c.dir = (uint8_t *)re_arena_calloc(a, cells, 1);
    for (size_t b = 0; b < L->n_box; b++)
        for (int32_t y = L->box[b].y; y < L->box[b].y + L->box[b].h; y++)
            for (int32_t x = L->box[b].x; x < L->box[b].x + L->box[b].w; x++) {
                if (x < 0 || y < 0 || x >= c.w || y >= c.h) {
                    c.outside++;
                    continue;
                }
                size_t at = (size_t)y * (size_t)c.w + (size_t)x;
                c.box_on_box += c.box[at] != 0;
                c.box[at] = (int32_t)b + 1;
            }
    for (size_t i = 0; i < L->n_path; i++)
        ink_path(&c, &L->path[i]);
    return c;
}

// What has to hold for any graph at all.
static void check_sound(const re_glayout_t *L, re_arena_t *a) {
    canvas_t c = paint(L, a);
    RE_CHECK_EQ_U(c.outside, 0);
    RE_CHECK_EQ_U(c.box_on_box, 0);
    RE_CHECK_EQ_U(c.line_on_box, 0);
    RE_CHECK_EQ_U(c.line_on_line, 0);
    RE_CHECK_EQ_U(L->clash, 0);
    RE_CHECK_EQ_U(L->n_box, g_in.n);
    RE_CHECK_EQ_U(L->n_path, g_in.m);
    for (size_t i = 0; i < L->n_path; i++) {
        const re_gl_path_t *p = &L->path[i];
        const re_gl_box_t *u = &L->box[p->from], *v = &L->box[p->to];
        re_gl_pt_t s = p->pt[0], e = p->pt[p->n - 1];
        RE_CHECK_EQ_U(p->from, g_in.link[i].from);
        RE_CHECK_EQ_U(p->to, g_in.link[i].to);
        RE_CHECK(s.y == u->y + u->h && s.x > u->x && s.x < u->x + u->w - 1);
        RE_CHECK(e.y == v->y - 1 && e.x > v->x && e.x < v->x + v->w - 1);
        RE_CHECK(p->back ? v->row <= u->row : v->row > u->row);
    }
}

static void test_chain(re_arena_t *a) {
    re_glayout_t L;
    start(3, 11, 4);
    edge(0, 1, RE_GL_FLOW);
    edge(1, 2, RE_GL_FLOW);
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    RE_CHECK_EQ_U(L.n_row, 3);
    // One under the other, joined by a straight line and nothing wider than the boxes.
    RE_CHECK_EQ_U(L.box[0].y, 0);
    RE_CHECK_EQ_U(L.box[1].y, 6);
    RE_CHECK_EQ_U(L.box[2].y, 12);
    RE_CHECK_EQ_U(L.box[0].x, 0);
    RE_CHECK_EQ_U(L.box[1].x, 0);
    RE_CHECK_EQ_U(L.w, 11);
    RE_CHECK_EQ_U(L.h, 16);
    RE_CHECK_EQ_U(L.path[0].n, 2);
    RE_CHECK_EQ_U(L.path[0].pt[0].x, 5);
    RE_CHECK_EQ_U(L.path[0].pt[1].x, 5);
}

// if/else: the arm not taken stands left of the one taken, both in one layer, and the
// join is under them.
static void test_diamond(re_arena_t *a) {
    re_glayout_t L;
    start(4, 13, 3);
    edge(0, 2, RE_GL_TAKEN);
    edge(0, 1, RE_GL_NOT);
    edge(1, 3, RE_GL_FLOW);
    edge(2, 3, RE_GL_FLOW);
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    RE_CHECK_EQ_U(L.box[1].row, 1);
    RE_CHECK_EQ_U(L.box[2].row, 1);
    RE_CHECK_EQ_U(L.box[3].row, 2);
    RE_CHECK(L.box[1].x + L.box[1].w < L.box[2].x);
    // The two arms leave from different cells and arrive at the join as one line.
    RE_CHECK(L.path[0].pt[0].x > L.path[1].pt[0].x);
    RE_CHECK_EQ_U(L.path[2].net, L.path[3].net);
    RE_CHECK(L.path[0].net != L.path[1].net);
    RE_CHECK_EQ_U(L.path[2].pt[L.path[2].n - 1].x, L.path[3].pt[L.path[3].n - 1].x);
}

// if without else: the long edge passes beside the arm, not through it.
static void test_skip(re_arena_t *a) {
    re_glayout_t L;
    start(3, 15, 5);
    edge(0, 2, RE_GL_TAKEN);
    edge(0, 1, RE_GL_NOT);
    edge(1, 2, RE_GL_FLOW);
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    RE_CHECK_EQ_U(L.box[2].row, 2);
    RE_CHECK_EQ_U(L.path[0].n > 2, 1);
    RE_CHECK(!L.path[0].back);
}

static void test_loops(re_arena_t *a) {
    re_glayout_t L;
    int32_t outer, inner;
    start(4, 13, 3);
    edge(0, 1, RE_GL_FLOW);
    edge(1, 2, RE_GL_FLOW);
    edge(2, 2, RE_GL_TAKEN); // a block that repeats itself
    edge(2, 3, RE_GL_NOT);
    edge(3, 1, RE_GL_TAKEN); // the loop around it
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    RE_CHECK(L.path[2].back);
    RE_CHECK(L.path[4].back);
    RE_CHECK(!L.path[0].back && !L.path[1].back && !L.path[3].back);
    // Both climb beside the boxes, and the outer loop is the outer line.
    inner = L.path[2].pt[2].x;
    outer = L.path[4].pt[2].x;
    RE_CHECK(inner < L.box[2].x || inner >= L.box[2].x + L.box[2].w);
    RE_CHECK(outer < L.box[1].x || outer >= L.box[1].x + L.box[1].w);
    RE_CHECK((inner < L.box[2].x) != (outer < L.box[2].x) ||
             (outer < L.box[2].x) == (outer < inner));
    // An edge into the entry needs room above it.
    start(1, 9, 3);
    edge(0, 0, RE_GL_FLOW);
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    RE_CHECK(L.box[0].y > 0);
    RE_CHECK(L.path[0].back);
}

// Every case of a switch leaves on one line, and two switches never share it.
static void test_switch(re_arena_t *a) {
    re_glayout_t L;
    start(14, 13, 3);
    for (uint32_t i = 1; i <= 12; i++)
        edge(0, i, RE_GL_CASE);
    for (uint32_t i = 1; i <= 12; i++)
        edge(i, 13, RE_GL_FLOW);
    RE_CHECK(build(&L, a));
    check_sound(&L, a);
    for (uint32_t i = 1; i < 12; i++) {
        RE_CHECK_EQ_U(L.path[i].net, L.path[0].net);
        RE_CHECK_EQ_U(L.path[i].pt[0].x, L.path[0].pt[0].x);
        RE_CHECK(L.box[i].x < L.box[i + 1].x);
    }
    RE_CHECK(L.path[12].net != L.path[0].net);
}

static void test_refusals(re_arena_t *a) {
    re_glayout_t L;
    start(2, 9, 3);
    edge(0, 2, RE_GL_FLOW);
    RE_CHECK(!build(&L, a)); // no box 2
    start(0, 9, 3);
    RE_CHECK(!build(&L, a));
    start(1, 9, 3);
    RE_CHECK(!re_glayout_build(&L, a, g_in.node, 1, NULL, 0, 1));
    RE_CHECK(re_glayout_build(&L, a, g_in.node, 1, NULL, 0, 0));
    RE_CHECK_EQ_U(L.w, 9);
    RE_CHECK_EQ_U(L.h, 3);
}

static uint32_t rnd(uint32_t *s) {
    *s = *s * 1103515245u + 12345u;
    return (*s >> 16) & 0x7fffu;
}

// Functions as compilers make them: mostly short forward branches, some loops, now and
// then a switch, blocks of every size.
static void make_random(uint32_t *seed, size_t n) {
    start(n, 0, 0);
    for (uint32_t i = 0; i < n; i++) {
        uint32_t what = rnd(seed) % 100;
        g_in.node[i].w = 12 + (int32_t)(rnd(seed) % 40);
        g_in.node[i].h = 3 + (int32_t)(rnd(seed) % 9);
        if (i + 1 == n)
            continue;
        if (what < 55) {
            uint32_t to = i + 1 + rnd(seed) % 12;
            if (rnd(seed) % 8 == 0)
                to = rnd(seed) % (i + 1);
            edge(i, to < n ? to : (uint32_t)n - 1, RE_GL_TAKEN);
            edge(i, i + 1, RE_GL_NOT);
        } else if (what < 92) {
            edge(i, i + 1, RE_GL_FLOW);
        } else if (what < 96) {
            for (uint32_t k = 0; k < 9; k++) {
                uint32_t to = i + 1 + rnd(seed) % 30;
                edge(i, to < n ? to : (uint32_t)n - 1, RE_GL_CASE);
            }
            edge(i, i + 1, RE_GL_CASE);
        } else {
            edge(i, rnd(seed) % (uint32_t)n, RE_GL_FLOW);
            edge(i, i + 1, RE_GL_CASE);
        }
    }
}

static void test_random(void) {
    uint32_t seed = 20260727u;
    for (int round = 0; round < 60; round++) {
        re_arena_t a;
        re_glayout_t L;
        re_arena_init(&a, 1u << 20);
        make_random(&seed, 2 + rnd(&seed) % (round < 50 ? 60 : 400));
        RE_CHECK(build(&L, &a));
        check_sound(&L, &a);
        re_arena_free(&a);
    }
}

// Set RE_TEST_DUMP to see the picture a failing case draws.
static void dump(const re_glayout_t *L, re_arena_t *a) {
    canvas_t c = paint(L, a);
    for (int32_t y = 0; y < c.h; y++) {
        for (int32_t x = 0; x < c.w; x++) {
            size_t at = (size_t)y * (size_t)c.w + (size_t)x;
            putchar(c.box[at] ? 'A' + (c.box[at] - 1) % 26 : " -|+++++"[c.dir[at] & 7u]);
        }
        putchar('\n');
    }
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 1u << 16);
    if (getenv("RE_TEST_DUMP")) {
        re_glayout_t L;
        uint32_t seed = (uint32_t)atoi(getenv("RE_TEST_DUMP"));
        make_random(&seed, 18);
        if (build(&L, &a))
            dump(&L, &a);
    }
    test_chain(&a);
    test_diamond(&a);
    test_skip(&a);
    test_loops(&a);
    test_switch(&a);
    test_refusals(&a);
    test_random();
    re_arena_free(&a);
    return re_test_report("glayout");
}
