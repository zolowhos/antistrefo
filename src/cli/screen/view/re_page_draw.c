// re_page_draw.c - draws the page pane and moves about in it.
// Module: cli (C11).
// Owns: the window over a page of lines, its cursor, and the graph's place in the pane.
// Depends: re_view.h, re_rpaint. The one file that turns a page's lines into cells.
#include "cli/screen/view/re_view.h"

#include "utils/tui/re_layout.h"
#include "cli/screen/nav/re_rpaint.h"

bool re_view_is_graph(const gui_t *g) {
    return g->tab == RE_PG_GRAPH && !g->listing;
}

static size_t body_rows(const gui_t *g) {
    return g->page.rows > 1u ? (size_t)g->page.rows - 1u : 1u;
}

static size_t total_of(gui_t *g) {
    return re_pages_total(&g->pages, g->tab, re_nav_func(g));
}

// Keep the cursor on a line that exists and the window around the cursor.
static void settle(re_pos_t *p, size_t total, size_t vis) {
    if (p->cur >= total)
        p->cur = total ? total - 1u : 0u;
    if (p->top > p->cur)
        p->top = p->cur;
    if (p->cur >= p->top + vis)
        p->top = p->cur - vis + 1u;
    if (total <= vis)
        p->top = 0;
    else if (p->top > total - vis)
        p->top = total - vis;
}

static size_t moved(size_t at, long by, size_t total) {
    size_t n = by < 0 ? (size_t)-by : (size_t)by;
    if (by < 0)
        return at > n ? at - n : 0u;
    return total && n < total - 1u - at ? at + n : (total ? total - 1u : 0u);
}

void re_view_step(gui_t *g, long lines) {
    re_pos_t *p = &g->pages.pos[g->tab];
    size_t total;
    if (re_view_is_graph(g)) {
        long most = 1l << 20; // more lines than a drawn graph can hold
        re_gview_step(&g->graph, (int)(lines > most ? most : lines < -most ? -most : lines));
        return;
    }
    total = total_of(g);
    settle(p, total, body_rows(g));
    p->cur = moved(p->cur, lines, total);
    p->ord = 0;
    settle(p, total, body_rows(g));
}

void re_view_scroll(gui_t *g, long lines, long cols) {
    re_pos_t *p = &g->pages.pos[g->tab];
    size_t total, vis = body_rows(g);
    if (re_view_is_graph(g)) {
        re_gview_pan(&g->graph, (int32_t)cols, (int32_t)lines);
        return;
    }
    total = total_of(g);
    p->left = (uint32_t)moved(p->left, cols, RE_RLINE_COLS);
    if (total <= vis)
        return;
    p->top = moved(p->top, lines, total - vis + 1u);
    if (p->cur < p->top)
        p->cur = p->top, p->ord = 0;
    if (p->cur >= p->top + vis)
        p->cur = p->top + vis - 1u, p->ord = 0;
}

void re_view_next_link(gui_t *g, int dir) {
    re_pos_t *p = &g->pages.pos[g->tab];
    const re_func_t *f = re_nav_func(g);
    if (re_view_is_graph(g)) {
        re_gview_next_link(&g->graph, dir);
        return;
    }
    size_t total = total_of(g), at = p->cur;
    re_rb_t rb;
    re_rb_init(&rb, &g->scratch);
    if (at >= total)
        return;
    re_rline_t l = re_pages_line(&g->pages, g->tab, at, &rb, f);
    size_t have = re_rline_links(&l);
    if (dir > 0 ? p->ord + 1u < have : have && p->ord > 0) {
        p->ord = dir > 0 ? p->ord + 1u : p->ord - 1u;
        return;
    }
    while (dir > 0 ? at + 1u < total : at > 0) {
        at = dir > 0 ? at + 1u : at - 1u;
        l = re_pages_line(&g->pages, g->tab, at, &rb, f);
        have = re_rline_links(&l);
        if (!have)
            continue;
        p->cur = at;
        p->ord = dir > 0 ? 0u : (uint32_t)have - 1u;
        settle(p, total, body_rows(g));
        return;
    }
}

static void add_line_hit(gui_t *g, uint16_t row, size_t line) {
    re_hit_t h = {0};
    h.line = (uint32_t)line;
    h.row = row;
    h.col = g->page.col;
    h.w = g->page.cols;
    h.h = 1;
    h.kind = (uint8_t)RE_HIT_LINE;
    re_links_add(&g->links, &h);
}

static void draw_lines(gui_t *g, re_screen_t *s) {
    const re_func_t *f = re_nav_func(g);
    re_pos_t *p = &g->pages.pos[g->tab];
    size_t total = total_of(g), vis = body_rows(g);
    bool focused = g->pane == (uint8_t)RE_PANE_PAGE;
    re_rpaint_t o = {0};
    re_rb_t rb;
    re_rb_init(&rb, &g->scratch);
    settle(p, total, vis);
    o.x = o.lo = g->page.col;
    o.hi = g->page.col + g->page.cols;
    o.row = g->page.row;
    o.sel = -1;
    o.line = UINT32_MAX;
    re_pages_head(&g->pages, g->tab, total, &rb, f);
    re_rline_t head = re_rb_end(&rb, (uint8_t)RE_ST_LABEL, 0);
    re_rpaint_line(s, &g->links, &head, &o);
    o.x -= (int32_t)p->left;
    o.syntax = g->tab == RE_PG_CODE && g->syntax;
    for (size_t i = 0; i < vis && p->top + i < total; i++) {
        size_t at = p->top + i;
        re_rline_t l = re_pages_line(&g->pages, g->tab, at, &rb, f);
        o.row = (uint16_t)(g->page.row + 1u + i);
        o.line = (uint32_t)at;
        o.sel = focused && at == p->cur ? (long)p->ord : -1;
        add_line_hit(g, o.row, at);
        re_rpaint_line(s, &g->links, &l, &o);
        if (at == p->cur)
            re_screen_put(s, o.row, (uint16_t)(g->page.col - 1u), focused ? ">" : "-",
                          (uint8_t)RE_ST_ACCENT, RE_SCREEN_ZONE_NONE);
    }
}

void re_view_page(gui_t *g, re_screen_t *s) {
    size_t rows = re_layout_body_rows(s->rows);
    re_links_clear(&g->links);
    if (!g->split || s->cols < g->split + 6u)
        return;
    g->page.row = 2;
    g->page.col = (uint16_t)(g->split + 2u);
    g->page.rows = (uint16_t)rows;
    g->page.cols = (uint16_t)(s->cols - 1u - g->page.col);
    if (re_view_is_graph(g)) {
        re_gview_open(&g->graph, g->an, re_nav_func(g));
        re_gview_draw(&g->graph, s, &g->links, g->page, g->pane == (uint8_t)RE_PANE_PAGE,
                      &g->scratch);
    } else {
        draw_lines(g, s);
    }
    // The list has its marker too, so which pane has the keys shows without colour.
    if (g->row_zone != RE_SCREEN_ZONE_NONE && g->list.n) {
        size_t row = re_gui_funcs_row(g->sel, &g->list);
        re_screen_put(s, (uint16_t)(2u + row), 1, g->pane == (uint8_t)RE_PANE_LIST ? ">" : "-",
                      (uint8_t)RE_ST_ACCENT, (uint8_t)(g->row_zone + row));
    }
    if (g->mouse.seen && !g->mouse.held && g->menu.open < 0)
        re_rpaint_hover(s, &g->links, g->mouse.row, g->mouse.col);
}
