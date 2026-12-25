// re_pointer.c - what the mouse does in the view.
// Module: cli (C11).
// Owns: telling a click from a drag, and sending each to the pane it is over.
// Depends: re_view.h, re_links, re_layout for which pane a cell is in.
#include "cli/screen/view/re_view.h"

#include "utils/tui/re_layout.h"

#define WHEEL_ROWS 3
#define WHEEL_COLS 8

static void wheel(gui_t *g, uint16_t rows, const re_ev_t *ev) {
    uint8_t b = (uint8_t)(ev->button & ~RE_MOUSE_MODS);
    int dir = b == RE_MOUSE_WHEEL_UP || b == RE_MOUSE_WHEEL_LEFT ? -1 : 1;
    bool side = b >= RE_MOUSE_WHEEL_LEFT || (ev->button & RE_MOUSE_SHIFT);
    switch (re_layout_wheel_at(rows, g->split, ev->row, ev->col)) {
        case RE_LAYOUT_WHEEL_LIST:
            re_nav_act(g, dir > 0 ? RE_ACT_NEXT_FUNC : RE_ACT_PREV_FUNC);
            g->repaint = false;
            break;
        case RE_LAYOUT_WHEEL_PAGE:
            re_view_scroll(g, side ? 0 : (long)dir * WHEEL_ROWS, side ? (long)dir * WHEEL_COLS : 0);
            break;
        case RE_LAYOUT_WHEEL_CONSOLE:
            re_console_scroll(&g->console, dir);
            break;
        default:
            break;
    }
}

static bool in_page(const gui_t *g, const re_ev_t *ev) {
    return g->loaded && ev->row >= g->page.row && ev->row - g->page.row < g->page.rows &&
           ev->col >= g->page.col && ev->col - g->page.col < g->page.cols;
}

static void press(gui_t *g, const re_ev_t *ev) {
    const re_hit_t *h = re_links_at(&g->links, ev->row, ev->col);
    g->mouse.held = true;
    g->mouse.dragged = false;
    g->mouse.down = h ? *h : (re_hit_t){0};
    g->pane = (uint8_t)RE_PANE_PAGE;
}

static void drag(gui_t *g, const re_ev_t *ev) {
    int dx = (int)g->mouse.col - (int)ev->col, dy = (int)g->mouse.row - (int)ev->row;
    if (!dx && !dy)
        return;
    g->mouse.dragged = true;
    if (re_view_is_graph(g))
        re_gview_pan(&g->graph, dx, dy);
}

static void click(gui_t *g, const re_hit_t *h) {
    if (re_view_is_graph(g)) {
        if (h->kind == (uint8_t)RE_HIT_EDGE && h->box < g->graph.d.n)
            (void)re_gview_goto(&g->graph, g->graph.d.box[h->box].va);
        else
            re_gview_pick(&g->graph, h->box, h->line);
        g->graph.ord = h->ord;
    } else if (h->line != UINT32_MAX) {
        g->pages.pos[g->tab].cur = h->line;
        g->pages.pos[g->tab].ord = h->ord;
    }
    // The cursor goes to the link first, so that back returns to the line it was on.
    if (h->kind == (uint8_t)RE_HIT_LINK)
        re_nav_link(g, h->link, h->va);
}

static void release(gui_t *g, const re_ev_t *ev) {
    const re_hit_t *h = re_links_at(&g->links, ev->row, ev->col);
    bool same = h && re_hit_same(h, &g->mouse.down);
    g->mouse.held = false;
    if (same && !g->mouse.dragged) {
        re_hit_t at = *h;
        click(g, &at);
    }
}

void re_view_pointer(gui_t *g, re_screen_t *s, const re_ev_t *ev) {
    re_ui_ptr_t how = ev->press ? RE_UI_DOWN : RE_UI_UP;
    if ((ev->button & 192u) == 64u) {
        wheel(g, s->rows, ev);
        return;
    }
    if (ev->button >= RE_MOUSE_BACK) {
        if (ev->press && g->loaded)
            re_nav_act(g, (ev->button & 3u) == 0 ? RE_ACT_BACK : RE_ACT_FORWARD);
        return;
    }
    if (re_input_is_move(ev)) {
        if (g->mouse.held && re_input_is_drag(ev))
            drag(g, ev);
        else
            re_ui_pointer(&g->ui, s, ev->row, ev->col, RE_UI_MOVE);
    } else if ((ev->button & 3u) == RE_MOUSE_LEFT) {
        // A dropdown lies over the page, so a zone under the pointer is asked first.
        bool zone = re_screen_zone_at(s, ev->row, ev->col) != RE_SCREEN_ZONE_NONE;
        if (ev->press && !zone && g->menu.open >= 0)
            re_gui_menu_close(&g->menu_ctx); // beside an open menu: that is all it does
        else if (ev->press && !zone && in_page(g, ev))
            press(g, ev);
        else if (g->mouse.held)
            release(g, ev);
        else
            re_ui_pointer(&g->ui, s, ev->row, ev->col, how);
        if (ev->press && zone && !g->loaded)
            (void)re_focus_click(&g->focus, s, ev->row, ev->col);
    }
    g->mouse.row = ev->row;
    g->mouse.col = ev->col;
    g->mouse.seen = true;
}
