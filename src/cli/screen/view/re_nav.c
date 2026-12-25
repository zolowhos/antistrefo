// re_nav.c - follows links and keeps the way back.
// Module: cli (C11).
// Owns: re_nav.h. A place is recorded before leaving it and never after.
// Depends: re_nav.h, re_view.h for the cursor of a page, re_console for what went wrong.
#include "cli/screen/view/re_nav.h"

#include "cli/screen/view/re_view.h"

#include <stdio.h>
#include <string.h>

const re_func_t *re_nav_func(const gui_t *g) {
    return g->fana_ready && g->pages.an ? re_func_at(&g->an->scan, g->sel) : NULL;
}

void re_nav_select(gui_t *g, size_t index) {
    size_t n = RE_VEC_LEN(&g->an->scan.funcs);
    if (!n)
        return;
    g->sel = index < n ? index : n - 1u;
    const re_func_t *f = re_nav_func(g);
    if (!f || (g->pages.fready && g->pages.func == f->va))
        return;
    re_pages_func(&g->pages, f);
    re_pages_hex(&g->pages, f->va);
}

static bool on_graph(const gui_t *g) {
    return g->tab == RE_PG_GRAPH && !g->listing;
}

static re_loc_t here(gui_t *g) {
    const re_func_t *f = re_nav_func(g);
    const re_pos_t *p = &g->pages.pos[g->tab];
    re_loc_t l;
    memset(&l, 0, sizeof(l));
    l.func = f ? f->va : 0;
    l.at = re_nav_cursor_at(g);
    l.at = l.at ? l.at : l.func;
    l.tab = (uint32_t)g->tab;
    l.gen = g->gen;
    l.listing = g->listing;
    if (g->tab == RE_PG_HEX)
        l.page = g->pages.hex_at;
    if (g->tab == RE_PG_XREFS)
        l.page = g->pages.xref_at;
    if (!on_graph(g)) {
        l.line = (uint32_t)p->cur;
        l.top = (uint32_t)p->top;
    }
    if (on_graph(g)) {
        l.line = g->graph.line;
        l.top = g->graph.box;
    }
    l.cam_x = g->graph.cam_x;
    l.cam_y = g->graph.cam_y;
    return l;
}

static void push(gui_t *g) {
    re_loc_t l = here(g);
    re_hist_push(&g->hist, &l);
}

static void show_graph(gui_t *g, uint64_t va) {
    const re_func_t *f = re_nav_func(g);
    size_t row = 0;
    if (!f)
        return;
    re_gview_open(&g->graph, g->an, f);
    // A block past the cap, or bytes the graph never reached, are still in the listing.
    if (!re_gview_goto(&g->graph, va))
        g->listing = true;
    if (g->listing && re_pages_row_of(&g->pages, f, va, &row)) {
        g->pages.pos[RE_PG_GRAPH] = (re_pos_t){row, row > 3u ? row - 3u : 0u, 0, 0};
    }
}

// Select the function at an address from an earlier look at the file. The table may have
// been rebuilt since, so the function holding the address will do when it starts elsewhere.
static void select_va(gui_t *g, uint64_t va) {
    long i = re_target_func(&g->an->scan, va);
    if (i >= 0)
        re_nav_select(g, (size_t)i);
}

static void restore(gui_t *g, const re_loc_t *l) {
    re_pos_t *p;
    select_va(g, l->func);
    g->tab = l->tab < RE_PG_COUNT ? l->tab : 0u;
    g->listing = l->listing;
    if (g->tab == RE_PG_HEX)
        re_pages_hex(&g->pages, l->page);
    if (g->tab == RE_PG_XREFS)
        re_pages_xrefs(&g->pages, l->page);
    p = &g->pages.pos[g->tab];
    if (g->tab == RE_PG_GRAPH)
        show_graph(g, l->at);
    // A line number and a camera belong to the analysis they were taken in.
    if (l->gen != g->gen && g->tab == RE_PG_GRAPH)
        return;
    if (on_graph(g)) {
        re_gview_pick(&g->graph, l->top, l->line);
        g->graph.cam_x = l->cam_x;
        g->graph.cam_y = l->cam_y;
        g->graph.centre = false;
        g->graph.reveal = false;
        return;
    }
    p->cur = l->line;
    p->top = l->top;
}

void re_nav_open(gui_t *g) {
    re_gview_drop(&g->graph);
    re_pages_bind(&g->pages, g->fana_ready ? g->an : NULL);
    re_hist_clear(&g->hist);
    memset(&g->ask, 0, sizeof(g->ask));
    g->gen++;
    g->list.n = g->fana_ready ? RE_VEC_LEN(&g->an->scan.funcs) : 0;
    g->sel = 0;
    g->tab = RE_PG_GRAPH;
    g->listing = false;
    re_nav_select(g, 0);
}

re_loc_t re_nav_leave(gui_t *g) {
    re_loc_t l = here(g);
    re_gview_drop(&g->graph);
    re_pages_bind(&g->pages, NULL);
    re_links_clear(&g->links);
    memset(&g->mouse.down, 0, sizeof(g->mouse.down));
    g->list.n = 0;
    g->gen++;
    return l;
}

void re_nav_land(gui_t *g, const re_loc_t *was) {
    re_pages_bind(&g->pages, g->an);
    g->list.n = RE_VEC_LEN(&g->an->scan.funcs);
    re_nav_select(g, g->sel);
    restore(g, was);
}

static void say(gui_t *g, const char *text) {
    re_console_push(&g->console, text);
}

bool re_nav_to(gui_t *g, uint64_t va) {
    re_target_t t = g->pages.an ? re_target_of(g->an, va) : (re_target_t){0};
    char msg[64];
    if (t.kind == (uint8_t)RE_TGT_NONE) {
        snprintf(msg, sizeof(msg), "%llX is not in this file", (unsigned long long)va);
        say(g, msg);
        return false;
    }
    push(g);
    g->pane = (uint8_t)RE_PANE_PAGE;
    if (t.kind == (uint8_t)RE_TGT_IMPORT) {
        re_pages_xrefs(&g->pages, va);
        g->tab = RE_PG_XREFS;
    } else if (t.kind == (uint8_t)RE_TGT_DATA) {
        re_pages_hex(&g->pages, va);
        g->tab = RE_PG_HEX;
    } else {
        re_nav_select(g, (size_t)t.func);
        // Reading pseudo-code stays reading pseudo-code, but it has no line for an
        // address in the middle of a function.
        if (g->tab == RE_PG_CODE && t.kind == (uint8_t)RE_TGT_FUNC)
            return true;
        g->tab = RE_PG_GRAPH;
        show_graph(g, va);
    }
    return true;
}

void re_nav_link(gui_t *g, uint8_t kind, uint64_t va) {
    if (kind == (uint8_t)RE_LK_ADDR)
        (void)re_nav_to(g, va);
    if (kind == (uint8_t)RE_LK_XREFS) {
        push(g);
        re_pages_xrefs(&g->pages, va);
        g->tab = RE_PG_XREFS;
        g->pane = (uint8_t)RE_PANE_PAGE;
    }
    if (kind == (uint8_t)RE_LK_LINE) {
        push(g);
        g->pages.pos[g->tab].cur = (size_t)va;
        g->pages.pos[g->tab].ord = 0;
    }
}

void re_nav_open_func(gui_t *g, size_t index) {
    bool other = index != g->sel;
    bool about = g->tab == RE_PG_GRAPH || g->tab == RE_PG_CODE || g->tab == RE_PG_HEX;
    if (other || !about)
        push(g);
    re_nav_select(g, index);
    if (!about)
        g->tab = RE_PG_GRAPH;
}

// The hex page follows the place the graph is on. Coming from a list it stays where it
// was, because a list's row is not where the reader is.
void re_nav_page(gui_t *g, size_t tab) {
    if (tab == RE_PG_HEX && g->tab == RE_PG_GRAPH && re_nav_cursor_at(g))
        re_pages_hex(&g->pages, re_nav_cursor_at(g));
    if (tab < RE_PG_COUNT)
        g->tab = tab;
}

const re_lspan_t *re_nav_cursor_link(gui_t *g) {
    re_rb_t rb;
    const re_func_t *f = re_nav_func(g);
    const re_pos_t *p = &g->pages.pos[g->tab];
    if (on_graph(g))
        return re_gview_link(&g->graph);
    if (p->cur >= re_pages_total(&g->pages, g->tab, f))
        return NULL;
    re_rb_init(&rb, &g->scratch);
    re_rline_t l = re_pages_line(&g->pages, g->tab, p->cur, &rb, f);
    return re_rline_link(&l, p->ord);
}

uint64_t re_nav_cursor_at(gui_t *g) {
    re_rb_t rb;
    const re_func_t *f = re_nav_func(g);
    const re_pos_t *p = &g->pages.pos[g->tab];
    if (!g->pages.an)
        return 0;
    if (on_graph(g))
        return re_gview_at(&g->graph);
    if (p->cur >= re_pages_total(&g->pages, g->tab, f))
        return 0;
    re_rb_init(&rb, &g->scratch);
    return re_pages_line(&g->pages, g->tab, p->cur, &rb, f).va;
}

// The references to what the cursor names, and to the place it is on when it names
// nothing: x on a call asks about the callee, x on a label about the label.
static void xrefs(gui_t *g) {
    const re_lspan_t *sp = g->pane == (uint8_t)RE_PANE_PAGE ? re_nav_cursor_link(g) : NULL;
    const re_func_t *f = re_nav_func(g);
    uint64_t va = f ? f->va : 0;
    if (sp && sp->kind != (uint8_t)RE_LK_LINE)
        va = sp->va;
    else if (g->pane == (uint8_t)RE_PANE_PAGE && re_nav_cursor_at(g))
        va = re_nav_cursor_at(g);
    if (va)
        re_nav_link(g, (uint8_t)RE_LK_XREFS, va);
}

static void step(gui_t *g, bool back) {
    re_loc_t now = here(g), to;
    bool ok = back ? re_hist_back(&g->hist, &now, &to) : re_hist_forward(&g->hist, &now, &to);
    if (ok)
        restore(g, &to);
    else
        say(g, back ? "nothing to go back to (q quits)" : "nothing to go forward to");
}

static void follow(gui_t *g) {
    const re_lspan_t *sp = re_nav_cursor_link(g);
    if (sp)
        re_nav_link(g, sp->kind, sp->va);
    else
        say(g, "nothing to follow on this line");
}

static void help(gui_t *g) {
    say(g, "arrows move, left/right or 1-8 page, Tab list/page, Enter follow, Esc back, q quit");
    say(g, "Ctrl+Enter forward, , . previous/next link, g go to, / find, x references, m menu");
    say(g, "graph: h j k l or Shift+arrows pan, c centre, Space listing. File: o opens another");
    say(g, "mouse: click follows or selects, drag pans, wheel scrolls, Shift+wheel sideways");
}

static void go_end(gui_t *g, bool top) {
    if (g->pane == (uint8_t)RE_PANE_LIST)
        re_nav_select(g, top ? 0 : (size_t)-1);
    else
        re_view_step(g, top ? -(1l << 28) : 1l << 28);
}

static void act_view(gui_t *g, re_act_t act) {
    switch (act) {
        case RE_ACT_CENTRE:
            g->graph.centre = true;
            break;
        case RE_ACT_LISTING: {
            uint64_t at = re_nav_cursor_at(g);
            bool was = g->tab == RE_PG_GRAPH;
            g->listing = was ? !g->listing : g->listing;
            g->tab = RE_PG_GRAPH;
            if (was)
                show_graph(g, at);
            break;
        }
        case RE_ACT_COLOR:
            g->color = !g->color;
            break;
        case RE_ACT_SYNTAX:
            g->syntax = !g->syntax;
            break;
        case RE_ACT_HELP:
            help(g);
            break;
        case RE_ACT_TOP:
        case RE_ACT_END:
            go_end(g, act == RE_ACT_TOP);
            break;
        default:
            break;
    }
}

static void act_move(gui_t *g, re_act_t act) {
    switch (act) {
        case RE_ACT_NEXT_FUNC:
            re_nav_select(g, g->sel + 1u);
            break;
        case RE_ACT_PREV_FUNC:
            re_nav_select(g, g->sel ? g->sel - 1u : 0u);
            break;
        case RE_ACT_FIRST_FUNC:
            re_nav_open_func(g, 0);
            break;
        case RE_ACT_LAST_FUNC:
            re_nav_open_func(g, g->list.n ? g->list.n - 1u : 0u);
            break;
        case RE_ACT_BACK:
        case RE_ACT_FORWARD:
            step(g, act == RE_ACT_BACK);
            break;
        case RE_ACT_FOLLOW:
            follow(g);
            break;
        case RE_ACT_XREFS:
            xrefs(g);
            break;
        case RE_ACT_GOTO:
            re_view_ask(g, (uint8_t)RE_ASK_GOTO);
            break;
        case RE_ACT_FIND_FUNC:
            re_view_ask(g, (uint8_t)RE_ASK_FUNC);
            break;
        case RE_ACT_FIND_PAGE:
            re_view_ask(g, (uint8_t)RE_ASK_PAGE);
            break;
        default:
            act_view(g, act);
            break;
    }
}

void re_nav_act(gui_t *g, re_act_t act) {
    g->repaint = true;
    if (act == RE_ACT_QUIT)
        g->quit = true;
    else if (act == RE_ACT_OPEN)
        g->want_load = true;
    else if (act >= RE_ACT_PAGE_GRAPH && act <= RE_ACT_PAGE_STRINGS)
        re_nav_page(g, (size_t)(act - RE_ACT_PAGE_GRAPH));
    else if (g->loaded || act == RE_ACT_HELP || act == RE_ACT_COLOR)
        act_move(g, act);
}
