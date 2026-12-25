// re_keys.c - what each key does in the view.
// Module: cli (C11).
// Owns: the key table once a file is open, and the few keys of the first screen.
// Depends: re_view.h. A key either moves here or is an action of re_nav.h.
#include "cli/screen/view/re_view.h"

#define PAN_COLS 8
#define PAN_ROWS 4

static long page_step(const gui_t *g) {
    return g->page.rows > 3u ? (long)g->page.rows - 2 : 1;
}

static void move(gui_t *g, long by) {
    if (g->pane == (uint8_t)RE_PANE_PAGE) {
        re_view_step(g, by);
        return;
    }
    if (by < 0)
        re_nav_select(g, g->sel > (size_t)-by ? g->sel - (size_t)-by : 0u);
    else
        re_nav_select(g, g->sel + (size_t)by);
}

static bool key_move(gui_t *g, const re_ev_t *ev) {
    bool pan = ev->shift;
    switch (ev->key) {
        case RE_KEY_UP:
            pan ? re_view_scroll(g, -PAN_ROWS, 0) : move(g, -1);
            return true;
        case RE_KEY_DOWN:
            pan ? re_view_scroll(g, PAN_ROWS, 0) : move(g, 1);
            return true;
        case RE_KEY_PGUP:
            move(g, -page_step(g));
            return true;
        case RE_KEY_PGDN:
            move(g, page_step(g));
            return true;
        case RE_KEY_HOME:
            re_nav_act(g, RE_ACT_TOP);
            return true;
        case RE_KEY_END:
            re_nav_act(g, RE_ACT_END);
            return true;
        case RE_KEY_TAB:
        case RE_KEY_STAB:
            g->pane ^= 1u;
            return true;
        default:
            return false;
    }
}

static bool key_sideways(gui_t *g, const re_ev_t *ev) {
    int dir = ev->key == RE_KEY_LEFT ? -1 : ev->key == RE_KEY_RIGHT ? 1 : 0;
    if (!dir)
        return false;
    if (ev->alt)
        re_nav_act(g, dir < 0 ? RE_ACT_BACK : RE_ACT_FORWARD);
    else if (ev->shift)
        re_view_scroll(g, 0, (long)dir * PAN_COLS);
    else if (dir < 0 ? g->tab > 0 : g->tab + 1u < RE_PG_COUNT) {
        re_nav_page(g, dir < 0 ? g->tab - 1u : g->tab + 1u);
        g->repaint = true;
    }
    return true;
}

static void enter(gui_t *g, const re_ev_t *ev) {
    if (ev->ctrl) {
        re_nav_act(g, RE_ACT_FORWARD);
        return;
    }
    if (g->pane == (uint8_t)RE_PANE_PAGE) {
        re_nav_act(g, RE_ACT_FOLLOW);
        return;
    }
    re_nav_open_func(g, g->sel);
    g->pane = (uint8_t)RE_PANE_PAGE;
}

typedef struct {
    char key;
    re_act_t act;
} letter_t;

// The letters that are one action each.
static const letter_t kKeys[] = {{'q', RE_ACT_QUIT},  {'Q', RE_ACT_QUIT},   {'g', RE_ACT_GOTO},
                                 {'x', RE_ACT_XREFS}, {'c', RE_ACT_CENTRE}, {' ', RE_ACT_LISTING},
                                 {'?', RE_ACT_HELP},  {'o', RE_ACT_OPEN}};

static void key_letter(gui_t *g, uint32_t key) {
    for (size_t i = 0; i < sizeof(kKeys) / sizeof(kKeys[0]); i++)
        if (key == (uint32_t)(unsigned char)kKeys[i].key) {
            re_nav_act(g, kKeys[i].act);
            return;
        }
    if (key >= '1' && key < '1' + (uint32_t)RE_PG_COUNT)
        re_nav_act(g, (re_act_t)((uint32_t)RE_ACT_PAGE_GRAPH + (key - '1')));
    if (key == '/')
        re_nav_act(g, g->pane == (uint8_t)RE_PANE_PAGE ? RE_ACT_FIND_PAGE : RE_ACT_FIND_FUNC);
    if (key == 'h' || key == 'l')
        re_view_scroll(g, 0, key == 'h' ? -PAN_COLS : PAN_COLS);
    if (key == 'j' || key == 'k')
        re_view_scroll(g, key == 'k' ? -PAN_ROWS : PAN_ROWS, 0);
    if (key == ',' || key == '.') {
        g->pane = (uint8_t)RE_PANE_PAGE;
        re_view_next_link(g, key == ',' ? -1 : 1);
    }
    if (key == 'n' || key == 'N' || key == 't' || key == 'T') {
        re_pages_stale(&g->pages);
        re_nav_page(g, RE_PG_CODE);
        g->repaint = true;
        re_console_push(&g->console, key == 't' || key == 'T' ? "retype: cached text dropped"
                                                              : "rename: cached text dropped");
    }
}

// Before there is a file: Tab goes round the controls and Enter presses one.
static void key_welcome(gui_t *g, uint32_t key) {
    if (key == 'q' || key == 'Q' || key == RE_KEY_ESCAPE)
        g->quit = true;
    else if (key == RE_KEY_TAB)
        re_focus_next(&g->focus);
    else if (key == RE_KEY_STAB)
        re_focus_prev(&g->focus);
    else if (key == RE_KEY_ENTER && re_ui_click(&g->ui, g->focus.zone))
        return;
    else if (key == RE_KEY_ENTER || key == 'l' || key == 'L' || key == 'o')
        g->want_load = true;
}

void re_view_key(gui_t *g, const re_ev_t *ev) {
    if (re_gui_menu_key(&g->menu_ctx, ev->key))
        return;
    if (ev->key == 'm' && !g->ask.kind) {
        re_gui_menu_open(&g->menu_ctx, 2);
        return;
    }
    if (!g->loaded) {
        key_welcome(g, ev->key);
        return;
    }
    if (re_view_ask_key(g, ev) || key_move(g, ev) || key_sideways(g, ev))
        return;
    if (ev->key == RE_KEY_ENTER)
        enter(g, ev);
    else if (ev->key == RE_KEY_ESCAPE || ev->key == RE_KEY_BACKSPACE)
        re_nav_act(g, RE_ACT_BACK);
    else
        key_letter(g, ev->key);
}
