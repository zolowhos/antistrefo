// re_frame.c - puts one frame of the view together.
// Module: cli (C11).
// Owns: the order the panes are drawn in, and binding the frame's controls to actions.
// Depends: re_view.h, re_layout, re_gui_menu, re_focus. No terminal, so a test can draw.
#include "cli/screen/view/re_view.h"
#include "re_version.h"

#include "utils/sys/re_path.h"
#include "utils/tui/re_layout.h"

static void take_layout(gui_t *g, const re_layout_t *L) {
    g->button_zone = L->button_zone;
    g->open_zone = L->open_zone;
    g->tab_zone = L->tab_zone;
    g->tab_first = L->tab_first;
    g->tabs_drawn = L->tabs_drawn;
    g->row_zone = L->row_zone;
    g->rows_drawn = L->rows_drawn;
    g->split = L->split;
}

static void compose_welcome(re_screen_t *s, gui_t *g, re_layout_t *L) {
    L->file = "antistrefo";
    L->welcome = "load a file here";
    L->button = "Load";
    re_layout_compose(s, L);
    take_layout(g, L);
}

// Eight names have to fit beside the list on an 80 column terminal, so a narrow one gets
// the short names and a narrower list.
static const char *const *page_names(uint16_t cols) {
    static const char *const kWide[RE_PG_COUNT] = {"graph View", "pseudo-code", "hex View",
                                                   "structures", "imports",     "exports",
                                                   "references", "strings"};
    static const char *const kNarrow[RE_PG_COUNT] = {"graph", "code", "hex",  "types",
                                                     "imp",   "exp",  "refs", "str"};
    return cols >= 128u ? kWide : kNarrow;
}

static void compose(re_screen_t *s, gui_t *g) {
    const char *clog[RE_CONSOLE_VIEW];
    const char *lrows[RE_GUI_LIST_ROWS];
    re_layout_t L = {0};
    L.toolbar = re_gui_menu_names();
    L.n_toolbar = RE_GUI_MENUS;
    L.mark = "antistrefo " RE_VERSION;
    L.left_w = s->cols >= 100u ? 28u : 20u;
    L.console = clog;
    L.n_console = re_console_view(&g->console, clog);
    if (!g->loaded) {
        compose_welcome(s, g, &L);
        return;
    }
    re_gui_funcs_window(g->sel, &g->list, &g->an->scan, &g->scratch, lrows, RE_GUI_LIST_ROWS);
    // The whole path when the menu row has room for it, else the name alone.
    L.file = re_str(g->path).n + 72u < s->cols ? g->path : re_path_basename_ptr(g->path);
    L.list_title = "Functions";
    L.rows = lrows;
    L.n_rows = g->list.vis ? g->list.vis : 1u;
    L.sel_row = re_gui_funcs_row(g->sel, &g->list);
    L.tabs = page_names(s->cols);
    L.n_tabs = RE_PG_COUNT;
    L.active_tab = g->tab;
    re_layout_compose(s, &L);
    take_layout(g, &L);
}

static void run_act(void *user, re_act_t act) {
    re_nav_act((gui_t *)user, act);
}

static void on_load(void *user) {
    ((gui_t *)user)->want_load = true;
}

static void on_page(void *user) {
    page_arg_t *a = user;
    re_nav_act(a->g, (re_act_t)((size_t)RE_ACT_PAGE_GRAPH + a->index));
    a->g->pane = (uint8_t)RE_PANE_PAGE;
}

static void on_row(void *user) {
    page_arg_t *a = user;
    a->g->pane = (uint8_t)RE_PANE_LIST;
    re_nav_open_func(a->g, a->index);
}

static void bind_actions(gui_t *g) {
    re_ui_clear(&g->ui);
    re_ui_bind(&g->ui, g->button_zone, on_load, NULL, g);
    re_ui_bind(&g->ui, g->open_zone, on_load, NULL, g);
    for (size_t i = 0; i < g->tabs_drawn && g->tab_first + i < RE_PG_COUNT; i++) {
        g->page_arg[i].g = g;
        g->page_arg[i].index = g->tab_first + i;
        re_ui_bind(&g->ui, (uint8_t)(g->tab_zone + i), on_page, NULL, &g->page_arg[i]);
    }
    if (!g->list.n || g->row_zone == RE_SCREEN_ZONE_NONE)
        return;
    for (size_t i = 0; i < g->rows_drawn && i < RE_GUI_LIST_ROWS; i++) {
        g->row_arg[i].g = g;
        g->row_arg[i].index = re_gui_funcs_index(g->sel, &g->list, i);
        re_ui_bind(&g->ui, (uint8_t)(g->row_zone + i), on_row, NULL, &g->row_arg[i]);
    }
}

void re_view_frame(gui_t *g, re_screen_t *frame) {
    re_arena_reset(&g->scratch);
    frame->tui.color = g->color && re_tui_want_color();
    re_gui_funcs_fit(&g->list, re_layout_body_rows(frame->rows));
    compose(frame, g);
    re_links_clear(&g->links);
    if (g->loaded)
        re_view_page(g, frame);
    re_view_foot(g, frame);
    g->menu_ctx = (re_gui_menu_ctx_t){&g->menu, g->open_zone, &g->repaint, run_act, g};
    re_gui_menu_draw(frame, &g->menu_ctx);
    re_focus_build(&g->focus, frame);
    bind_actions(g);
    re_view_foot_bind(g);
    re_gui_menu_bind(&g->ui, &g->menu_ctx);
    re_ui_mark(&g->ui, frame, (uint8_t)RE_ST_HOVER, (uint8_t)RE_ST_PRESS);
}
