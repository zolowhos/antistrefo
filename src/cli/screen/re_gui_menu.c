// re_gui_menu.c - dropdowns for the menu row.
// Module: cli (C11).
// Owns: the item lists, the click that runs one, and the keys that move in one.
// Depends: re_gui_menu.h, re_screen, re_ui, re_input for the key codes.
#include "cli/screen/re_gui_menu.h"

#include "utils/tui/re_tui.h"
#include "cli/screen/re_input.h"

typedef struct {
    re_gui_menu_ctx_t *c;
    re_ui_t *ui;
    int menu;
    int item;
} menu_arg_t;

typedef struct {
    const char *text;
    const char *key; // the key that does the same, shown at the right
    re_act_t act;
} item_t;

static const item_t kEdit[] = {{"Next function", "", RE_ACT_NEXT_FUNC},
                               {"Previous function", "", RE_ACT_PREV_FUNC}};
static const item_t kJump[] = {{"Back", "Esc", RE_ACT_BACK},
                               {"Forward", "Ctrl+Enter", RE_ACT_FORWARD},
                               {"Go to", "g", RE_ACT_GOTO},
                               {"Follow link", "Enter", RE_ACT_FOLLOW},
                               {"References", "x", RE_ACT_XREFS},
                               {"Centre block", "c", RE_ACT_CENTRE},
                               {"First function", "", RE_ACT_FIRST_FUNC},
                               {"Last function", "", RE_ACT_LAST_FUNC},
                               {"Page top", "Home", RE_ACT_TOP},
                               {"Page end", "End", RE_ACT_END}};
static const item_t kSearch[] = {{"Functions", "/", RE_ACT_FIND_FUNC},
                                 {"In this page", "/", RE_ACT_FIND_PAGE},
                                 {"Imports", "5", RE_ACT_PAGE_IMPORTS},
                                 {"Exports", "6", RE_ACT_PAGE_EXPORTS},
                                 {"Strings", "8", RE_ACT_PAGE_STRINGS}};
static const item_t kOptions[] = {{"Color", "", RE_ACT_COLOR},
                                  {"Syntax", "", RE_ACT_SYNTAX},
                                  {"Graph or listing", "Space", RE_ACT_LISTING}};
static const item_t kHelp[] = {{"Keys", "?", RE_ACT_HELP}, {"Quit", "q", RE_ACT_QUIT}};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const struct {
    const item_t *item;
    size_t n;
} kMenus[RE_GUI_MENUS] = {{NULL, 0},
                          {kEdit, COUNT(kEdit)},
                          {kJump, COUNT(kJump)},
                          {kSearch, COUNT(kSearch)},
                          {kOptions, COUNT(kOptions)},
                          {kHelp, COUNT(kHelp)}};

static menu_arg_t g_arg[24];
static size_t g_narg;

const char *const *re_gui_menu_names(void) {
    static const char *const kBar[RE_GUI_MENUS] = {"File",   "Edit",    "Jump",
                                                   "Search", "Options", "Help"};
    return kBar;
}

const char *re_gui_menu_item(int menu, size_t i, re_act_t *act) {
    if (menu < 0 || menu >= RE_GUI_MENUS || i >= kMenus[menu].n)
        return NULL;
    *act = kMenus[menu].item[i].act;
    return kMenus[menu].item[i].text;
}

// True when zone is this menu's toolbar title or one of its open dropdown rows.
static bool menu_owns_zone(const re_gui_menu_ctx_t *c, int menu, uint8_t zone) {
    if (zone == RE_SCREEN_ZONE_NONE)
        return false;
    if (zone == (uint8_t)(c->bar + menu))
        return true;
    if (c->m->open != menu || c->m->zone == RE_SCREEN_ZONE_NONE)
        return false;
    return zone >= c->m->zone && zone - c->m->zone < c->m->n;
}

static uint16_t menu_x(int menu) {
    uint16_t x = 1;
    for (int i = 0; i < menu && i < RE_GUI_MENUS; i++)
        x = (uint16_t)(x + 1u + re_tui_cols(re_gui_menu_names()[i]) + 2u + 1u);
    return x;
}

static void set_open(re_gui_menu_ctx_t *c, int menu, int item) {
    c->m->open = menu;
    c->m->item = item;
    c->m->pinned = false;
    if (c->repaint)
        *c->repaint = true;
}

static void run(re_gui_menu_ctx_t *c, int menu, int item) {
    re_act_t act = RE_ACT_NONE;
    // File is the one title that is an action itself.
    if (menu == 0)
        act = RE_ACT_OPEN;
    else if (item < 0 || !re_gui_menu_item(menu, (size_t)item, &act))
        return;
    set_open(c, -1, -1);
    if (c->act)
        c->act(c->user, act);
}

// The press that starts a click already opened the menu by being over the title, so the
// first click only keeps it and the second one closes it.
static void on_bar(void *user) {
    menu_arg_t *a = user;
    bool close = a->c->m->open == a->menu && a->c->m->pinned;
    set_open(a->c, close ? -1 : a->menu, -1);
    a->c->m->pinned = !close;
}

static void on_hover(void *user, bool over) {
    menu_arg_t *a = user;
    if (over) {
        if (a->c->m->open != a->menu)
            set_open(a->c, a->menu, -1);
        return;
    }
    // Leave: set_hot already stored the new hot zone. Stay open while the pointer
    // is still on this title or its dropdown; dismiss only when it left the menu.
    if (a->c->m->open == a->menu && !menu_owns_zone(a->c, a->menu, a->ui->hot))
        set_open(a->c, -1, -1);
}

static void on_item(void *user) {
    menu_arg_t *a = user;
    run(a->c, a->menu, a->item);
}

static menu_arg_t *arg(re_gui_menu_ctx_t *c, re_ui_t *ui, int menu, int item) {
    if (g_narg >= COUNT(g_arg))
        return NULL;
    menu_arg_t *a = &g_arg[g_narg++];
    *a = (menu_arg_t){c, ui, menu, item};
    return a;
}

void re_gui_menu_draw(re_screen_t *s, re_gui_menu_ctx_t *c) {
    size_t w = 0, kw = 0;
    if (!s || !c || c->m->open < 0 || c->m->open >= RE_GUI_MENUS)
        return;
    const item_t *it = kMenus[c->m->open].item;
    size_t n = kMenus[c->m->open].n;
    uint16_t x = menu_x(c->m->open);
    for (size_t i = 0; i < n; i++) {
        w = re_tui_cols(it[i].text) > w ? re_tui_cols(it[i].text) : w;
        kw = re_tui_cols(it[i].key) > kw ? re_tui_cols(it[i].key) : kw;
    }
    uint16_t keys = (uint16_t)(x + 3u + w), end = (uint16_t)(keys + kw);
    c->m->zone = RE_SCREEN_ZONE_NONE;
    c->m->n = 0;
    for (size_t i = 0; i < n && 2u + i < s->rows; i++) {
        uint8_t zone = re_screen_zone(s);
        uint16_t y = (uint16_t)(1u + i);
        bool on = (int)i == c->m->item;
        uint8_t st = on ? (uint8_t)RE_ST_TITLE : (uint8_t)RE_ST_LABEL;
        if (!i)
            c->m->zone = zone;
        c->m->n++;
        re_screen_fill(s, y, x, (uint16_t)(end + 1u - x), 1, " ", st, zone);
        re_screen_put_run(s, y, x, end, on ? ">" : " ", st, zone);
        re_screen_put_run(s, y, (uint16_t)(x + 1u), end, it[i].text, st, zone);
        re_screen_put_run(s, y, keys, end, it[i].key, st, zone);
    }
}

void re_gui_menu_bind(re_ui_t *u, re_gui_menu_ctx_t *c) {
    g_narg = 0;
    if (!u || !c || c->bar == RE_SCREEN_ZONE_NONE)
        return;
    for (int menu = 1; menu < RE_GUI_MENUS; menu++) {
        menu_arg_t *a = arg(c, u, menu, -1);
        if (a)
            re_ui_bind(u, (uint8_t)(c->bar + menu), on_bar, on_hover, a);
    }
    if (c->m->open < 1 || c->m->zone == RE_SCREEN_ZONE_NONE)
        return;
    for (uint8_t i = 0; i < c->m->n; i++) {
        menu_arg_t *a = arg(c, u, c->m->open, i);
        if (a)
            re_ui_bind(u, (uint8_t)(c->m->zone + i), on_item, on_hover, a);
    }
}

void re_gui_menu_open(re_gui_menu_ctx_t *c, int menu) {
    set_open(c, menu, 0);
}

void re_gui_menu_close(re_gui_menu_ctx_t *c) {
    set_open(c, -1, -1);
}

bool re_gui_menu_key(re_gui_menu_ctx_t *c, uint32_t key) {
    int menu = c->m->open, item = c->m->item;
    if (menu < 0 || menu >= RE_GUI_MENUS)
        return false;
    int n = (int)kMenus[menu].n;
    if (key == RE_KEY_ESCAPE)
        set_open(c, -1, -1);
    else if (key == RE_KEY_LEFT)
        set_open(c, (menu + RE_GUI_MENUS - 1) % RE_GUI_MENUS, 0);
    else if (key == RE_KEY_RIGHT || key == RE_KEY_TAB)
        set_open(c, (menu + 1) % RE_GUI_MENUS, 0);
    else if (key == RE_KEY_DOWN && n)
        set_open(c, menu, (item + 1) % n);
    else if (key == RE_KEY_UP && n)
        set_open(c, menu, (item > 0 ? item : n) - 1);
    else if (key == RE_KEY_ENTER)
        run(c, menu, item);
    return true;
}
