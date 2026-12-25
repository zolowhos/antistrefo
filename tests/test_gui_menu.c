// test_gui_menu.c - opening, leaving and running the top-bar menus.
// Module: test (C11).
// Owns: assertions that a dropdown opens, closes, and runs what each item says.
// Depends: re_test, re_gui_menu, re_layout, re_screen, re_ui, re_arena.
#include "re_test.h"

#include "utils/mem/re_arena.h"
#include "utils/text/re_strbuf.h"
#include "utils/tui/re_layout.h"
#include "utils/tui/re_screen.h"
#include "utils/tui/re_ui.h"
#include "cli/screen/re_gui_menu.h"
#include "cli/screen/re_input.h"

#include <string.h>

int re_test_count = 0;
int re_test_fail = 0;

static bool find_zone(const re_screen_t *s, uint8_t zone, uint16_t *row, uint16_t *col) {
    size_t i;
    size_t n;
    if (!s || !s->cell || zone == RE_SCREEN_ZONE_NONE)
        return false;
    n = (size_t)s->rows * s->cols;
    for (i = 0; i < n; i++) {
        if (s->cell[i].zone != zone)
            continue;
        *row = (uint16_t)(i / s->cols);
        *col = (uint16_t)(i % s->cols);
        return true;
    }
    return false;
}

static bool find_none(const re_screen_t *s, uint16_t *row, uint16_t *col) {
    size_t i;
    size_t n;
    if (!s || !s->cell)
        return false;
    n = (size_t)s->rows * s->cols;
    for (i = 0; i < n; i++) {
        if (s->cell[i].zone != RE_SCREEN_ZONE_NONE)
            continue;
        *row = (uint16_t)(i / s->cols);
        *col = (uint16_t)(i % s->cols);
        return true;
    }
    return false;
}

static void paint_and_bind(re_screen_t *s, re_layout_t *L, re_ui_t *u, re_gui_menu_ctx_t *mc) {
    re_ui_clear(u);
    (void)re_layout_compose(s, L);
    re_gui_menu_draw(s, mc);
    re_gui_menu_bind(u, mc);
}

static void fill_layout(re_layout_t *L) {
    static const char *tabs[] = {"Disasm"};
    static const char *rows[] = {"_main"};
    static const char *code[] = {"ret"};
    memset(L, 0, sizeof(*L));
    L->file = "t.bin";
    L->mark = "antistrefo";
    L->toolbar = re_gui_menu_names();
    L->n_toolbar = RE_GUI_MENUS;
    L->list_title = "Functions";
    L->rows = rows;
    L->n_rows = 1;
    L->tabs = tabs;
    L->n_tabs = 1;
    L->code = code;
    L->n_code = 1;
    L->left_w = 24;
}

typedef struct {
    bool repaint;
    re_act_t ran; // the last action a menu asked for
    int n_ran;
    re_gui_menu_t menu;
    re_gui_menu_ctx_t mc;
} menu_fix_t;

static void note_act(void *user, re_act_t act) {
    menu_fix_t *st = user;
    st->ran = act;
    st->n_ran++;
}

static void fill_menu_ctx(menu_fix_t *st, uint8_t bar) {
    memset(st, 0, sizeof(*st));
    st->menu.open = -1;
    st->menu.zone = RE_SCREEN_ZONE_NONE;
    st->mc.m = &st->menu;
    st->mc.bar = bar;
    st->mc.repaint = &st->repaint;
    st->mc.act = note_act;
    st->mc.user = st;
}

static void hover_open_edit(re_screen_t *s, re_layout_t *L, re_ui_t *u, menu_fix_t *st, uint16_t er,
                            uint16_t ec) {
    paint_and_bind(s, L, u, &st->mc);
    re_ui_pointer(u, s, er, ec, RE_UI_MOVE);
    RE_CHECK_EQ_U((unsigned)st->menu.open, 1u);
}

static void stay_open_on_item(re_screen_t *s, re_layout_t *L, re_ui_t *u, menu_fix_t *st) {
    uint16_t ir = 0, ic = 0;
    paint_and_bind(s, L, u, &st->mc);
    RE_CHECK(st->menu.n > 0);
    RE_CHECK(st->menu.zone != RE_SCREEN_ZONE_NONE);
    RE_CHECK(find_zone(s, st->menu.zone, &ir, &ic));
    re_ui_pointer(u, s, ir, ic, RE_UI_MOVE);
    RE_CHECK_EQ_U((unsigned)st->menu.open, 1u);
}

static void dismiss_on_none(re_screen_t *s, re_ui_t *u, menu_fix_t *st) {
    uint16_t nr = 0, nc = 0;
    RE_CHECK(find_none(s, &nr, &nc));
    re_ui_pointer(u, s, nr, nc, RE_UI_MOVE);
    RE_CHECK_EQ_U((unsigned)st->menu.open, (unsigned)-1);
}

static void dismiss_from_title(re_screen_t *s, re_layout_t *L, re_ui_t *u, menu_fix_t *st,
                               uint16_t er, uint16_t ec) {
    hover_open_edit(s, L, u, st, er, ec);
    paint_and_bind(s, L, u, &st->mc);
    re_ui_pointer(u, s, er, ec, RE_UI_MOVE);
    dismiss_on_none(s, u, st);
}

static void test_hover_dismiss(re_arena_t *a) {
    re_strbuf_t out;
    re_layout_t L;
    re_screen_t s;
    re_ui_t u;
    menu_fix_t st;
    uint16_t er = 0, ec = 0;
    uint8_t edit_zone;

    re_strbuf_init(&out, a);
    fill_layout(&L);
    RE_CHECK(re_screen_init(&s, a, &out, 24, 100));
    re_ui_init(&u);
    (void)re_layout_compose(&s, &L);
    RE_CHECK(L.open_zone != RE_SCREEN_ZONE_NONE);
    edit_zone = (uint8_t)(L.open_zone + 1u);
    RE_CHECK(find_zone(&s, edit_zone, &er, &ec));
    fill_menu_ctx(&st, L.open_zone);

    hover_open_edit(&s, &L, &u, &st, er, ec);
    stay_open_on_item(&s, &L, &u, &st);
    dismiss_on_none(&s, &u, &st);
    dismiss_from_title(&s, &L, &u, &st, er, ec);
}

static void click(re_ui_t *u, const re_screen_t *s, uint16_t row, uint16_t col) {
    re_ui_pointer(u, s, row, col, RE_UI_DOWN);
    re_ui_pointer(u, s, row, col, RE_UI_UP);
}

// A click is a press and a release with no move before it, and the press is already the
// pointer arriving. The menu has to be open after it, not opened and closed again.
static void test_click_opens(re_arena_t *a) {
    re_strbuf_t out;
    re_layout_t L;
    re_screen_t s;
    re_ui_t u;
    menu_fix_t st;
    uint16_t row = 0, col = 0;
    re_strbuf_init(&out, a);
    fill_layout(&L);
    RE_CHECK(re_screen_init(&s, a, &out, 24, 100));
    re_ui_init(&u);
    (void)re_layout_compose(&s, &L);
    fill_menu_ctx(&st, L.open_zone);
    for (int menu = 1; menu < RE_GUI_MENUS; menu++) {
        paint_and_bind(&s, &L, &u, &st.mc);
        RE_CHECK(find_zone(&s, (uint8_t)(L.open_zone + menu), &row, &col));
        click(&u, &s, row, col);
        RE_CHECK_EQ_U((unsigned)st.menu.open, (unsigned)menu);
        paint_and_bind(&s, &L, &u, &st.mc);
        click(&u, &s, row, col);
        RE_CHECK_EQ_U((unsigned)st.menu.open, (unsigned)-1);
    }
}

// Every item runs the action it is listed with, by pointer and by keyboard alike, and
// running one closes the menu.
static void test_every_item_runs(re_arena_t *a) {
    re_strbuf_t out;
    re_layout_t L;
    re_screen_t s;
    re_ui_t u;
    menu_fix_t st;
    size_t seen = 0;
    re_strbuf_init(&out, a);
    fill_layout(&L);
    RE_CHECK(re_screen_init(&s, a, &out, 24, 100));
    re_ui_init(&u);
    (void)re_layout_compose(&s, &L);
    fill_menu_ctx(&st, L.open_zone);
    for (int menu = 1; menu < RE_GUI_MENUS; menu++) {
        re_act_t want = RE_ACT_NONE;
        for (size_t i = 0; re_gui_menu_item(menu, i, &want); i++) {
            uint16_t row = 0, col = 0;
            re_gui_menu_open(&st.mc, menu);
            paint_and_bind(&s, &L, &u, &st.mc);
            RE_CHECK(want != RE_ACT_NONE);
            RE_CHECK(find_zone(&s, (uint8_t)(st.menu.zone + i), &row, &col));
            st.ran = RE_ACT_NONE;
            click(&u, &s, row, col);
            RE_CHECK_EQ_U(st.ran, want);
            RE_CHECK_EQ_U((unsigned)st.menu.open, (unsigned)-1);
            re_gui_menu_open(&st.mc, menu);
            for (size_t k = 0; k < i; k++)
                RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_DOWN));
            st.ran = RE_ACT_NONE;
            RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_ENTER));
            RE_CHECK_EQ_U(st.ran, want);
            seen++;
        }
    }
    RE_CHECK_EQ_U(st.n_ran, 2 * seen);
    RE_CHECK_EQ_U(seen, 22);
}

static void test_menu_keys(void) {
    menu_fix_t st;
    fill_menu_ctx(&st, 1);
    // Closed, it takes nothing: the key is the view's.
    RE_CHECK(!re_gui_menu_key(&st.mc, RE_KEY_DOWN));
    re_gui_menu_open(&st.mc, 1);
    RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_UP)); // from the first item to the last
    RE_CHECK_EQ_U((unsigned)st.menu.item, 1);
    RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_LEFT)); // to File, which has no items
    RE_CHECK_EQ_U((unsigned)st.menu.open, 0);
    RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_ENTER));
    RE_CHECK_EQ_U(st.ran, RE_ACT_OPEN);
    re_gui_menu_open(&st.mc, RE_GUI_MENUS - 1);
    RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_RIGHT)); // round to the first
    RE_CHECK_EQ_U((unsigned)st.menu.open, 0);
    RE_CHECK(re_gui_menu_key(&st.mc, RE_KEY_ESCAPE));
    RE_CHECK_EQ_U((unsigned)st.menu.open, (unsigned)-1);
    RE_CHECK_EQ_U(st.n_ran, 1);
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 0);
    test_hover_dismiss(&a);
    test_click_opens(&a);
    test_every_item_runs(&a);
    test_menu_keys();
    re_arena_free(&a);
    return re_test_report("gui_menu");
}
