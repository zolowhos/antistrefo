// test_view.c - the interactive view, driven by keys and clicks and read off its grid.
// Module: test (C11).
// Owns: what each page shows, where each link leads, the way back, and what refuses.
// Depends: re_test, re_view_fixture, the view without its terminal. Assertions are about
//           text on the grid and addresses, never only about how many rows there are.
#include "re_pe_fixture.h"
#include "re_test.h"
#include "re_view_fixture.h"

#include "cli/screen/view/re_view.h"

#include <time.h>

int re_test_count = 0;
int re_test_fail = 0;

static const char kBin[] = "re_test_view_fixture.dll";
static const char kClasses[] = "re_test_view_classes.sys";

typedef struct {
    gui_t *g;
    re_arena_t a;
    re_strbuf_t out;
    re_screen_t s;
    char *text; // the grid as rows of cols + 1 bytes, the last one a NUL
} fix_t;

static void paint(fix_t *f) {
    re_view_frame(f->g, &f->s);
    for (size_t y = 0; y < f->s.rows; y++) {
        char *row = f->text + y * (f->s.cols + 1u);
        for (size_t x = 0; x < f->s.cols; x++) {
            const re_cell_t *c = &f->s.cell[y * f->s.cols + x];
            row[x] = c->g[0] && !(c->g[0] & 0x80) ? c->g[0] : ' ';
        }
        row[f->s.cols] = '\0';
    }
}

static void size_to(fix_t *f, uint16_t rows, uint16_t cols) {
    RE_CHECK(re_screen_init(&f->s, &f->a, &f->out, rows, cols));
    f->s.tui.unicode = false;
    f->text = re_arena_calloc(&f->a, rows, cols + 1u);
    paint(f);
}

static const char *row_of(const fix_t *f, uint16_t y) {
    return f->text + (size_t)y * (f->s.cols + 1u);
}

// Where some text is on the grid, right of the list. False when it is not there.
static bool seek(const fix_t *f, const char *want, uint16_t *row, uint16_t *col) {
    for (uint16_t y = 2; y + 7u < f->s.rows; y++) {
        const char *at = strstr(row_of(f, y) + f->g->split + 1u, want);
        if (!at)
            continue;
        *row = y;
        *col = (uint16_t)(at - row_of(f, y));
        return true;
    }
    return false;
}

static bool shows(const fix_t *f, const char *want) {
    uint16_t r, c;
    return seek(f, want, &r, &c);
}

static bool anywhere(const fix_t *f, const char *want) {
    for (uint16_t y = 0; y < f->s.rows; y++)
        if (strstr(row_of(f, y), want))
            return true;
    return false;
}

static void dump(const fix_t *f, const char *why) {
    printf("---- %s\n", why);
    for (uint16_t y = 0; y < f->s.rows; y++)
        printf("%s\n", row_of(f, y));
    fflush(stdout);
}

// The check reads the same for every text, so a failure prints which one and the screen.
#define SHOWS(f, want)             \
    do {                           \
        bool ok_ = shows(f, want); \
        RE_CHECK(ok_);             \
        if (!ok_)                  \
            dump(f, want);         \
    } while (0)

static void key(fix_t *f, uint32_t k) {
    re_ev_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = RE_EV_KEY;
    ev.key = k;
    re_view_key(f->g, &ev);
    paint(f);
}

static void ctrl_enter(fix_t *f) {
    re_ev_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = RE_EV_KEY;
    ev.key = RE_KEY_ENTER;
    ev.ctrl = true;
    re_view_key(f->g, &ev);
    paint(f);
}

static void typed(fix_t *f, const char *s) {
    for (; *s; s++)
        key(f, (uint32_t)(unsigned char)*s);
}

static void mouse(fix_t *f, uint8_t button, bool press, uint16_t row, uint16_t col) {
    re_ev_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.kind = RE_EV_MOUSE;
    ev.button = button;
    ev.press = press;
    ev.row = row;
    ev.col = col;
    re_view_pointer(f->g, &f->s, &ev);
    paint(f);
}

static void click_at(fix_t *f, uint16_t row, uint16_t col) {
    mouse(f, RE_MOUSE_LEFT, true, row, col);
    mouse(f, RE_MOUSE_LEFT, false, row, col);
}

static bool click(fix_t *f, const char *want) {
    uint16_t r = 0, c = 0;
    bool ok = seek(f, want, &r, &c);
    RE_CHECK(ok);
    if (!ok)
        dump(f, want);
    else
        click_at(f, r, c);
    return ok;
}

static uint64_t func_va(const fix_t *f) {
    const re_func_t *fn = re_nav_func(f->g);
    return fn ? fn->va : 0;
}

static void go(fix_t *f, uint64_t va) {
    RE_CHECK(re_nav_to(f->g, va));
    paint(f);
}

static bool write_file(const char *path, const uint8_t *img, size_t n) {
    FILE *fh = fopen(path, "wb");
    if (!fh)
        return false;
    bool ok = fwrite(img, 1, n, fh) == n;
    fclose(fh);
    return ok;
}

static bool write_bin(void) {
    static uint8_t img[VIEW_IMG_BYTES];
    view_build_pe(img);
    return write_file(kBin, img, sizeof(img));
}

// Open the fixture with the passes up to last, the way a load does.
static bool open_view_of(fix_t *f, const char *path, re_pass_t last) {
    memset(f, 0, sizeof(*f));
    re_arena_init(&f->a, 0);
    re_strbuf_init(&f->out, &f->a);
    f->g = re_arena_calloc(&f->a, 1, sizeof(*f->g));
    if (!f->g)
        return false;
    f->g->an = &f->g->an_slot[0];
    f->g->fana = &f->g->mem_slot[0];
    re_ui_init(&f->g->ui);
    re_console_init(&f->g->console);
    f->g->menu.open = -1;
    f->g->syntax = true;
    re_arena_init(&f->g->scratch, 1u << 16);
    re_arena_init(f->g->fana, 1u << 20);
    if (!re_analysis_open(f->g->an, f->g->fana, path) || !re_analysis_ensure(f->g->an, last))
        return false;
    f->g->fana_ready = f->g->loaded = true;
    re_nav_open(f->g);
    size_to(f, 44, 140);
    return true;
}

static bool open_view(fix_t *f, re_pass_t last) {
    return open_view_of(f, kBin, last);
}

static void close_view(fix_t *f) {
    if (!f->g)
        return;
    (void)re_nav_leave(f->g);
    if (f->g->fana_ready)
        re_analysis_close(f->g->an);
    re_arena_free(f->g->fana);
    re_arena_free(&f->g->scratch);
    re_arena_free(&f->a);
}

// The graph page: boxes holding the function's own instructions, with names for the
// things they refer to, and an edge drawn for each way out.
static void test_graph_page(fix_t *f) {
    go(f, VIEW_START);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_GRAPH);
    SHOWS(f, "3 blocks, 3 edges");
    SHOWS(f, "Start:");
    SHOWS(f, "loc_140001006:");
    SHOWS(f, "inc eax");
    SHOWS(f, "jl loc_140001006");
    SHOWS(f, "call sub_140001040");
    SHOWS(f, "call qword ptr [Sleep]");
    SHOWS(f, "lea rcx, [Greeting]");
    SHOWS(f, "call Pick");
    // The two ways out of a branch are told apart by colour, by letter and by line.
    uint16_t r = 0, c = 0;
    RE_CHECK(seek(f, "T--F", &r, &c));
    const re_cell_t *port = &f->s.cell[(size_t)r * f->s.cols + c];
    RE_CHECK_EQ_U(port[0].style, RE_ST_GOOD);
    RE_CHECK_EQ_U(port[3].style, RE_ST_BAD);
    RE_CHECK_EQ_U(port[3 + f->s.cols].style, RE_ST_BAD);
    RE_CHECK_EQ_U(row_of(f, (uint16_t)(r + 1u))[c + 3u], ':');
    go(f, VIEW_PICK);
    SHOWS(f, "; switch entry 2, 3");
    SHOWS(f, "6 blocks, 5 edges");
    // A way out nobody can name is said, not left as a block that seems to end.
    go(f, VIEW_ODD);
    SHOWS(f, "; targets not");
}

// Clicking a call goes to the function called, and each step back returns to the line it
// was made from.
static void test_follow_and_back(fix_t *f) {
    go(f, VIEW_START);
    re_hist_clear(&f->g->hist);
    click(f, "sub_140001040");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    SHOWS(f, "1 block, 0 edges");
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_AFTER);
    ctrl_enter(f);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    key(f, RE_KEY_BACKSPACE);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    // The same by keyboard: the cursor is still on the call.
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    mouse(f, RE_MOUSE_BACK, true, 5, 60);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    mouse(f, RE_MOUSE_FORWARD, true, 5, 60);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    key(f, RE_KEY_ESCAPE);
    // Past the first place there is nowhere to go, and nothing moves.
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK(anywhere(f, "nothing to go back to"));
}

// A branch inside the function stays in it and puts the cursor on the target's block.
static void test_branch_target(fix_t *f) {
    uint16_t r = 0, c = 0;
    go(f, VIEW_START);
    RE_CHECK(seek(f, "jl loc_140001006", &r, &c));
    click_at(f, r, (uint16_t)(c + 4u));
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_LOOP);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_GRAPH);
    // The mnemonic is not the operand: a click there only moves the cursor.
    RE_CHECK(seek(f, "call Pick", &r, &c));
    click_at(f, r, c);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_CALL_PICK);
}

// An edge leads to the box it points at.
static void test_edge_click(fix_t *f) {
    bool found = false;
    go(f, VIEW_START);
    for (size_t i = f->g->links.n; i > 0 && !found; i--) {
        re_hit_t h = f->g->links.at[i - 1u];
        if (h.kind != (uint8_t)RE_HIT_EDGE || f->g->graph.d.box[h.box].va != VIEW_AFTER ||
            re_links_at(&f->g->links, h.row, h.col)->kind != (uint8_t)RE_HIT_EDGE)
            continue;
        click_at(f, h.row, h.col);
        found = true;
    }
    RE_CHECK(found);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_AFTER);
}

// An import is not code in this file. Following one lists who refers to it, and the rows
// of that list lead back.
static void test_import(fix_t *f) {
    go(f, VIEW_START);
    click(f, "Sleep");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_XREFS);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    SHOWS(f, "1 reference to Sleep");
    SHOWS(f, "Start+12");
    click(f, "Start+12");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_GRAPH);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_CALL_SLOT);
    key(f, '5');
    SHOWS(f, "KERNEL32.dll!Sleep  1 ref");
    click(f, "KERNEL32.dll!Sleep");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_XREFS);
    RE_CHECK_EQ_HEX(f->g->pages.xref_at, VIEW_SLOT);
}

static void test_data(fix_t *f) {
    go(f, VIEW_START);
    SHOWS(f, "; \"hello from the fixture\"");
    click(f, "Greeting");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_HEX);
    RE_CHECK_EQ_HEX(f->g->pages.hex_at, VIEW_TEXT_VA);
    SHOWS(f, ".rdata  140002000 to 140002400");
    SHOWS(f, "0000000140002100  68 65 6c 6c 6f 20 66 72 6f 6d 20 74 68 65 20 66  hello from the f");
    // Eight bytes that are an address of this file lead there. Eight that are not do not.
    go(f, VIEW_POINTERS);
    click(f, "40 10 00 40 01 00 00 00");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_GRAPH);
    go(f, VIEW_POINTERS + 16u);
    click(f, "00 00 00 00 f0 7f 00 00");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_HEX);
}

static void test_exports(fix_t *f) {
    go(f, VIEW_START);
    key(f, '6');
    SHOWS(f, "5 exports");
    SHOWS(f, "Nap  forwarder KERNEL32.Sleep");
    click(f, "Nap");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_EXPORTS); // it is in another file
    click(f, "Pick");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_PICK);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_GRAPH);
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_EXPORTS);
    click(f, "Greeting");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_HEX);
}

static void test_strings(fix_t *f) {
    go(f, VIEW_START);
    key(f, '8');
    SHOWS(f, "0000000140002100    hello from the fixture");
    click(f, "hello from");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_XREFS);
    SHOWS(f, "Start+18");
    key(f, RE_KEY_ESCAPE);
    click(f, "0000000140002100");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_HEX);
    RE_CHECK_EQ_HEX(f->g->pages.hex_at, VIEW_TEXT_VA);
}

// The names of the pseudo-code are links, and following one stays in the pseudo-code.
static void test_pseudo(fix_t *f) {
    go(f, VIEW_START);
    key(f, '2');
    RE_CHECK_EQ_U(f->g->tab, RE_PG_CODE);
    click(f, "sub_140001040(");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    RE_CHECK_EQ_U(f->g->tab, RE_PG_CODE);
    SHOWS(f, "// sub_140001040 @ 0x140001040");
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    click(f, "Sleep(");
    RE_CHECK_EQ_U(f->g->tab, RE_PG_XREFS);
    RE_CHECK_EQ_HEX(f->g->pages.xref_at, VIEW_SLOT);
}

static void test_listing(fix_t *f) {
    go(f, VIEW_START);
    key(f, ' ');
    RE_CHECK(f->g->listing);
    SHOWS(f, "140001006  inc eax");
    SHOWS(f, "loc_140001006:");
    SHOWS(f, "14000101F  call Pick");
    click(f, "Pick");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_PICK);
    RE_CHECK(f->g->listing);
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_CALL_PICK);
    key(f, ' ');
    // The place survives the change of shape.
    RE_CHECK(!f->g->listing);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_CALL_PICK);
}

// Every key that moves by link stops on each link once, in order, and nowhere else.
static void test_link_keys(fix_t *f) {
    static const uint64_t kWant[] = {VIEW_START,   VIEW_LOOP,    VIEW_HELPER, VIEW_SLOT,
                                     VIEW_TEXT_VA, VIEW_TEXT_VA, VIEW_PICK};
    go(f, VIEW_START);
    for (size_t i = 0; i < sizeof(kWant) / sizeof(kWant[0]); i++) {
        const re_lspan_t *l = re_nav_cursor_link(f->g);
        RE_CHECK(l != NULL);
        if (l)
            RE_CHECK_EQ_HEX(l->va, kWant[i]);
        key(f, '.');
    }
    // The last one stays the last one.
    RE_CHECK_EQ_HEX(re_nav_cursor_link(f->g)->va, VIEW_PICK);
    key(f, ',');
    RE_CHECK_EQ_HEX(re_nav_cursor_link(f->g)->va, VIEW_TEXT_VA);
}

static void test_goto(fix_t *f) {
    go(f, VIEW_START);
    typed(f, "g");
    typed(f, "Pick");
    RE_CHECK(anywhere(f, "go to address or name: Pick_"));
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_PICK);
    typed(f, "g0x140001087");
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_CASE2);
    // An offset from the image base, the way a crash report gives one.
    typed(f, "g1040");
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    size_t deep = f->g->hist.n_back;
    typed(f, "gnosuchname");
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    RE_CHECK_EQ_U(f->g->hist.n_back, deep); // going nowhere is not a step
    RE_CHECK(anywhere(f, "no such address or name: nosuchname"));
    typed(f, "g5");
    key(f, RE_KEY_BACKSPACE);
    typed(f, "Start");
    key(f, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    RE_CHECK(!anywhere(f, "go to address or name"));
}

static void test_find(fix_t *f) {
    go(f, VIEW_HELPER);
    f->g->pane = (uint8_t)RE_PANE_LIST;
    typed(f, "/pic");
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_PICK);
    go(f, VIEW_START);
    typed(f, "/greet"); // the page has the keys now
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_LEA);
    typed(f, "/zzz");
    key(f, RE_KEY_ENTER);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(f->g), VIEW_LEA);
    RE_CHECK(anywhere(f, "not found: zzz"));
}

// Tabs, list rows, the buttons at the bottom and the menus all answer a click.
static void test_controls(fix_t *f) {
    gui_t *g = f->g;
    go(f, VIEW_START);
    for (size_t i = 0; i < RE_PG_COUNT; i++) {
        uint16_t c = 0;
        while (c < f->s.cols &&
               re_screen_zone_at(&f->s, 1, c) != (uint8_t)(g->tab_zone + i - g->tab_first))
            c++;
        RE_CHECK(c < f->s.cols);
        click_at(f, 1, (uint16_t)(c + 1u));
        RE_CHECK_EQ_U(g->tab, i);
    }
    // A click on a function in the list shows the function, from whatever page.
    for (uint16_t y = 2; y < 2u + g->list.n; y++) {
        const re_func_t *want = re_func_at(&g->an->scan, y - 2u);
        g->tab = RE_PG_IMPORTS;
        paint(f);
        click_at(f, y, 4);
        RE_CHECK_EQ_HEX(func_va(f), want->va);
        RE_CHECK_EQ_U(g->tab, RE_PG_GRAPH);
    }
    re_hist_clear(&g->hist);
    go(f, VIEW_PICK);
    uint16_t last = (uint16_t)(f->s.rows - 1u);
    const char *row = row_of(f, last);
    uint64_t was = func_va(f);
    RE_CHECK(strstr(row, "<back>") && strstr(row, "<forward>") && strstr(row, "<go to>"));
    click_at(f, last, (uint16_t)(strstr(row, "<back>") - row + 2));
    RE_CHECK(func_va(f) != was);
    click_at(f, last, (uint16_t)(strstr(row, "<forward>") - row + 2));
    RE_CHECK_EQ_HEX(func_va(f), was);
    click_at(f, last, (uint16_t)(strstr(row, "<references>") - row + 2));
    RE_CHECK_EQ_U(g->tab, RE_PG_XREFS);
    click_at(f, last, (uint16_t)(strstr(row, "<go to>") - row + 2));
    RE_CHECK_EQ_U(g->ask.kind, RE_ASK_GOTO);
    key(f, RE_KEY_ESCAPE);
}

// A drag moves the picture under the pointer and is not a click where it ends.
static void test_pan(fix_t *f) {
    uint16_t r = 0, c = 0, r2 = 0, c2 = 0;
    go(f, VIEW_START);
    RE_CHECK(seek(f, "call Pick", &r, &c));
    mouse(f, RE_MOUSE_LEFT, true, r, (uint16_t)(c + 6u));
    mouse(f, RE_MOUSE_MOVE, false, (uint16_t)(r - 5u), (uint16_t)(c + 16u));
    mouse(f, RE_MOUSE_LEFT, false, (uint16_t)(r - 5u), (uint16_t)(c + 16u));
    RE_CHECK_EQ_HEX(func_va(f), VIEW_START);
    RE_CHECK(seek(f, "call Pick", &r2, &c2));
    RE_CHECK_EQ_U(r2, r - 5u);
    RE_CHECK_EQ_U(c2, c + 10u);
    mouse(f, RE_MOUSE_WHEEL_UP, true, 10, 60);
    RE_CHECK(seek(f, "call Pick", &r, &c));
    RE_CHECK_EQ_U(r, r2 + 3u);
    mouse(f, (uint8_t)(RE_MOUSE_WHEEL_DOWN | RE_MOUSE_SHIFT), true, 10, 60);
    RE_CHECK(seek(f, "call Pick", &r2, &c2));
    RE_CHECK_EQ_U(r2, r);
    RE_CHECK_EQ_U(c2, c - 8u);
    // However far it goes, some of it stays in the pane.
    for (int i = 0; i < 200; i++)
        key(f, 'l');
    for (int i = 0; i < 200; i++)
        key(f, 'j');
    RE_CHECK(f->g->links.n > 0);
    key(f, 'c');
    SHOWS(f, "call Pick");
}

// The cap leaves the far blocks out, says so, and what it left out can still be reached.
static void test_cap(fix_t *f) {
    go(f, VIEW_HELPER);
    f->g->graph.cap = 2;
    go(f, VIEW_PICK);
    SHOWS(f, "first 2 of 6 blocks");
    SHOWS(f, "not drawn");
    RE_CHECK(!f->g->listing);
    go(f, VIEW_DEFAULT);
    if (!f->g->listing) // the default is one of the two nearest
        go(f, VIEW_CASE2);
    RE_CHECK(f->g->listing);
    f->g->graph.cap = 0;
    f->g->listing = false;
    re_gview_drop(&f->g->graph);
}

// Eighty columns hold every page name, and a tiny terminal still draws something.
static void test_sizes(fix_t *f) {
    go(f, VIEW_START);
    size_to(f, 24, 80);
    RE_CHECK_EQ_U(f->g->tabs_drawn, RE_PG_COUNT);
    SHOWS(f, "3 blocks, 3 edges");
    key(f, 'j'); // the third block is below the pane until it is scrolled to
    key(f, 'j');
    click(f, "sub_140001040");
    RE_CHECK_EQ_HEX(func_va(f), VIEW_HELPER);
    key(f, RE_KEY_ESCAPE);
    size_to(f, 14, 50);
    key(f, '8');
    // The page that is open is always one of the names on the row.
    RE_CHECK(f->g->tab_first + f->g->tabs_drawn > RE_PG_STRINGS);
    for (uint16_t n = 1; n < 30; n++) {
        size_to(f, n, (uint16_t)(n * 3u));
        for (uint32_t k = '1'; k <= '8'; k++)
            key(f, k);
        click_at(f, (uint16_t)(n / 2u), n);
    }
    size_to(f, 44, 140);
}

// Without the deep pass there are no references. Saying there are none would be a claim.
static void test_entry_tier(fix_t *f) {
    fix_t e;
    (void)f;
    RE_CHECK(open_view(&e, RE_PASS_SYMBOLS));
    go(&e, VIEW_START);
    key(&e, '8');
    SHOWS(&e, "not known yet");
    key(&e, '1');
    click(&e, "Sleep");
    SHOWS(&e, "not known yet");
    key(&e, '1');
    go(&e, VIEW_PICK);
    SHOWS(&e, "; targets not known yet");
    close_view(&e);
}

// The analysis is replaced under the view while it is looked at. The place is an address,
// so it is found again although the function it is in has moved in the table.
static void test_swap(fix_t *f) {
    fix_t e;
    (void)f;
    RE_CHECK(open_view(&e, RE_PASS_SYMBOLS));
    go(&e, VIEW_START);
    click(&e, "sub_140001040");
    go(&e, VIEW_CASE2);
    re_loc_t was = re_nav_leave(e.g);
    re_analysis_close(e.g->an);
    re_arena_free(e.g->fana);
    re_arena_init(e.g->fana, 1u << 20);
    RE_CHECK(re_analysis_open(e.g->an, e.g->fana, kBin));
    RE_CHECK(re_analysis_ensure(e.g->an, RE_PASS_STRINGS));
    // A function in front of the others, so an index from before would be off by one.
    re_func_t extra = *re_func_at(&e.g->an->scan, 0);
    extra.va = VIEW_BASE + 0x800u;
    extra.size = 1;
    extra.name = re_str("early");
    RE_CHECK(RE_VEC_PUSH(&e.g->an->scan.funcs, e.g->fana, extra));
    re_func_t *all = RE_VEC_PTR(&e.g->an->scan.funcs, re_func_t, 0);
    size_t n = RE_VEC_LEN(&e.g->an->scan.funcs);
    for (size_t i = n - 1u; i > 0; i--)
        all[i] = all[i - 1u];
    all[0] = extra;
    re_nav_land(e.g, &was);
    paint(&e);
    RE_CHECK_EQ_HEX(func_va(&e), VIEW_PICK);
    RE_CHECK_EQ_HEX(re_nav_cursor_at(e.g), VIEW_CASE2);
    // Nothing led to that block before, so it was read in the listing. Only the new
    // analysis has the switch, and with it the block.
    RE_CHECK(e.g->listing);
    key(&e, ' ');
    SHOWS(&e, "; switch entry 2, 3");
    RE_CHECK_EQ_HEX(re_nav_cursor_at(e.g), VIEW_CASE2);
    key(&e, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(&e), VIEW_HELPER);
    key(&e, RE_KEY_ESCAPE);
    RE_CHECK_EQ_HEX(func_va(&e), VIEW_START);
    close_view(&e);
}

// The class page, on the other fixture because that one has run-time type information.
static void test_classes(fix_t *f) {
    static uint8_t img[IMG_BYTES];
    fix_t e;
    build_pe(img);
    key(f, '4');
    SHOWS(f, "no class tables");
    RE_CHECK(write_file(kClasses, img, sizeof(img)));
    RE_CHECK(open_view_of(&e, kClasses, RE_PASS_STRINGS));
    key(&e, '4');
    SHOWS(&e, "Probe");
    uint64_t was = func_va(&e);
    uint16_t r = 0, c = 0;
    RE_CHECK(seek(&e, "Probe", &r, &c));
    // Its second entry is the function six bytes into the code.
    for (size_t i = 0; i < e.g->links.n; i++) {
        re_hit_t h = e.g->links.at[i];
        if (h.kind == (uint8_t)RE_HIT_LINK && h.va == IMAGE_BASE + TEXT_RVA + 6u) {
            click_at(&e, h.row, h.col);
            break;
        }
    }
    RE_CHECK_EQ_HEX(re_nav_cursor_at(e.g), IMAGE_BASE + TEXT_RVA + 6u);
    RE_CHECK_EQ_U(e.g->tab, RE_PG_GRAPH);
    key(&e, RE_KEY_ESCAPE);
    RE_CHECK_EQ_U(e.g->tab, RE_PG_TYPES);
    RE_CHECK_EQ_HEX(func_va(&e), was);
    close_view(&e);
    remove(kClasses);
}

static void test_addresses(fix_t *f) {
    const re_analysis_t *an = f->g->an;
    const re_nameidx_t *x = &f->g->pages.names;
    const re_func_t *start = re_func_at(&an->scan, (size_t)re_target_func(&an->scan, VIEW_START));
    char name[RE_TARGET_NAME];
    uint64_t va = 0;
    RE_CHECK_EQ_U(re_target_of(an, VIEW_START).kind, RE_TGT_FUNC);
    RE_CHECK_EQ_U(re_target_of(an, VIEW_LOOP).kind, RE_TGT_CODE);
    RE_CHECK_EQ_U(re_target_of(an, VIEW_SLOT).kind, RE_TGT_IMPORT);
    RE_CHECK_EQ_U(re_target_of(an, VIEW_TEXT_VA).kind, RE_TGT_DATA);
    RE_CHECK_EQ_U(re_target_of(an, VIEW_BASE + 0x9000u).kind, RE_TGT_NONE);
    RE_CHECK_EQ_U(re_target_of(an, 0).kind, RE_TGT_NONE);
    RE_CHECK_EQ_U(re_target_of(an, UINT64_MAX).kind, RE_TGT_NONE);
    re_target_name(an, VIEW_HELPER, name);
    RE_CHECK_EQ_STR(name, "sub_140001040");
    re_target_name(an, VIEW_LOOP, name);
    RE_CHECK_EQ_STR(name, "loc_140001006");
    re_target_name(an, VIEW_POINTERS, name);
    RE_CHECK_EQ_STR(name, "unk_140002180");
    RE_CHECK(re_nameidx_find(x, an, start, "sub_140001040", 13, &va));
    RE_CHECK_EQ_HEX(va, VIEW_HELPER);
    RE_CHECK(re_nameidx_find(x, an, start, "__imp_Sleep", 11, &va));
    RE_CHECK_EQ_HEX(va, VIEW_SLOT);
    // A name made from an address that is not in the file leads nowhere.
    RE_CHECK(!re_nameidx_find(x, an, start, "sub_150000000", 13, &va));
    RE_CHECK(!re_nameidx_find(x, an, start, "sub_14000104", 12, &va) || va != VIEW_HELPER);
    RE_CHECK(!re_nameidx_find(x, an, start, "Slee", 4, &va));
    RE_CHECK(!re_nameidx_find(x, an, start, "sub_", 4, &va));
    RE_CHECK(!re_target_parse(x, an, "", &va));
    RE_CHECK(!re_target_parse(x, an, "0x", &va));
    RE_CHECK(!re_target_parse(x, an, "14000100000000000000", &va));
}

// Not part of the suite: draws every function of a real file as a graph and names the ones
// that cost the most, which is how the layout is kept honest about large functions.
static int walk_file(const char *path) {
    fix_t f;
    double worst = 0, all = 0;
    size_t n = 0, over = 0, none = 0;
    if (!open_view_of(&f, path, RE_PASS_STRINGS))
        return 3;
    for (size_t i = 0; i < f.g->list.n; i++) {
        clock_t t = clock();
        re_nav_open_func(f.g, i);
        f.g->tab = RE_PG_GRAPH;
        paint(&f);
        double ms = (double)(clock() - t) * 1000.0 / CLOCKS_PER_SEC;
        const re_gdraw_t *d = &f.g->graph.d;
        all += ms;
        n++;
        none += !f.g->graph.has;
        if (!f.g->graph.has)
            printf("%llx has no graph: %s\n", (unsigned long long)func_va(&f), f.g->graph.why);
        else if (d->fg.truncated && ++over < 9)
            printf("%llx is over the cap, %zu blocks\n", (unsigned long long)func_va(&f),
                   d->fg.n_all);
        if (ms > worst) {
            worst = ms;
            printf("%llx took %.0f ms: %zu blocks, %zu edges, %d by %d cells\n",
                   (unsigned long long)func_va(&f), ms, d->n, d->lay.n_path, (int)d->lay.w,
                   (int)d->lay.h);
        }
    }
    printf("%zu functions, %.0f ms, %zu over the cap, %zu without a graph\n", n, all, over, none);
    close_view(&f);
    return 0;
}

int main(int argc, char **argv) {
    static void (*const kTests[])(fix_t *) = {
        test_addresses,     test_graph_page, test_follow_and_back,
        test_branch_target, test_edge_click, test_import,
        test_data,          test_exports,    test_strings,
        test_classes,       test_pseudo,     test_listing,
        test_link_keys,     test_goto,       test_find,
        test_controls,      test_pan,        test_cap,
        test_sizes,         test_entry_tier, test_swap};
    fix_t f;
    if (argc > 2 && strcmp(argv[1], "--walk") == 0)
        return walk_file(argv[2]);
    if (!write_bin())
        return 3;
    if (argc > 1) // --emit: leave the file for tests/gui_e2e.py
        return strcmp(argv[1], "--emit") != 0;
    if (open_view(&f, RE_PASS_STRINGS))
        for (size_t i = 0; i < sizeof(kTests) / sizeof(kTests[0]); i++)
            kTests[i](&f);
    else
        RE_FAIL("the fixture did not open");
    close_view(&f);
    remove(kBin);
    return re_test_report("view");
}
