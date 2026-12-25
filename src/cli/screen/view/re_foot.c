// re_foot.c - the bottom row: its buttons, where the cursor is, and the question line.
// Module: cli (C11).
// Owns: drawing the row, the go-to and find questions, and answering them.
// Depends: re_view.h, re_target. An answer that matches nothing moves nothing.
#include "cli/screen/view/re_view.h"

#include "utils/text/re_str.h"

#include <stdio.h>
#include <string.h>

static const struct {
    const char *text;
    re_act_t act;
} kButton[RE_FOOT_BUTTONS] = {{"<back>", RE_ACT_BACK},
                              {"<forward>", RE_ACT_FORWARD},
                              {"<go to>", RE_ACT_GOTO},
                              {"<references>", RE_ACT_XREFS}};

static const char *ask_label(uint8_t kind) {
    if (kind == (uint8_t)RE_ASK_GOTO)
        return "go to address or name: ";
    return kind == (uint8_t)RE_ASK_FUNC ? "find function: " : "find on page: ";
}

static void draw_question(const gui_t *g, re_screen_t *s, uint16_t y) {
    uint16_t last = (uint16_t)(s->cols - 1u);
    re_screen_fill(s, y, 1, (uint16_t)(last - 1u), 1, " ", (uint8_t)RE_ST_NONE,
                   RE_SCREEN_ZONE_NONE);
    uint16_t x = re_screen_put_run(s, y, 2, last, ask_label(g->ask.kind), (uint8_t)RE_ST_HEAD,
                                   RE_SCREEN_ZONE_NONE);
    // A long answer shows its end, which is where the typing is.
    size_t room = last > x + 2u ? (size_t)(last - x - 2u) : 0u;
    size_t skip = g->ask.n > room ? g->ask.n - room : 0u;
    x = re_screen_put_run(s, y, x, last, g->ask.text + skip, (uint8_t)RE_ST_NONE,
                          RE_SCREEN_ZONE_NONE);
    re_screen_put(s, y, x, "_", (uint8_t)RE_ST_ACCENT, RE_SCREEN_ZONE_NONE);
}

// Where the cursor is and what Enter would do there. A brief one is only the first half.
static void status_text(gui_t *g, char *out, size_t cap, bool brief) {
    uint64_t at = re_nav_cursor_at(g);
    const re_lspan_t *sp = re_nav_cursor_link(g);
    char name[RE_TARGET_NAME] = "";
    char where[40] = "";
    const re_pos_t *p = &g->pages.pos[g->tab];
    if (at)
        snprintf(where, sizeof(where), "%llX", (unsigned long long)at);
    else if (!re_view_is_graph(g))
        snprintf(where, sizeof(where), "line %zu", p->cur + 1u);
    if (brief || !sp || g->pane != (uint8_t)RE_PANE_PAGE) {
        snprintf(out, cap, " %s ", where);
        return;
    }
    if (sp->kind == (uint8_t)RE_LK_LINE)
        snprintf(name, sizeof(name), "line %llu", (unsigned long long)sp->va + 1u);
    else
        re_target_name(g->an, sp->va, name);
    snprintf(out, cap, " %s  Enter: %s%s ", where,
             sp->kind == (uint8_t)RE_LK_XREFS ? "references to " : "", name);
}

void re_view_foot(gui_t *g, re_screen_t *s) {
    uint16_t y = (uint16_t)(s->rows - 1u), x = 2, last = (uint16_t)(s->cols - 1u);
    char text[RE_TARGET_NAME + 80u];
    for (size_t i = 0; i < RE_FOOT_BUTTONS; i++)
        g->foot_zone[i] = RE_SCREEN_ZONE_NONE;
    if (!g->loaded || !g->split)
        return;
    if (g->ask.kind) {
        draw_question(g, s, y);
        return;
    }
    for (size_t i = 0; i < RE_FOOT_BUTTONS; i++) {
        bool dead = (kButton[i].act == RE_ACT_BACK && !g->hist.n_back) ||
                    (kButton[i].act == RE_ACT_FORWARD && !g->hist.n_fwd);
        g->foot_zone[i] = re_screen_zone(s);
        x = re_screen_put_run(s, y, x, last, kButton[i].text,
                              (uint8_t)(dead ? RE_ST_LABEL : RE_ST_NONE), g->foot_zone[i]);
        x++;
    }
    status_text(g, text, sizeof(text), false);
    if (x + re_str(text).n + 1u >= last)
        status_text(g, text, sizeof(text), true);
    size_t n = re_str(text).n;
    if (n > 2u && x + n + 1u < last)
        re_screen_put_run(s, y, (uint16_t)(last - 1u - n), last, text, (uint8_t)RE_ST_ACCENT,
                          RE_SCREEN_ZONE_NONE);
}

static void on_foot(void *user) {
    page_arg_t *a = user;
    re_nav_act(a->g, kButton[a->index].act);
}

void re_view_foot_bind(gui_t *g) {
    for (size_t i = 0; i < RE_FOOT_BUTTONS; i++) {
        g->foot_arg[i].g = g;
        g->foot_arg[i].index = i;
        re_ui_bind(&g->ui, g->foot_zone[i], on_foot, NULL, &g->foot_arg[i]);
    }
}

void re_view_ask(gui_t *g, uint8_t kind) {
    g->ask.kind = kind;
    g->ask.n = 0;
    g->ask.text[0] = '\0';
}

// Whether hay has want in it, letter case aside.
static bool holds(re_str_t hay, re_str_t want) {
    for (size_t i = 0; i + want.n <= hay.n; i++) {
        size_t k = 0;
        while (k < want.n && re_char_lower(hay.p[i + k]) == re_char_lower(want.p[k]))
            k++;
        if (k == want.n)
            return true;
    }
    return false;
}

static bool find_func(gui_t *g, re_str_t want) {
    size_t n = g->list.n;
    for (size_t i = 1; i <= n; i++) {
        size_t at = (g->sel + i) % n;
        const re_func_t *f = re_func_at(&g->an->scan, at);
        char name[24];
        int k = snprintf(name, sizeof(name), "sub_%llX", (unsigned long long)f->va);
        if (!holds(f->name.n ? f->name : re_strn(name, (size_t)k), want))
            continue;
        g->pane = (uint8_t)RE_PANE_LIST;
        re_nav_open_func(g, at);
        return true;
    }
    return false;
}

static bool find_line(gui_t *g, re_str_t want) {
    const re_func_t *f = re_nav_func(g);
    // The graph has no lines to go through in order. Its listing has the same text.
    size_t n = re_pages_total(&g->pages, g->tab, f), from = g->pages.pos[g->tab].cur;
    if (re_view_is_graph(g) && !re_pages_row_of(&g->pages, f, re_gview_at(&g->graph), &from))
        from = 0;
    for (size_t i = 1; i <= n; i++) {
        size_t at = (from + i) % n;
        re_rb_t rb;
        re_rb_init(&rb, &g->scratch);
        re_rline_t l = re_pages_line(&g->pages, g->tab, at, &rb, f);
        if (!holds(re_strn(l.text, l.n), want))
            continue;
        g->pane = (uint8_t)RE_PANE_PAGE;
        if (re_view_is_graph(g) && re_gview_goto(&g->graph, l.va))
            return true;
        g->listing = g->listing || g->tab == RE_PG_GRAPH;
        g->pages.pos[g->tab].cur = at;
        g->pages.pos[g->tab].ord = 0;
        return true;
    }
    return false;
}

static void answer(gui_t *g) {
    uint8_t kind = g->ask.kind;
    uint64_t va = 0;
    char msg[96];
    const char *text = g->ask.n ? g->ask.text : g->ask.last;
    re_str_t want = re_str_trim(re_str(text));
    bool ok;
    g->ask.kind = (uint8_t)RE_ASK_NONE;
    if (!want.n)
        return;
    if (kind == (uint8_t)RE_ASK_GOTO)
        ok = re_target_parse(&g->pages.names, g->an, text, &va) && re_nav_to(g, va);
    else
        ok = kind == (uint8_t)RE_ASK_FUNC ? find_func(g, want) : find_line(g, want);
    if (!ok) {
        snprintf(msg, sizeof(msg), "%s: %.60s",
                 kind == (uint8_t)RE_ASK_GOTO ? "no such address or name" : "not found", text);
        re_console_push(&g->console, msg);
    }
    if (kind != (uint8_t)RE_ASK_GOTO && g->ask.n)
        memcpy(g->ask.last, g->ask.text, sizeof(g->ask.last));
}

bool re_view_ask_key(gui_t *g, const re_ev_t *ev) {
    if (!g->ask.kind)
        return false;
    if (ev->key == RE_KEY_ESCAPE)
        g->ask.kind = (uint8_t)RE_ASK_NONE;
    else if (ev->key == RE_KEY_ENTER)
        answer(g);
    else if (ev->key == RE_KEY_BACKSPACE && g->ask.n)
        g->ask.text[--g->ask.n] = '\0';
    else if (ev->key >= 0x20u && ev->key < 0x7fu && !ev->alt &&
             g->ask.n + 1u < sizeof(g->ask.text)) {
        g->ask.text[g->ask.n++] = (char)ev->key;
        g->ask.text[g->ask.n] = '\0';
    }
    return true;
}
