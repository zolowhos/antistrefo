// re_gui.c - the interactive view over an analysed file.
// Module: cli (C11).
// Owns: the loop, and opening a file.
// Depends: re_gui.h, view/ for what a pane shows and does, term, draw, mcp live.
#include "cli/screen/re_gui.h"

#include "features/analysis/re_analyze.h"
#include "utils/mem/re_buf.h"
#include "utils/tui/re_console.h"
#include "utils/tui/re_screen.h"
#include "cli/screen/bg/re_gui_priv.h"
#include "cli/screen/re_draw.h"
#include "cli/screen/re_input.h"
#include "cli/screen/re_term.h"
#include "cli/screen/view/re_nav.h"
#include "cli/screen/view/re_view.h"
#include "mcp/re_mcp_live.h"
#include "mcp/re_mcp_side.h"

#include <stdio.h>
#include <string.h>

static bool load_file(gui_t *g, const char *path) {
    size_t n = 0;
    re_gui_load_stop(g);
    re_gui_stop_deep(g);
    (void)re_nav_leave(g);
    if (g->fana_ready) {
        re_analysis_close(g->an);
        g->fana_ready = false;
    }
    re_arena_free(g->fana);
    re_arena_init(g->fana, 1u << 23);
    re_arena_init(g->deep_arena, 1u << 23);
    if (!re_analysis_open(g->an, g->fana, path)) {
        g->loaded = false;
        re_console_push(&g->console, "that file could not be opened");
        re_mcp_live_clear_file();
        return false;
    }
    g->fana_ready = true;
    while (path[n] && n + 1u < sizeof(g->path)) {
        g->path[n] = path[n];
        n++;
    }
    g->path[n] = '\0';
    g->loaded = true;
    re_nav_open(g);
    re_mcp_live_note_load(&g->console, path, g->an, g->sel);
    re_gui_load_begin(g);
    g->want_analyze = true;
    return true;
}

static void blit(gui_t *g, re_screen_t *frame) {
    if (g->repaint || !g->draw.valid)
        re_draw_full(&g->draw, frame);
    else
        re_draw_frame(&g->draw, frame);
    g->repaint = false;
    if (g->draw.out.len) {
        re_draw_home(&g->draw, 0, 0);
        re_term_write(&g->term, g->draw.out.p, g->draw.out.len);
    }
}

// The next event. A run of moves becomes its last one, or a fast pointer would queue a
// repaint for every cell it crossed.
static bool next_event(gui_t *g, re_ev_t *ev, unsigned ms) {
    if (g->have_next) {
        g->have_next = false;
        *ev = g->next;
        return true;
    }
    if (!re_term_wait(&g->term, ev, ms))
        return false;
    while (re_input_is_move(ev) && re_term_wait(&g->term, &g->next, 0)) {
        if (!re_input_is_move(&g->next) || g->next.button != ev->button) {
            g->have_next = true;
            break;
        }
        *ev = g->next;
    }
    return true;
}

static bool resized(gui_t *g, re_arena_t *a, re_screen_t *frame) {
    uint16_t nr = 0, nc = 0;
    re_term_size(&nr, &nc);
    if (nr == frame->rows && nc == frame->cols)
        return true;
    return re_draw_resize(&g->draw, a, nr, nc) && re_screen_init(frame, a, &g->draw.out, nr, nc);
}

static bool turn_input(gui_t *g, re_arena_t *a, re_screen_t *frame) {
    re_ev_t ev;
    if (!next_event(g, &ev, g->loading ? 50u : 250u) || ev.kind == RE_EV_RESIZE)
        return resized(g, a, frame);
    if (g->loading) {
        if (ev.kind == RE_EV_KEY && (ev.key == 'q' || ev.key == 'Q' || ev.key == RE_KEY_ESCAPE))
            g->quit = true;
        return !g->quit;
    }
    if (ev.kind == RE_EV_MOUSE)
        re_view_pointer(g, frame, &ev);
    else if (ev.kind == RE_EV_KEY)
        re_view_key(g, &ev);
    return !g->quit;
}

static bool turn(gui_t *g, re_arena_t *a, re_screen_t *frame) {
    if (g->want_analyze) {
        g->want_analyze = false;
        if (!g->loading)
            re_gui_load_begin(g);
        re_gui_analyze_start(g);
        g->repaint = true;
    }
    (void)re_gui_analyze_pump(g);
    re_gui_pump_deep(g);
    if (g->loaded && !g->loading && !g->analyze_running)
        re_mcp_live_note_sel(g->an, g->sel, true);
    if (g->loading) {
        re_gui_load_paint(frame, g);
        re_gui_load_advance(g);
        g->repaint = true;
    } else {
        re_view_frame(g, frame);
    }
    blit(g, frame);
    return turn_input(g, a, frame);
}

bool re_gui_wants_file(const char *arg) {
    if (!arg || !*arg)
        return false;
    re_arena_t a;
    re_arena_init(&a, 0);
    re_file_t f;
    bool ok = re_file_open(arg, &a, &f) == RE_OK;
    re_arena_free(&a);
    return ok;
}

static void run_view(gui_t *g, re_arena_t *a) {
    uint16_t rows = 24, cols = 80;
    re_screen_t frame;
    re_term_size(&rows, &cols);
    re_focus_init(&g->focus);
    if (!re_draw_init(&g->draw, a, rows, cols) ||
        !re_screen_init(&frame, a, &g->draw.out, rows, cols))
        return;
    while (turn(g, a, &frame)) {
        char typed[512];
        if (!g->want_load)
            continue;
        g->want_load = false;
        if (re_term_pick_file(typed, sizeof(typed)))
            load_file(g, typed);
        g->draw.valid = false;
    }
}

int re_cmd_gui(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    char ep[RE_MCP_LIVE_EP];
    re_arena_t arena;
    re_arena_init(&arena, 1u << 23);
    // Too big for a stack: the link table of a frame alone is over 100 KB.
    gui_t *g = (gui_t *)re_arena_calloc(&arena, 1, sizeof(*g));
    (void)argc;
    (void)argv;
    if (!g)
        return 2;
    re_gui_slots(g);
    re_ui_init(&g->ui);
    re_console_init(&g->console);
    g->menu.open = -1;
    g->syntax = true;
    // There is no context when the program is opened by itself or a file is dropped on it.
    g->color = !ctx || !ctx->no_color;
    re_arena_init(&g->scratch, 1u << 18);

    if (!re_term_open(&g->term, true)) {
        fprintf(stderr, "gui needs a terminal on both ends; try the report commands\n");
        re_arena_free(&arena);
        return 2;
    }
    if (re_mcp_side_start(ep, sizeof(ep)))
        re_mcp_live_note_mcp(&g->console, ep, true);
    bool ready = !*path || load_file(g, path);
    run_view(g, &arena);
    re_gui_load_stop(g);
    re_gui_stop_deep(g);
    re_term_close(&g->term);
    re_mcp_side_stop();
    re_mcp_live_clear_file();
    (void)re_nav_leave(g);
    if (g->fana_ready)
        re_analysis_close(g->an);
    re_arena_free(g->fana);
    re_arena_free(&g->scratch);
    re_arena_free(&arena);
    return ready ? 0 : 2;
}
