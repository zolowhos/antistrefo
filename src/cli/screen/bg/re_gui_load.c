// re_gui_load.c - ASCII binary feed while entry analysis runs off the UI thread.
// Module: cli (C11).
// Owns: the loading overlay and the entry-ensure worker that frees the UI to paint.
// Depends: re_gui_priv.h, re_buf, re_screen, re_thread. Does not delay deep start.
#include "cli/screen/bg/re_gui_priv.h"

#include "features/analysis/re_analyze.h"
#include "utils/mem/re_buf.h"
#include "utils/sys/re_path.h"
#include "utils/tui/re_screen.h"

#include <stdio.h>

enum { kLoadPhaseCut = (RE_DEEP_PHASES + 3u) / 4u }; /* ~25% of deep phases */

static char bit_glyph(re_span_t whole, uint64_t bit) {
    uint8_t b = 0;
    uint64_t byte = bit / 8u;
    unsigned shift;
    if (!re_rd8(whole, byte, &b))
        return '0';
    shift = 7u - (unsigned)(bit % 8u);
    return (b & (uint8_t)(1u << shift)) ? '1' : '0';
}

static uint16_t feed_width(uint16_t cols) {
    if (cols < 8u)
        return 0;
    return (uint16_t)(cols - 4u);
}

static uint16_t center_x(uint16_t cols, uint16_t width) {
    return cols > width ? (uint16_t)((cols - width) / 2u) : 0u;
}

/* GUI blue (left) to white (right). */
enum { kGradBr = 64, kGradBg = 156, kGradBb = 255 };

static void grad_rgb(uint16_t i, uint16_t n, uint8_t *r, uint8_t *g, uint8_t *b) {
    uint32_t t = n > 1u ? ((uint32_t)i * 255u) / (uint32_t)(n - 1u) : 255u;
    *r = (uint8_t)(kGradBr + ((255u - kGradBr) * t) / 255u);
    *g = (uint8_t)(kGradBg + ((255u - kGradBg) * t) / 255u);
    *b = (uint8_t)(kGradBb + ((255u - kGradBb) * t) / 255u);
}

static void put_centered(re_screen_t *s, uint16_t y, const char *text, uint8_t style) {
    uint16_t n = 0;
    while (text[n])
        n++;
    re_screen_put_run(s, y, center_x(s->cols, n), s->cols, text, style, RE_SCREEN_ZONE_NONE);
}

static unsigned load_bar_pct(const gui_t *g) {
    uint8_t ph;
    if (g->analyze_running) {
        unsigned p = g->load_frames * 50u / 40u;
        return p > 50u ? 50u : p;
    }
    ph = re_deep_phase(re_atomic_get(&g->deep_ctrl.progress));
    if (g->deep_running || g->deep_done) {
        if (ph >= kLoadPhaseCut)
            return 100u;
        return 50u + (unsigned)ph * 50u / (unsigned)kLoadPhaseCut;
    }
    return g->load_frames >= 12u ? 100u : (g->load_frames * 100u / 12u);
}

/* Unfilled cells stay light; filled cells invert fg against the gradient wash. */
enum { kFeedFr = 232, kFeedFg = 242, kFeedFb = 255 };

static void put_feed_line(re_screen_t *s, uint16_t y, re_span_t whole, uint64_t bit0,
                          unsigned pct) {
    char line[512];
    uint16_t w = feed_width(s->cols);
    uint16_t n;
    uint16_t x;
    uint16_t filled;
    uint16_t i;
    if (w == 0 || w + 4u >= sizeof(line))
        return;
    line[0] = '[';
    line[1] = ' ';
    for (i = 0; i < w; i++)
        line[2u + i] = bit_glyph(whole, bit0 + i);
    line[2u + w] = ' ';
    line[3u + w] = ']';
    line[4u + w] = '\0';
    n = (uint16_t)(4u + w);
    x = center_x(s->cols, n);
    if (pct > 100u)
        pct = 100u;
    filled = (uint16_t)((uint32_t)n * pct / 100u);
    for (i = 0; i < n; i++) {
        char g[2] = {line[i], '\0'};
        if (i < filled) {
            uint8_t br, bg, bb;
            grad_rgb(i, n, &br, &bg, &bb);
            re_screen_put_rgb_bg(s, y, (uint16_t)(x + i), g, (uint8_t)(255u - br),
                                 (uint8_t)(255u - bg), (uint8_t)(255u - bb), br, bg, bb,
                                 RE_SCREEN_ZONE_NONE);
        } else {
            re_screen_put_rgb(s, y, (uint16_t)(x + i), g, kFeedFr, kFeedFg, kFeedFb,
                              RE_SCREEN_ZONE_NONE);
        }
    }
}

static void analyze_worker(void *arg) {
    gui_t *g = (gui_t *)arg;
    if (g->fana_ready)
        (void)re_analysis_ensure(&g->an, RE_PASS_SYMBOLS);
    re_atomic_set(&g->analyze_done, 1);
}

void re_gui_load_stop(gui_t *g) {
    if (g->analyze_running) {
        re_thread_join(&g->analyze_thread);
        g->analyze_running = false;
    }
    g->loading = false;
    g->load_bit = 0;
    g->load_frames = 0;
}

void re_gui_load_begin(gui_t *g) {
    g->loading = true;
    g->load_bit = 0;
    g->load_frames = 0;
}

void re_gui_analyze_start(gui_t *g) {
    if (g->analyze_running)
        return;
    re_atomic_set(&g->analyze_done, 0);
    g->analyze_running = re_thread_start(&g->analyze_thread, analyze_worker, g);
    if (!g->analyze_running) {
        (void)re_analysis_ensure(&g->an, RE_PASS_SYMBOLS);
        re_atomic_set(&g->analyze_done, 1);
    }
}

bool re_gui_analyze_pump(gui_t *g, re_arena_t *a, re_gui_funcs_t *list) {
    char msg[160];
    if (!g->analyze_running)
        return false;
    if (re_atomic_get(&g->analyze_done) == 0)
        return false;
    re_thread_join(&g->analyze_thread);
    g->analyze_running = false;
    list->n = 0;
    re_gui_funcs_fill(list, a, &g->an);
    snprintf(msg, sizeof(msg), "recovered %zu functions%s", RE_VEC_LEN(&g->an.scan.funcs),
             g->an.scan.truncated ? " (stopped: out of memory)" : "");
    re_console_push(&g->console, msg);
    re_gui_arm_deep(g);
    g->repaint = true;
    return true;
}

void re_gui_load_advance(gui_t *g) {
    re_span_t w = g->an.file.whole;
    uint64_t bits = w.n * 8ull;
    uint64_t qbits = bits / 4ull;
    uint16_t cols = g->draw.prev.cols ? g->draw.prev.cols : 80u;
    uint64_t step = (uint64_t)feed_width(cols) * 8ull;
    uint8_t ph;
    if (!g->loading)
        return;
    if (step < 256u)
        step = 256u;
    g->load_bit += step;
    if (qbits != 0 && g->load_bit > qbits)
        g->load_bit = 0; /* wrap so the feed keeps moving during a long ensure */
    g->load_frames++;
    if (g->analyze_running)
        return;
    ph = re_deep_phase(re_atomic_get(&g->deep_ctrl.progress));
    if (g->deep_running || g->deep_done) {
        if (ph >= kLoadPhaseCut)
            g->loading = false;
        return;
    }
    if (g->load_frames >= 12u)
        g->loading = false;
}

void re_gui_load_paint(re_screen_t *s, const gui_t *g) {
    char head[560];
    const char *name = re_path_basename_ptr(g->path[0] ? g->path : "file");
    uint16_t mid = s->rows > 1u ? (uint16_t)(s->rows / 2u) : 0u;
    uint16_t label_y = mid > 0u ? (uint16_t)(mid - 1u) : 0u;
    re_screen_clear(s);
    s->tui.color = g->color && re_tui_want_color();
    snprintf(head, sizeof(head), "loading %s", name);
    put_centered(s, label_y, head, (uint8_t)RE_ST_HEAD);
    put_feed_line(s, mid, g->an.file.whole, g->load_bit, load_bar_pct(g));
}

void re_gui_load_flush(gui_t *g, re_screen_t *frame) {
    if (!g->loading || !frame)
        return;
    re_gui_load_paint(frame, g);
    re_draw_full(&g->draw, frame);
    if (g->draw.out.len) {
        re_draw_home(&g->draw, 0, 0);
        re_term_write(&g->term, g->draw.out.p, g->draw.out.len);
    }
    re_gui_load_advance(g);
    g->repaint = true;
}
