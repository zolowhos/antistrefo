// re_rpaint.c - puts a line's text, colours and links on the grid.
// Module: cli (C11).
// Owns: re_rpaint.h.
// Depends: re_rpaint.h, re_syntax. Writes cells and link entries and nothing else.
#include "cli/screen/nav/re_rpaint.h"

#include "utils/tui/re_syntax.h"

static void put_cols(re_screen_t *s, const re_rline_t *l, const re_rpaint_t *o, size_t from,
                     size_t n, uint8_t style) {
    for (size_t i = from; i < from + n && i < l->n; i++) {
        int32_t x = o->x + (int32_t)i;
        char g[2] = {l->text[i], '\0'};
        if (x >= o->lo && x < o->hi)
            re_screen_put(s, o->row, (uint16_t)x, g, style, RE_SCREEN_ZONE_NONE);
    }
}

static void add_link(re_links_t *links, const re_lspan_t *sp, const re_rpaint_t *o, uint32_t ord) {
    int32_t a = o->x + (int32_t)sp->col, b = a + (int32_t)sp->n;
    re_hit_t h = {0};
    a = a < o->lo ? o->lo : a;
    b = b > o->hi ? o->hi : b;
    if (a >= b)
        return;
    h.va = sp->va;
    h.box = o->box;
    h.line = o->line;
    h.ord = ord;
    h.row = o->row;
    h.col = (uint16_t)a;
    h.w = (uint16_t)(b - a);
    h.h = 1;
    h.kind = (uint8_t)RE_HIT_LINK;
    h.link = sp->kind;
    re_links_add(links, &h);
}

void re_rpaint_line(re_screen_t *s, re_links_t *links, const re_rline_t *l, const re_rpaint_t *o) {
    uint32_t ord = 0;
    if (o->syntax && o->hi > o->lo) {
        size_t skip = o->x < o->lo ? (size_t)(o->lo - o->x) : 0;
        if (skip < l->n)
            re_syntax_put(s, o->row, (uint16_t)(o->x < o->lo ? o->lo : o->x), (uint16_t)o->hi,
                          l->text + skip);
    } else {
        put_cols(s, l, o, 0, l->n, l->style);
    }
    for (size_t i = 0; i < l->n_span; i++) {
        const re_lspan_t *sp = &l->span[i];
        bool link = sp->kind != (uint8_t)RE_LK_NONE;
        bool on = link && o->sel == (long)ord;
        put_cols(s, l, o, sp->col, sp->n, on ? (uint8_t)RE_ST_TITLE : sp->style);
        if (link)
            add_link(links, sp, o, ord++);
    }
}

void re_rpaint_hover(re_screen_t *s, const re_links_t *links, uint16_t row, uint16_t col) {
    const re_hit_t *h = re_links_at(links, row, col);
    if (!h || h->kind != (uint8_t)RE_HIT_LINK)
        return;
    for (uint16_t x = h->col; x < h->col + h->w; x++)
        if (re_screen_inside(s, h->row, x))
            s->cell[(size_t)h->row * s->cols + x].style = (uint8_t)RE_ST_HOVER;
}
