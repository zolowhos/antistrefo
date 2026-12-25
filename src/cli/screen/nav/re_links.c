// re_links.c - the clickable rectangles of one frame.
// Module: cli (C11).
// Owns: re_links.h.
// Depends: re_links.h. No screen and no analysis.
#include "cli/screen/nav/re_links.h"

void re_links_clear(re_links_t *t) {
    t->n = 0;
    t->full = false;
}

bool re_links_add(re_links_t *t, const re_hit_t *h) {
    if (!h->w || !h->h)
        return false;
    if (t->n == RE_LINKS_MAX) {
        t->full = true;
        return false;
    }
    t->at[t->n++] = *h;
    return true;
}

const re_hit_t *re_links_at(const re_links_t *t, uint16_t row, uint16_t col) {
    for (size_t i = t->n; i > 0; i--) {
        const re_hit_t *h = &t->at[i - 1];
        if (row >= h->row && row - h->row < h->h && col >= h->col && col - h->col < h->w)
            return h;
    }
    return NULL;
}

bool re_hit_same(const re_hit_t *a, const re_hit_t *b) {
    return a && b && a->kind == b->kind && a->link == b->link && a->va == b->va &&
           a->box == b->box && a->line == b->line && a->ord == b->ord;
}
