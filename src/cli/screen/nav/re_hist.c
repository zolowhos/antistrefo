// re_hist.c - the back and forward stacks.
// Module: cli (C11).
// Owns: re_hist.h.
// Depends: re_hist.h. Fixed storage, so a push cannot fail.
#include "cli/screen/nav/re_hist.h"

void re_hist_clear(re_hist_t *h) {
    h->n_back = 0;
    h->n_fwd = 0;
}

static bool same_place(const re_loc_t *a, const re_loc_t *b) {
    return a->func == b->func && a->at == b->at && a->page == b->page && a->tab == b->tab &&
           a->line == b->line && a->listing == b->listing;
}

static void push(re_loc_t *stack, size_t *n, const re_loc_t *l) {
    if (*n == RE_HIST_MAX) {
        for (size_t i = 1; i < *n; i++)
            stack[i - 1] = stack[i];
        --*n;
    }
    stack[(*n)++] = *l;
}

void re_hist_push(re_hist_t *h, const re_loc_t *from) {
    h->n_fwd = 0;
    if (h->n_back && same_place(&h->back[h->n_back - 1], from))
        return;
    push(h->back, &h->n_back, from);
}

bool re_hist_back(re_hist_t *h, const re_loc_t *now, re_loc_t *to) {
    if (!h->n_back)
        return false;
    *to = h->back[--h->n_back];
    push(h->fwd, &h->n_fwd, now);
    return true;
}

bool re_hist_forward(re_hist_t *h, const re_loc_t *now, re_loc_t *to) {
    if (!h->n_fwd)
        return false;
    *to = h->fwd[--h->n_fwd];
    push(h->back, &h->n_back, now);
    return true;
}
