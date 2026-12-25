// re_glayout.c - runs the layout stages in order.
// Module: cli (C11).
// Owns: re_glayout.h: input checks, and box widths that can hold their ports.
// Depends: re_glayout_priv.h. No terminal, no analysis, no state kept between calls.
#include "cli/screen/graph/re_glayout.h"

#include "cli/screen/graph/re_glayout_priv.h"

#include <string.h>

// A box needs a cell for every line that enters or leaves it, a gap between them and its
// two corners, or lines would have to share one.
static bool sizes(gl_t *g, const re_gl_node_t *node) {
    int32_t *in = (int32_t *)re_arena_calloc(g->a, g->n + 1, sizeof(int32_t));
    int32_t *out = (int32_t *)re_arena_calloc(g->a, g->n + 1, sizeof(int32_t));
    g->w = (int32_t *)re_arena_alloc(g->a, (g->n + 1) * sizeof(int32_t));
    g->h = (int32_t *)re_arena_alloc(g->a, (g->n + 1) * sizeof(int32_t));
    if (!in || !out || !g->w || !g->h)
        return false;
    for (size_t i = 0; i < g->m; i++) {
        in[g->link[i].to]++;
        out[g->link[i].from]++;
    }
    for (size_t b = 0; b < g->n; b++) {
        // Lines of one kind join before they enter, so more than a few never matter.
        int32_t k = in[b] > out[b] ? in[b] : out[b];
        k = 2 * (k > 8 ? 8 : k) + 3;
        g->w[b] = node[b].w > k ? node[b].w : k;
        g->h[b] = node[b].h > 2 ? node[b].h : 2;
    }
    return true;
}

bool re_glayout_build(re_glayout_t *out, re_arena_t *a, const re_gl_node_t *node, size_t n,
                      const re_gl_link_t *link, size_t m, uint32_t entry) {
    gl_t g;
    memset(out, 0, sizeof(*out));
    memset(&g, 0, sizeof(g));
    if (!n || !node || entry >= n || (m && !link))
        return false;
    for (size_t i = 0; i < m; i++)
        if (link[i].from >= n || link[i].to >= n)
            return false;
    g.a = a;
    g.link = link;
    g.n = n;
    g.m = m;
    return sizes(&g, node) && gl_layers(&g, entry) && gl_channels(&g) && gl_place(&g) &&
           gl_route(&g, out);
}
