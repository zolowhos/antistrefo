// re_gchan.c - which edges share a line, and the channel each long edge runs in.
// Module: cli (C11).
// Owns: net numbering, the free channel search, and merging runs of one net.
// Depends: re_glayout_priv.h. A channel is free when no box centre stands in it.
#include "cli/screen/graph/re_glayout_priv.h"

// Two edges are one net when a reader who follows either ends up right: the same target
// by the same kind of transfer in the same direction, or the forward cases of one switch.
static bool same_net(const gl_t *g, uint32_t i, uint32_t j) {
    const re_gl_link_t *a = &g->link[i], *b = &g->link[j];
    if (a->kind != b->kind || g->back[i] != g->back[j])
        return false;
    if (a->kind == (uint8_t)RE_GL_CASE && !g->back[i])
        return a->from == b->from;
    return a->to == b->to;
}

// Links bucketed by the box a net is named after, so each is compared with few others.
static bool name_nets(gl_t *g) {
    uint32_t *head = (uint32_t *)re_arena_alloc(g->a, (g->n + 1) * sizeof(uint32_t));
    uint32_t *next = (uint32_t *)re_arena_alloc(g->a, (g->m + 1) * sizeof(uint32_t));
    g->net = (uint32_t *)re_arena_alloc(g->a, (g->m + 1) * sizeof(uint32_t));
    if (!head || !next || !g->net)
        return false;
    for (size_t b = 0; b < g->n; b++)
        head[b] = GL_NONE;
    for (uint32_t i = 0; i < g->m; i++) {
        const re_gl_link_t *l = &g->link[i];
        uint32_t key = l->kind == (uint8_t)RE_GL_CASE && !g->back[i] ? l->from : l->to;
        g->net[i] = i;
        for (uint32_t j = head[key]; j != GL_NONE; j = next[j])
            if (same_net(g, i, j)) {
                g->net[i] = g->net[j];
                break;
            }
        next[i] = head[key];
        head[key] = i;
    }
    return true;
}

// blocked[c * n_row + r] is the first layer at or below r with a box centred in channel c.
static uint32_t *block_map(const gl_t *g) {
    size_t nc = (size_t)g->n_col + 1u;
    uint32_t *map = (uint32_t *)re_arena_alloc(g->a, nc * (g->n_row + 1u) * sizeof(uint32_t));
    if (!map)
        return NULL;
    for (size_t i = 0; i < nc * (g->n_row + 1u); i++)
        map[i] = GL_NONE;
    for (size_t b = 0; b < g->n; b++)
        map[((size_t)g->col[b] + 1u) * (g->n_row + 1u) + g->row[b]] = g->row[b];
    for (size_t c = 0; c < nc; c++)
        for (uint32_t r = g->n_row; r > 0; r--) {
            uint32_t *at = &map[c * (g->n_row + 1u) + r - 1u];
            if (*at == GL_NONE)
                *at = at[1];
        }
    return map;
}

static bool is_free(const gl_t *g, const uint32_t *map, uint32_t c, uint32_t r0, uint32_t r1) {
    uint32_t hit = map[(size_t)c * (g->n_row + 1u) + r0];
    return hit == GL_NONE || hit > r1;
}

// The free channel that makes the edge shortest. Between the two boxes every channel costs
// the same, so the one nearest the target wins and edges into one box gather. Outside, the
// search widens a channel at a time; the outermost two never hold a box, so it ends.
static uint32_t find_channel(const gl_t *g, const uint32_t *map, const gl_mid_t *s, uint32_t cu,
                             uint32_t cv) {
    uint32_t lo = cu < cv ? cu : cv, hi = cu < cv ? cv : cu;
    for (uint32_t d = 0; d <= hi - lo; d++) {
        uint32_t c = cv == lo ? lo + d : hi - d;
        if (is_free(g, map, c, s->r0, s->r1))
            return c;
    }
    for (uint32_t d = 1; d <= g->n_col + 1u; d++) {
        if (d <= lo && is_free(g, map, lo - d, s->r0, s->r1))
            return lo - d;
        if (hi + d <= g->n_col && is_free(g, map, hi + d, s->r0, s->r1))
            return hi + d;
    }
    return 0;
}

// The order of lines in one channel. A line whose ends both turn right is the left side of
// a bracket, and the longest bracket has to be the outermost one or they cross.
static int32_t rank_of(const gl_mid_t *s, uint32_t cu, uint32_t cv) {
    int32_t span = (int32_t)(s->r1 - s->r0) + 1;
    int32_t side = (cu > s->chan) - (cu < s->chan) + (cv > s->chan) - (cv < s->chan);
    if (!side)
        return 0;
    return side > 0 ? -1000000 - span : 1000000 + span;
}

// Runs of one net in one channel that touch are one run.
static uint32_t add_mid(gl_t *g, const gl_mid_t *s) {
    for (uint32_t i = 0; i < g->n_mid; i++) {
        gl_mid_t *have = &g->mid[i];
        if (have->net != s->net || have->chan != s->chan)
            continue;
        if (s->r0 > have->r1 + 1u || have->r0 > s->r1 + 1u)
            continue;
        have->r0 = s->r0 < have->r0 ? s->r0 : have->r0;
        have->r1 = s->r1 > have->r1 ? s->r1 : have->r1;
        return i;
    }
    g->mid[g->n_mid] = *s;
    return (uint32_t)g->n_mid++;
}

bool gl_channels(gl_t *g) {
    uint32_t *map = block_map(g);
    g->mid = (gl_mid_t *)re_arena_calloc(g->a, g->m + 1, sizeof(gl_mid_t));
    g->mid_of = (uint32_t *)re_arena_alloc(g->a, (g->m + 1) * sizeof(uint32_t));
    if (!map || !g->mid || !g->mid_of || !name_nets(g))
        return false;
    for (uint32_t i = 0; i < g->m; i++) {
        const re_gl_link_t *l = &g->link[i];
        uint32_t ru = g->row[l->from], rv = g->row[l->to];
        uint32_t cu = g->col[l->from] + 1u, cv = g->col[l->to] + 1u;
        gl_mid_t s = {0};
        g->mid_of[i] = GL_NONE;
        if (!g->back[i] && rv == ru + 1u)
            continue;
        s.net = g->net[i];
        s.r0 = g->back[i] ? rv : ru + 1u;
        s.r1 = g->back[i] ? ru : rv - 1u;
        s.chan = find_channel(g, map, &s, cu, cv);
        s.rank = rank_of(&s, cu, cv);
        g->mid_of[i] = add_mid(g, &s);
    }
    return true;
}
