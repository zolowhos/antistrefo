// re_glayer.c - which layer and which column every box of a flow graph gets.
// Module: cli (C11).
// Owns: back edge removal, longest path layering, and packing subtrees side by side.
// Depends: re_glayout_priv.h. Iterative throughout: a hostile graph is only slow.
#include "cli/screen/graph/re_glayout_priv.h"

typedef struct {
    uint32_t *topo; // boxes, sources before targets once back edges are ignored
    uint32_t n_topo;
    uint32_t *parent;
    int32_t *rel;  // column relative to the parent's
    int32_t **lo;  // per box: left edge of its subtree by depth, relative to itself
    int32_t **hi;  // the same for the right edge, one past the last column
    uint32_t *dep; // depth of the subtree
} tree_t;

static bool link_table(gl_t *g) {
    g->out_at = (uint32_t *)re_arena_calloc(g->a, g->n + 2, sizeof(uint32_t));
    g->out = (uint32_t *)re_arena_calloc(g->a, g->m + 1, sizeof(uint32_t));
    if (!g->out_at || !g->out)
        return false;
    for (size_t i = 0; i < g->m; i++)
        g->out_at[g->link[i].from + 2]++;
    for (size_t b = 2; b < g->n + 2; b++)
        g->out_at[b] += g->out_at[b - 1];
    for (size_t i = 0; i < g->m; i++)
        g->out[g->out_at[g->link[i].from + 1]++] = (uint32_t)i;
    return true;
}

// Depth first from root. A link to a box still on the stack closes a loop. Boxes are
// written to topo from its far end as they finish, which leaves it in topological order.
static void walk_from(gl_t *g, tree_t *t, uint32_t root, uint8_t *state, uint32_t *stack,
                      uint32_t *next, uint32_t *tail) {
    size_t sp = 0;
    stack[sp++] = root;
    state[root] = 1;
    while (sp) {
        uint32_t b = stack[sp - 1];
        uint32_t at = g->out_at[b] + next[b];
        if (at >= g->out_at[b + 1]) {
            state[b] = 2;
            t->topo[--*tail] = b;
            sp--;
            continue;
        }
        next[b]++;
        uint32_t to = g->link[g->out[at]].to;
        if (state[to] == 1) {
            g->back[g->out[at]] = 1;
        } else if (!state[to]) {
            state[to] = 1;
            stack[sp++] = to;
        }
    }
}

static bool cut_loops(gl_t *g, tree_t *t, uint32_t entry) {
    uint8_t *state = (uint8_t *)re_arena_calloc(g->a, g->n + 1, 1);
    uint32_t *stack = (uint32_t *)re_arena_alloc(g->a, (g->n + 1) * sizeof(uint32_t));
    uint32_t *next = (uint32_t *)re_arena_calloc(g->a, g->n + 1, sizeof(uint32_t));
    uint32_t tail = (uint32_t)g->n;
    if (!state || !stack || !next)
        return false;
    walk_from(g, t, entry, state, stack, next, &tail);
    // Boxes the entry does not reach, if the caller has any, still have to land somewhere.
    for (uint32_t b = 0; b < g->n; b++)
        if (!state[b])
            walk_from(g, t, b, state, stack, next, &tail);
    t->n_topo = (uint32_t)g->n;
    return true;
}

// Longest path from a source, so every forward edge points down. The tree parent is the
// first box in the layer directly above, which always exists for a box that has any.
static void layer(gl_t *g, tree_t *t) {
    for (uint32_t i = 0; i < t->n_topo; i++) {
        uint32_t b = t->topo[i];
        for (uint32_t k = g->out_at[b]; k < g->out_at[b + 1]; k++) {
            uint32_t to = g->link[g->out[k]].to;
            if (!g->back[g->out[k]] && g->row[to] < g->row[b] + 1u)
                g->row[to] = g->row[b] + 1u;
        }
        if (g->row[b] + 1u > g->n_row)
            g->n_row = g->row[b] + 1u;
    }
    for (uint32_t i = 0; i < t->n_topo; i++) {
        uint32_t b = t->topo[i];
        for (uint32_t k = g->out_at[b]; k < g->out_at[b + 1]; k++) {
            uint32_t to = g->link[g->out[k]].to;
            if (!g->back[g->out[k]] && g->row[to] == g->row[b] + 1u && t->parent[to] == GL_NONE)
                t->parent[to] = b;
        }
    }
}

// The children of b left to right: the branch not taken before the one taken, which is
// the side IDA draws each on, and the rest in link order.
static uint32_t kids_of(const gl_t *g, const tree_t *t, uint32_t b, uint32_t *kid) {
    uint32_t n = 0;
    for (int pass = 0; pass < 2; pass++)
        for (uint32_t k = g->out_at[b]; k < g->out_at[b + 1]; k++) {
            const re_gl_link_t *l = &g->link[g->out[k]];
            bool seen = false;
            if ((l->kind == (uint8_t)RE_GL_NOT) != (pass == 0) || t->parent[l->to] != b)
                continue;
            for (uint32_t i = 0; i < n && !seen; i++)
                seen = kid[i] == l->to;
            if (!seen)
                kid[n++] = l->to;
        }
    return n;
}

// How far right a subtree has to stand to clear what is already placed.
static int32_t clear_of(const int32_t *hi, uint32_t nh, const int32_t *lo, uint32_t nl) {
    int32_t need = hi[0] - lo[0];
    for (uint32_t d = 1; d < nh && d < nl; d++)
        if (hi[d] - lo[d] > need)
            need = hi[d] - lo[d];
    return need;
}

static bool pack(gl_t *g, tree_t *t, uint32_t b, const uint32_t *kid, uint32_t nk) {
    uint32_t dep = 0;
    for (uint32_t i = 0; i < nk; i++)
        if (t->dep[kid[i]] > dep)
            dep = t->dep[kid[i]];
    int32_t *lo = (int32_t *)re_arena_alloc(g->a, ((size_t)dep + 1u) * sizeof(int32_t));
    int32_t *hi = (int32_t *)re_arena_alloc(g->a, ((size_t)dep + 1u) * sizeof(int32_t));
    if (!lo || !hi)
        return false;
    uint32_t have = 0;
    for (uint32_t i = 0; i < nk; i++) {
        uint32_t c = kid[i];
        int32_t at = have ? clear_of(hi + 1, have, t->lo[c], t->dep[c]) : 0;
        t->rel[c] = at;
        for (uint32_t d = 0; d < t->dep[c]; d++) {
            if (d >= have)
                lo[d + 1] = t->lo[c][d] + at;
            hi[d + 1] = t->hi[c][d] + at;
        }
        if (t->dep[c] > have)
            have = t->dep[c];
    }
    int32_t mid = nk ? (t->rel[kid[0]] + t->rel[kid[nk - 1]]) / 2 : 0;
    for (uint32_t i = 0; i < nk; i++)
        t->rel[kid[i]] -= mid;
    for (uint32_t d = 1; d <= have; d++)
        lo[d] -= mid, hi[d] -= mid;
    lo[0] = 0;
    hi[0] = 2;
    t->lo[b] = lo;
    t->hi[b] = hi;
    t->dep[b] = have + 1u;
    return true;
}

// Columns from the packed trees. Each root stands right of the trees before it.
static void columns(gl_t *g, tree_t *t, int32_t *at) {
    int32_t edge = 0;
    for (uint32_t i = 0; i < t->n_topo; i++) {
        uint32_t b = t->topo[i];
        if (t->parent[b] != GL_NONE) {
            at[b] = at[t->parent[b]] + t->rel[b];
            continue;
        }
        int32_t lo = 0, hi = 0;
        for (uint32_t d = 0; d < t->dep[b]; d++) {
            lo = t->lo[b][d] < lo ? t->lo[b][d] : lo;
            hi = t->hi[b][d] > hi ? t->hi[b][d] : hi;
        }
        at[b] = edge - lo;
        edge += hi - lo;
    }
    for (uint32_t b = 0; b < g->n; b++)
        g->col[b] = (uint32_t)at[b];
    g->n_col = (uint32_t)edge;
}

bool gl_layers(gl_t *g, uint32_t entry) {
    tree_t t;
    size_t n = g->n + 1u;
    uint32_t *kid = (uint32_t *)re_arena_alloc(g->a, (g->m + 1) * sizeof(uint32_t));
    int32_t *at = (int32_t *)re_arena_calloc(g->a, n, sizeof(int32_t));
    t.topo = (uint32_t *)re_arena_calloc(g->a, n, sizeof(uint32_t));
    t.parent = (uint32_t *)re_arena_alloc(g->a, n * sizeof(uint32_t));
    t.rel = (int32_t *)re_arena_calloc(g->a, n, sizeof(int32_t));
    t.lo = (int32_t **)re_arena_calloc(g->a, n, sizeof(int32_t *));
    t.hi = (int32_t **)re_arena_calloc(g->a, n, sizeof(int32_t *));
    t.dep = (uint32_t *)re_arena_calloc(g->a, n, sizeof(uint32_t));
    g->row = (uint32_t *)re_arena_calloc(g->a, n, sizeof(uint32_t));
    g->col = (uint32_t *)re_arena_calloc(g->a, n, sizeof(uint32_t));
    g->back = (uint8_t *)re_arena_calloc(g->a, g->m + 1, 1);
    if (!kid || !at || !t.topo || !t.parent || !t.rel || !t.lo || !t.hi || !t.dep || !g->row ||
        !g->col || !g->back || !link_table(g))
        return false;
    for (size_t b = 0; b < g->n; b++)
        t.parent[b] = GL_NONE;
    if (!cut_loops(g, &t, entry))
        return false;
    layer(g, &t);
    for (uint32_t i = t.n_topo; i > 0; i--) {
        uint32_t b = t.topo[i - 1];
        if (!pack(g, &t, b, kid, kids_of(g, &t, b, kid)))
            return false;
    }
    columns(g, &t, at);
    return true;
}
