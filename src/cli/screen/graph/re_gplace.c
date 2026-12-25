// re_gplace.c - the x of every box and of every vertical run between boxes.
// Module: cli (C11).
// Owns: the left to right constraints of each layer, and pulling neighbours into line.
// Depends: re_glayout_priv.h, re_sort. Integer only, so every platform draws the same.
#include "utils/algo/re_sort.h"
#include "cli/screen/graph/re_glayout_priv.h"

enum { kBoxGap = 3, kLineGap = 2, kSweeps = 48 };

// Boxes are objects 0..n-1 and vertical runs follow them. seq is one order that agrees
// with the left to right order of every layer, so the constraints never form a cycle.
typedef struct {
    uint32_t id;
    int32_t chan;
    int32_t rank;
} obj_t;

typedef struct {
    uint32_t other; // the neighbour
    int32_t gap;    // least distance between the two centres
    uint32_t next;  // the next constraint of the same object, GL_NONE at the end
} cons_t;

typedef struct {
    obj_t *seq;
    size_t n_obj;
    int32_t *x;
    cons_t *cons;
    uint32_t n_cons;
    uint32_t *left; // first constraint against a left neighbour, per object
    uint32_t *right;
} place_t;

static int cmp_obj(const void *a, const void *b, void *ctx) {
    const obj_t *p = (const obj_t *)a, *q = (const obj_t *)b;
    (void)ctx;
    if (p->chan != q->chan)
        return p->chan < q->chan ? -1 : 1;
    if (p->rank != q->rank)
        return p->rank < q->rank ? -1 : 1;
    return p->id < q->id ? -1 : p->id > q->id;
}

static bool is_box(const gl_t *g, uint32_t id) {
    return id < g->n;
}

static int32_t need(const gl_t *g, uint32_t a, uint32_t b) {
    int32_t ra = is_box(g, a) ? g->w[a] - 1 - g->w[a] / 2 : 0;
    int32_t lb = is_box(g, b) ? g->w[b] / 2 : 0;
    return ra + lb + (is_box(g, a) && is_box(g, b) ? kBoxGap : kLineGap);
}

static void link_cons(place_t *p, uint32_t *head, uint32_t id, uint32_t other, int32_t gap) {
    p->cons[p->n_cons].other = other;
    p->cons[p->n_cons].gap = gap;
    p->cons[p->n_cons].next = head[id];
    head[id] = p->n_cons++;
}

// Walk seq once, remembering the last object seen in each band. Band 2r + 1 is layer r and
// band 2r the gap above it. Runs are kept apart in the gaps they turn in as well, or the
// foot of one and the head of another would stand in the same cells.
static bool constraints(gl_t *g, place_t *p) {
    size_t bands = 2u * (size_t)g->n_row + 1u, most = g->n;
    uint32_t *last = (uint32_t *)re_arena_alloc(g->a, bands * sizeof(uint32_t));
    for (size_t i = 0; i < g->n_mid; i++)
        most += 2u * (size_t)(g->mid[i].r1 - g->mid[i].r0) + 3u;
    p->cons = (cons_t *)re_arena_alloc(g->a, 2u * (most + 1u) * sizeof(cons_t));
    p->left = (uint32_t *)re_arena_alloc(g->a, (p->n_obj + 1) * sizeof(uint32_t));
    p->right = (uint32_t *)re_arena_alloc(g->a, (p->n_obj + 1) * sizeof(uint32_t));
    if (!last || !p->cons || !p->left || !p->right)
        return false;
    for (size_t r = 0; r < bands; r++)
        last[r] = GL_NONE;
    for (size_t i = 0; i < p->n_obj; i++)
        p->left[i] = p->right[i] = GL_NONE;
    p->n_cons = 0;
    for (size_t i = 0; i < p->n_obj; i++) {
        uint32_t id = p->seq[i].id;
        const gl_mid_t *s = is_box(g, id) ? NULL : &g->mid[id - g->n];
        uint32_t r0 = s ? 2u * s->r0 : 2u * g->row[id] + 1u;
        uint32_t r1 = s ? 2u * s->r1 + 2u : r0;
        for (uint32_t r = r0; r <= r1; r++) {
            if (last[r] != GL_NONE) {
                link_cons(p, p->left, id, last[r], need(g, last[r], id));
                link_cons(p, p->right, last[r], id, need(g, last[r], id));
            }
            last[r] = id;
        }
    }
    return true;
}

static int32_t clamp_to(const place_t *p, uint32_t id, int32_t want) {
    int32_t lo = INT32_MIN / 2, hi = INT32_MAX / 2;
    for (uint32_t c = p->left[id]; c != GL_NONE; c = p->cons[c].next) {
        int32_t v = p->x[p->cons[c].other] + p->cons[c].gap;
        lo = v > lo ? v : lo;
    }
    for (uint32_t c = p->right[id]; c != GL_NONE; c = p->cons[c].next) {
        int32_t v = p->x[p->cons[c].other] - p->cons[c].gap;
        hi = v < hi ? v : hi;
    }
    if (want < lo)
        return lo;
    return want > hi ? hi : want;
}

typedef struct {
    int64_t *sum;
    int32_t *wt;
} pull_t;

// What each object is pulled toward: a box to the boxes its short edges join it to, less
// strongly to its long edges, and not at all to the edges that close loops.
static void pulls(const gl_t *g, const place_t *p, pull_t *q) {
    for (size_t i = 0; i < p->n_obj; i++)
        q->sum[i] = 0, q->wt[i] = 0;
    for (size_t i = 0; i < g->m; i++) {
        uint32_t u = g->link[i].from, v = g->link[i].to, s = g->mid_of[i];
        if (g->back[i])
            continue;
        if (s == GL_NONE) {
            q->sum[u] += 4 * (int64_t)p->x[v], q->wt[u] += 4;
            q->sum[v] += 4 * (int64_t)p->x[u], q->wt[v] += 4;
        } else {
            uint32_t id = (uint32_t)g->n + s;
            q->sum[u] += p->x[id], q->wt[u] += 1;
            q->sum[v] += p->x[id], q->wt[v] += 1;
        }
    }
}

// A vertical run is happy anywhere between the boxes it joins.
static int32_t between(int32_t x, int32_t a, int32_t b) {
    int32_t lo = a < b ? a : b, hi = a < b ? b : a;
    return x < lo ? lo : x > hi ? hi : x;
}

static void relax(gl_t *g, place_t *p, pull_t *q) {
    for (int s = 0; s < kSweeps; s++) {
        for (size_t i = 0; i < g->m; i++)
            if (g->mid_of[i] != GL_NONE) {
                g->mid[g->mid_of[i]].xa = p->x[g->link[i].from];
                g->mid[g->mid_of[i]].xb = p->x[g->link[i].to];
            }
        pulls(g, p, q);
        for (size_t k = 0; k < p->n_obj; k++) {
            uint32_t id = p->seq[s % 2 ? k : p->n_obj - 1 - k].id;
            int32_t want = p->x[id];
            if (!is_box(g, id))
                want = between(want, g->mid[id - g->n].xa, g->mid[id - g->n].xb);
            else if (q->wt[id])
                want = (int32_t)(q->sum[id] / q->wt[id]);
            p->x[id] = clamp_to(p, id, want);
        }
    }
}

static void settle(gl_t *g, const place_t *p) {
    int32_t lo = INT32_MAX;
    for (size_t b = 0; b < g->n; b++)
        lo = p->x[b] - g->w[b] / 2 < lo ? p->x[b] - g->w[b] / 2 : lo;
    for (size_t i = 0; i < g->n_mid; i++)
        lo = p->x[g->n + i] < lo ? p->x[g->n + i] : lo;
    for (size_t b = 0; b < g->n; b++)
        g->x[b] = p->x[b] - lo;
    for (size_t i = 0; i < g->n_mid; i++)
        g->mid[i].x = p->x[g->n + i] - lo;
}

bool gl_place(gl_t *g) {
    place_t p = {0};
    pull_t q;
    p.n_obj = g->n + g->n_mid;
    p.seq = (obj_t *)re_arena_alloc(g->a, (p.n_obj + 1) * sizeof(obj_t));
    p.x = (int32_t *)re_arena_calloc(g->a, p.n_obj + 1, sizeof(int32_t));
    q.sum = (int64_t *)re_arena_alloc(g->a, (p.n_obj + 1) * sizeof(int64_t));
    q.wt = (int32_t *)re_arena_alloc(g->a, (p.n_obj + 1) * sizeof(int32_t));
    g->x = (int32_t *)re_arena_calloc(g->a, g->n + 1, sizeof(int32_t));
    if (!p.seq || !p.x || !q.sum || !q.wt || !g->x)
        return false;
    for (uint32_t b = 0; b < g->n; b++)
        p.seq[b] = (obj_t){b, (int32_t)g->col[b] + 1, 0};
    for (uint32_t i = 0; i < g->n_mid; i++)
        p.seq[g->n + i] = (obj_t){(uint32_t)g->n + i, (int32_t)g->mid[i].chan, g->mid[i].rank};
    re_sort_(p.seq, p.n_obj, sizeof(obj_t), cmp_obj, NULL);
    if (!constraints(g, &p))
        return false;
    // Everything as far left as it goes, in an order where the left neighbour is done.
    for (size_t k = 0; k < p.n_obj; k++) {
        uint32_t id = p.seq[k].id;
        int32_t x = 0;
        for (uint32_t c = p.left[id]; c != GL_NONE; c = p.cons[c].next)
            if (p.x[p.cons[c].other] + p.cons[c].gap > x)
                x = p.x[p.cons[c].other] + p.cons[c].gap;
        p.x[id] = x;
    }
    relax(g, &p, &q);
    settle(g, &p);
    return true;
}
