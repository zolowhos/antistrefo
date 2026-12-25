// re_groute.c - ports, tracks and the finished paths of a laid out graph.
// Module: cli (C11).
// Owns: where an edge leaves and enters a box, and its horizontal track in each gap.
// Depends: re_glayout_priv.h, re_vec. Two nets never share a track or a column in a gap.
#include "utils/mem/re_vec.h"
#include "cli/screen/graph/re_glayout_priv.h"

// Gap r is the space above layer r, and gap n_row the one under the last layer. A pin is
// one vertical piece touching a gap: down is set when it comes from above.
typedef struct {
    uint32_t net;
    int32_t x;
    uint8_t down;
    uint8_t through; // passes the gap without turning in it
} pin_t;

typedef struct {
    uint32_t net;
    int32_t lo;
    int32_t hi;
    int32_t track; // from the top of the gap, -1 when the net runs straight through
} seg_t;

typedef struct {
    re_vec_t pin; // pin_t
    re_vec_t seg; // seg_t, one per net, in track order once packed
    int32_t y;    // first row of the gap
    int32_t n_track;
} gap_t;

typedef struct {
    gl_t *g;
    gap_t *gap;
    int32_t *xo; // per link: where it leaves its source
    int32_t *xi; // per link: where it enters its target
} route_t;

static uint32_t gap_out(const gl_t *g, uint32_t i) {
    return g->row[g->link[i].from] + 1u;
}

static uint32_t gap_in(const gl_t *g, uint32_t i) {
    return g->row[g->link[i].to];
}

static bool add_pin(route_t *rt, uint32_t gap, uint32_t net, int32_t x, uint8_t down,
                    uint8_t through) {
    pin_t p = {net, x, down, through};
    for (size_t i = 0; i < RE_VEC_LEN(&rt->gap[gap].pin); i++) {
        const pin_t *q = RE_VEC_PTR(&rt->gap[gap].pin, pin_t, i);
        if (q->net == net && q->x == x && q->down == down && q->through == through)
            return true;
    }
    return RE_VEC_PUSH(&rt->gap[gap].pin, rt->g->a, p);
}

// Every gap a run touches, so nothing else is put where it stands.
static bool pin_runs(route_t *rt) {
    const gl_t *g = rt->g;
    for (size_t i = 0; i < g->n_mid; i++)
        for (uint32_t r = g->mid[i].r0; r <= g->mid[i].r1 + 1u; r++)
            if (!add_pin(rt, r, g->mid[i].net, g->mid[i].x, 0, 1))
                return false;
    return true;
}

// The two gaps where link i turns into its run and out of it. A loop's run is above the
// gap its source drops into, and below the one its target is entered from.
static bool pin_turns(route_t *rt) {
    const gl_t *g = rt->g;
    for (uint32_t i = 0; i < g->m; i++) {
        uint8_t up = g->back[i];
        if (g->mid_of[i] == GL_NONE)
            continue;
        int32_t x = g->mid[g->mid_of[i]].x;
        if (!add_pin(rt, gap_out(g, i), g->net[i], x, up, 0) ||
            !add_pin(rt, gap_in(g, i), g->net[i], x, !up, 0))
            return false;
    }
    return true;
}

// Whether a net may stand at x in a gap. room is how close another net's line may be.
static bool x_free(const gap_t *gap, uint32_t net, int32_t x, int32_t room) {
    for (size_t i = 0; i < RE_VEC_LEN(&gap->pin); i++) {
        const pin_t *p = RE_VEC_PTR(&gap->pin, pin_t, i);
        int32_t d = p->x > x ? p->x - x : x - p->x;
        if (p->net != net && d < room)
            return false;
    }
    return true;
}

// The free x on one side of box b nearest to want: with a cell of air when there is one,
// touching when there is not.
static int32_t pick_x(route_t *rt, uint32_t gap, uint32_t net, uint32_t b, int32_t want) {
    int32_t lo = gl_left(rt->g, b) + 1, hi = gl_right(rt->g, b) - 1;
    want = want < lo ? lo : want > hi ? hi : want;
    for (int32_t room = 2; room > 0; room--)
        for (int32_t d = 0; d <= hi - lo; d++) {
            if (want + d <= hi && x_free(&rt->gap[gap], net, want + d, room))
                return want + d;
            if (want - d >= lo && x_free(&rt->gap[gap], net, want - d, room))
                return want - d;
        }
    rt->g->clash++;
    return want;
}

// Where the far end of link i is seen from this box: the run it takes, or the other box.
static int32_t toward(const gl_t *g, uint32_t i, uint32_t other) {
    return g->mid_of[i] != GL_NONE ? g->mid[g->mid_of[i]].x : g->x[other];
}

// Where a short edge can drop straight from u into v: the cell nearest the middle of v
// that is over v and under u. False when the boxes do not overlap enough.
static bool straight_x(const gl_t *g, uint32_t u, uint32_t v, int32_t *x) {
    int32_t lo = gl_left(g, u) > gl_left(g, v) ? gl_left(g, u) : gl_left(g, v);
    int32_t hi = gl_right(g, u) < gl_right(g, v) ? gl_right(g, u) : gl_right(g, v);
    lo += 2;
    hi -= 2;
    if (lo > hi)
        return false;
    *x = g->x[v] < lo ? lo : g->x[v] > hi ? hi : g->x[v];
    return true;
}

// Leaning a little toward where the edge goes keeps two lines out of one box apart and in
// the right order. A straight drop stays in the middle.
static int32_t lean(int32_t from, int32_t to) {
    int32_t d = to - from;
    return d > 3 ? 3 : d < -3 ? -3 : d;
}

static bool enter_ports(route_t *rt) {
    const gl_t *g = rt->g;
    for (uint32_t i = 0; i < g->m; i++) {
        uint32_t v = g->link[i].to, u = g->link[i].from, j = 0;
        int32_t want = g->x[v];
        // An edge of the same net already enters here, so this one joins it.
        while (j < i && (g->net[j] != g->net[i] || g->link[j].to != v))
            j++;
        if (j < i) {
            rt->xi[i] = rt->xi[j];
            continue;
        }
        if (g->mid_of[i] != GL_NONE || !straight_x(g, u, v, &want))
            want += lean(g->x[v], toward(g, i, u));
        rt->xi[i] = pick_x(rt, gap_in(g, i), g->net[i], v, want);
        if (!add_pin(rt, gap_in(g, i), g->net[i], rt->xi[i], 0, 0))
            return false;
    }
    return true;
}

static bool leave_ports(route_t *rt) {
    const gl_t *g = rt->g;
    for (uint32_t i = 0; i < g->m; i++) {
        uint32_t u = g->link[i].from, v = g->link[i].to, k = g->out_at[u];
        int32_t want;
        while (g->out[k] < i && g->net[g->out[k]] != g->net[i])
            k++;
        if (g->out[k] < i) {
            rt->xo[i] = rt->xo[g->out[k]];
            continue;
        }
        // Straight down when the target's port is within reach, else a lean.
        want = rt->xi[i];
        if (g->mid_of[i] != GL_NONE || want <= gl_left(g, u) || want >= gl_right(g, u))
            want = g->x[u] + lean(g->x[u], toward(g, i, v));
        rt->xo[i] = pick_x(rt, gap_out(g, i), g->net[i], u, want);
        if (!add_pin(rt, gap_out(g, i), g->net[i], rt->xo[i], 1, 0))
            return false;
    }
    return true;
}

static bool gather(gap_t *gap, re_arena_t *a) {
    for (size_t i = 0; i < RE_VEC_LEN(&gap->pin); i++) {
        const pin_t *p = RE_VEC_PTR(&gap->pin, pin_t, i);
        seg_t s = {p->net, p->x, p->x, -1};
        size_t k = 0;
        if (p->through)
            continue;
        while (k < RE_VEC_LEN(&gap->seg) && RE_VEC_AT(&gap->seg, seg_t, k).net != p->net)
            k++;
        if (k == RE_VEC_LEN(&gap->seg)) {
            if (!RE_VEC_PUSH(&gap->seg, a, s))
                return false;
            continue;
        }
        seg_t *have = RE_VEC_PTR(&gap->seg, seg_t, k);
        have->lo = p->x < have->lo ? p->x : have->lo;
        have->hi = p->x > have->hi ? p->x : have->hi;
    }
    return true;
}

// Lines crossed when segment a runs above segment b: b's pieces that come from above cut
// a, and a's pieces that go below cut b.
static uint32_t crossings(const gap_t *gap, const seg_t *a, const seg_t *b) {
    uint32_t n = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&gap->pin); i++) {
        const pin_t *p = RE_VEC_PTR(&gap->pin, pin_t, i);
        n += p->net == b->net && p->down && !p->through && p->x > a->lo && p->x < a->hi;
        n += p->net == a->net && !p->down && !p->through && p->x > b->lo && p->x < b->hi;
    }
    return n;
}

static int cmp_seg(const void *pa, const void *pb, void *ctx) {
    const seg_t *a = (const seg_t *)pa, *b = (const seg_t *)pb;
    (void)ctx;
    if (a->lo != b->lo)
        return a->lo < b->lo ? -1 : 1;
    return a->net < b->net ? -1 : a->net > b->net;
}

static void untangle(gap_t *gap) {
    size_t n = RE_VEC_LEN(&gap->seg);
    bool moved = n <= 96;
    for (size_t pass = 0; pass < 12 && moved; pass++) {
        moved = false;
        for (size_t i = 0; i + 1 < n; i++) {
            seg_t *a = RE_VEC_PTR(&gap->seg, seg_t, i), *b = a + 1;
            if (crossings(gap, b, a) >= crossings(gap, a, b))
                continue;
            seg_t t = *a;
            *a = *b;
            *b = t;
            moved = true;
        }
    }
}

// Each segment takes the first track under every earlier one it overlaps, which keeps the
// order untangle chose.
static void pack_tracks(gap_t *gap) {
    for (size_t i = 0; i < RE_VEC_LEN(&gap->seg); i++) {
        seg_t *s = RE_VEC_PTR(&gap->seg, seg_t, i);
        int32_t track = 0;
        if (s->lo == s->hi)
            continue;
        for (size_t k = 0; k < i; k++) {
            const seg_t *o = RE_VEC_PTR(&gap->seg, seg_t, k);
            if (o->track >= track && o->lo <= s->hi + 1 && s->lo <= o->hi + 1)
                track = o->track + 1;
        }
        s->track = track;
        gap->n_track = track + 1 > gap->n_track ? track + 1 : gap->n_track;
    }
}

static int32_t track_y(const gap_t *gap, uint32_t net) {
    for (size_t i = 0; i < RE_VEC_LEN(&gap->seg); i++) {
        const seg_t *s = RE_VEC_PTR(&gap->seg, seg_t, i);
        if (s->net == net)
            return gap->y + (s->track > 0 ? s->track : 0);
    }
    return gap->y;
}

// Rows from the top: each gap is its tracks and one row for arrow heads, each layer as
// tall as its tallest box. The first and last gap take no room when nothing uses them.
static bool rows(route_t *rt, re_glayout_t *out) {
    gl_t *g = rt->g;
    int32_t y = 0;
    int32_t *tall = (int32_t *)re_arena_calloc(g->a, g->n_row + 1u, sizeof(int32_t));
    if (!tall)
        return false;
    for (size_t b = 0; b < g->n; b++)
        if (g->h[b] > tall[g->row[b]])
            tall[g->row[b]] = g->h[b];
    for (uint32_t r = 0; r <= g->n_row; r++) {
        gap_t *gap = &rt->gap[r];
        bool used = RE_VEC_LEN(&gap->pin) != 0;
        gap->y = y;
        if (used || (r && r < g->n_row))
            y += gap->n_track ? gap->n_track + 1 : 2;
        for (size_t b = 0; b < g->n; b++)
            if (g->row[b] == r)
                out->box[b].y = y;
        y += r < g->n_row ? tall[r] : 0;
    }
    out->h = y;
    return true;
}

static void put(re_gl_path_t *p, int32_t x, int32_t y) {
    if (p->n && p->pt[p->n - 1].x == x && p->pt[p->n - 1].y == y)
        return;
    p->pt[p->n].x = x;
    p->pt[p->n].y = y;
    p->n++;
}

static void trace(const route_t *rt, uint32_t i, re_glayout_t *out) {
    const gl_t *g = rt->g;
    const re_gl_link_t *l = &g->link[i];
    re_gl_path_t *p = &out->path[i];
    const re_gl_box_t *u = &out->box[l->from], *v = &out->box[l->to];
    int32_t y1 = track_y(&rt->gap[gap_out(g, i)], g->net[i]);
    int32_t y2 = track_y(&rt->gap[gap_in(g, i)], g->net[i]);
    p->from = l->from;
    p->to = l->to;
    p->net = g->net[i];
    p->kind = l->kind;
    p->back = g->back[i] != 0;
    p->n = 0;
    put(p, rt->xo[i], u->y + u->h);
    put(p, rt->xo[i], y1);
    if (g->mid_of[i] != GL_NONE) {
        put(p, g->mid[g->mid_of[i]].x, y1);
        put(p, g->mid[g->mid_of[i]].x, y2);
    }
    put(p, rt->xi[i], y2);
    put(p, rt->xi[i], v->y - 1);
}

static void measure(const gl_t *g, re_glayout_t *out) {
    for (size_t b = 0; b < g->n; b++) {
        re_gl_box_t *o = &out->box[b];
        o->x = gl_left(g, (uint32_t)b);
        o->w = g->w[b];
        o->h = g->h[b];
        o->row = g->row[b];
        out->w = o->x + o->w > out->w ? o->x + o->w : out->w;
    }
    for (size_t i = 0; i < g->n_mid; i++)
        out->w = g->mid[i].x + 1 > out->w ? g->mid[i].x + 1 : out->w;
}

bool gl_route(gl_t *g, re_glayout_t *out) {
    route_t rt = {0};
    rt.g = g;
    rt.gap = (gap_t *)re_arena_calloc(g->a, g->n_row + 1u, sizeof(gap_t));
    rt.xo = (int32_t *)re_arena_calloc(g->a, g->m + 1, sizeof(int32_t));
    rt.xi = (int32_t *)re_arena_calloc(g->a, g->m + 1, sizeof(int32_t));
    out->box = (re_gl_box_t *)re_arena_calloc(g->a, g->n + 1, sizeof(re_gl_box_t));
    out->path = (re_gl_path_t *)re_arena_calloc(g->a, g->m + 1, sizeof(re_gl_path_t));
    if (!rt.gap || !rt.xo || !rt.xi || !out->box || !out->path)
        return false;
    for (uint32_t r = 0; r <= g->n_row; r++) {
        re_vec_init(&rt.gap[r].pin, sizeof(pin_t));
        re_vec_init(&rt.gap[r].seg, sizeof(seg_t));
    }
    if (!pin_runs(&rt) || !enter_ports(&rt) || !leave_ports(&rt) || !pin_turns(&rt))
        return false;
    for (uint32_t r = 0; r <= g->n_row; r++) {
        gap_t *gap = &rt.gap[r];
        if (!gather(gap, g->a))
            return false;
        re_vec_sort(&gap->seg, cmp_seg, NULL);
        untangle(gap);
        pack_tracks(gap);
    }
    measure(g, out);
    if (!rows(&rt, out))
        return false;
    for (uint32_t i = 0; i < g->m; i++)
        trace(&rt, i, out);
    out->n_box = g->n;
    out->n_path = g->m;
    out->n_row = g->n_row;
    out->clash = g->clash;
    return true;
}
