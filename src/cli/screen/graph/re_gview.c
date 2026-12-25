// re_gview.c - the camera and the cursor of the graph page.
// Module: cli (C11).
// Owns: everything in re_gview.h except the drawing, which is re_gpaint.c.
// Depends: re_gview.h. Positions are in the layout's cells, never the screen's.
#include "cli/screen/graph/re_gview.h"

#include <string.h>

// How much of the drawing always stays in the pane, so panning cannot lose it.
#define KEEP 6

void re_gview_drop(re_gview_t *v) {
    if (v->ready)
        re_arena_free(&v->arena);
    v->ready = false;
    v->has = false;
    v->func = 0;
    v->why = NULL;
    v->box = v->line = v->ord = 0;
}

void re_gview_open(re_gview_t *v, re_analysis_t *an, const re_func_t *f) {
    if (f && v->ready && v->func == f->va)
        return;
    re_gview_drop(v);
    v->why = "no function selected";
    if (!f)
        return;
    re_arena_init(&v->arena, 1u << 20);
    v->ready = true;
    v->func = f->va;
    v->has = re_gbox_build(&v->d, an, f, v->cap, &v->arena, &v->why);
    if (!v->has)
        return;
    v->box = v->d.fg.entry;
    v->centre = true;
}

static const re_gbox_t *cur(const re_gview_t *v) {
    return v->has && v->box < v->d.n ? &v->d.box[v->box] : NULL;
}

void re_gview_pick(re_gview_t *v, uint32_t box, uint32_t line) {
    if (!v->has || box >= v->d.n || line >= v->d.box[box].n)
        return;
    if (v->box != box || v->line != line)
        v->ord = 0;
    v->box = box;
    v->line = line;
}

bool re_gview_goto(re_gview_t *v, uint64_t va) {
    uint32_t box, line;
    if (!v->has || !re_gbox_find(&v->d, va, &box, &line))
        return false;
    re_gview_pick(v, box, line);
    v->ord = 0;
    v->centre = true;
    v->reveal = true;
    return true;
}

void re_gview_pan(re_gview_t *v, int32_t dx, int32_t dy) {
    const re_glayout_t *L = &v->d.lay;
    if (!v->has)
        return;
    v->centre = v->reveal = false;
    v->cam_x += dx;
    v->cam_y += dy;
    if (v->cam_x > L->w - KEEP)
        v->cam_x = L->w - KEEP;
    if (v->cam_x < KEEP - v->pane_w)
        v->cam_x = KEEP - v->pane_w;
    if (v->cam_y > L->h - 2)
        v->cam_y = L->h - 2;
    if (v->cam_y < 2 - v->pane_h)
        v->cam_y = 2 - v->pane_h;
}

void re_gview_step(re_gview_t *v, int lines) {
    if (!cur(v))
        return;
    for (; lines > 0; lines--) {
        if (v->line + 1u < cur(v)->n) {
            v->line++;
        } else if (v->box + 1u < v->d.n) {
            v->box++;
            v->line = 0;
        }
    }
    for (; lines < 0; lines++) {
        if (v->line) {
            v->line--;
        } else if (v->box) {
            v->box--;
            v->line = (uint32_t)cur(v)->n - 1u;
        }
    }
    v->ord = 0;
    v->reveal = true;
}

void re_gview_next_link(re_gview_t *v, int dir) {
    const re_gbox_t *b = cur(v);
    uint32_t box = v->box, line = v->line, ord = v->ord;
    if (!b)
        return;
    size_t have = re_rline_links(&b->line[v->line]);
    if (dir > 0 ? v->ord + 1u < have : have && v->ord > 0) {
        v->ord += dir > 0 ? 1u : (uint32_t)-1;
        v->reveal = true;
        return;
    }
    for (;;) {
        uint32_t was_box = v->box, was_line = v->line;
        re_gview_step(v, dir);
        if (v->box == was_box && v->line == was_line)
            break; // no more in this direction
        have = re_rline_links(&cur(v)->line[v->line]);
        if (have) {
            v->ord = dir > 0 ? 0 : (uint32_t)have - 1u;
            return;
        }
    }
    v->box = box;
    v->line = line;
    v->ord = ord;
}

const re_lspan_t *re_gview_link(const re_gview_t *v) {
    const re_gbox_t *b = cur(v);
    return b && v->line < b->n ? re_rline_link(&b->line[v->line], v->ord) : NULL;
}

uint64_t re_gview_at(const re_gview_t *v) {
    const re_gbox_t *b = cur(v);
    if (!b)
        return v->func;
    return v->line < b->n && b->line[v->line].va ? b->line[v->line].va : b->va;
}
