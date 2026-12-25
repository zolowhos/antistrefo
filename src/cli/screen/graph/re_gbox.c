// re_gbox.c - builds the boxes of a function graph and lays them out.
// Module: cli (C11).
// Owns: re_gbox.h.
// Depends: re_gbox.h, re_jtable for the entries of a switch. Draws nothing.
#include "cli/screen/graph/re_gbox.h"

#include "features/code/re_jtable.h"
#include "utils/tui/re_tui.h"
#include "cli/screen/nav/re_itext.h"

#include <stdio.h>
#include <string.h>

// A box wider than this is cut at the right, or one long string would push every other
// box off the screen.
#define BOX_COLS 72u
#define CASES_SHOWN 6u

typedef struct {
    re_analysis_t *an;
    const re_func_t *f;
    re_gdraw_t *d;
    re_arena_t *a;
    re_rb_t rb;
} build_t;

static const re_fg_block_t *block(const build_t *b, size_t i) {
    return RE_VEC_PTR(&b->d->fg.blocks, re_fg_block_t, i);
}

// Which entries of the jump table lead to a block. The entry number is what the file says;
// the value of the variable would need the bounds check's base, so it is not claimed.
static bool put_cases(build_t *b, size_t i) {
    const re_vec_t *edges = &b->d->fg.edges;
    size_t shown = 0;
    for (size_t e = 0; e < RE_VEC_LEN(edges); e++) {
        const re_fg_edge_t *g = RE_VEC_PTR(edges, re_fg_edge_t, e);
        if (g->to != i || g->kind != (uint8_t)RE_FG_CASE)
            continue;
        const re_fg_block_t *src = block(b, g->from);
        const re_insn_t *in = RE_VEC_PTR(&b->d->fg.insns, re_insn_t, src->i0 + src->n - 1u);
        const re_jtable_t *t = re_jtable_for(&b->an->jtables, in->addr);
        for (uint32_t k = 0; t && k < t->count; k++) {
            if (re_jtable_target(&b->an->code, t, k) != block(b, i)->va)
                continue;
            if (shown < CASES_SHOWN)
                re_rb_putf(&b->rb, "%s%u", shown ? ", " : "; switch entry ", (unsigned)k);
            shown++;
        }
    }
    if (shown > CASES_SHOWN)
        re_rb_putf(&b->rb, " +%u more", (unsigned)(shown - CASES_SHOWN));
    return shown != 0;
}

static void note(re_gbox_t *box, build_t *b, const char *text) {
    re_rb_span(&b->rb, text, re_str(text).n, (uint8_t)RE_ST_CMT, (uint8_t)RE_LK_NONE, 0);
    box->line[box->n++] = re_rb_end(&b->rb, (uint8_t)RE_ST_NONE, 0);
}

static void notes(re_gbox_t *box, build_t *b, const re_fg_block_t *src) {
    char more[48];
    if (src->ending == (uint8_t)RE_FG_END_HALT)
        note(box, b, "; does not return");
    if (src->ending == (uint8_t)RE_FG_END_UNKNOWN) {
        const re_pass_stat_t *st = re_analysis_pass(b->an, RE_PASS_JTABLES);
        note(box, b, st && st->ran ? "; targets not resolved" : "; targets not known yet");
    }
    if (!src->lost)
        return;
    snprintf(more, sizeof(more), "; +%u not drawn", (unsigned)src->lost);
    note(box, b, more);
}

static bool fill(build_t *b, size_t i) {
    const re_fg_block_t *src = block(b, i);
    re_gbox_t *box = &b->d->box[i];
    char name[RE_TARGET_NAME];
    box->va = src->va;
    box->end = src->end;
    box->line = (re_rline_t *)re_arena_calloc(b->a, (size_t)src->n + 5u, sizeof(re_rline_t));
    if (!box->line)
        return false;
    re_target_name(b->an, src->va, name);
    re_rb_span(&b->rb, name, re_str(name).n, (uint8_t)RE_ST_HEAD,
               (uint8_t)(src->va == b->f->va ? RE_LK_XREFS : RE_LK_NONE), src->va);
    re_rb_puts(&b->rb, ":");
    box->line[box->n++] = re_rb_end(&b->rb, (uint8_t)RE_ST_NONE, src->va);
    if (put_cases(b, i))
        box->line[box->n++] = re_rb_end(&b->rb, (uint8_t)RE_ST_CMT, src->va);
    for (uint32_t k = 0; k < src->n; k++) {
        const re_insn_t *in = RE_VEC_PTR(&b->d->fg.insns, re_insn_t, src->i0 + k);
        re_itext_put(&b->rb, b->an, in, b->a);
        box->line[box->n++] = re_rb_end(&b->rb, (uint8_t)RE_ST_NONE, in->addr);
    }
    notes(box, b, src);
    return true;
}

static bool lay_out(build_t *b) {
    const re_fgraph_t *fg = &b->d->fg;
    size_t m = RE_VEC_LEN(&fg->edges);
    re_gl_node_t *node = (re_gl_node_t *)re_arena_calloc(b->a, b->d->n + 1, sizeof(*node));
    re_gl_link_t *link = (re_gl_link_t *)re_arena_calloc(b->a, m + 1, sizeof(*link));
    if (!node || !link)
        return false;
    for (size_t i = 0; i < b->d->n; i++) {
        size_t w = 12;
        for (size_t k = 0; k < b->d->box[i].n; k++)
            w = b->d->box[i].line[k].n > w ? b->d->box[i].line[k].n : w;
        node[i].w = (int32_t)(w < BOX_COLS ? w : BOX_COLS) + 4;
        node[i].h = (int32_t)b->d->box[i].n + 2;
    }
    for (size_t i = 0; i < m; i++) {
        const re_fg_edge_t *e = RE_VEC_PTR(&fg->edges, re_fg_edge_t, i);
        link[i].from = e->from;
        link[i].to = e->to;
        // The two enums name the same four things; the layout has its own so that it can
        // be tested without a function.
        link[i].kind = e->kind == (uint8_t)RE_FG_TAKEN  ? (uint8_t)RE_GL_TAKEN
                       : e->kind == (uint8_t)RE_FG_NOT  ? (uint8_t)RE_GL_NOT
                       : e->kind == (uint8_t)RE_FG_CASE ? (uint8_t)RE_GL_CASE
                                                        : (uint8_t)RE_GL_FLOW;
    }
    return re_glayout_build(&b->d->lay, b->a, node, b->d->n, link, m, fg->entry);
}

bool re_gbox_build(re_gdraw_t *out, re_analysis_t *an, const re_func_t *f, size_t max_blocks,
                   re_arena_t *a, const char **why) {
    re_decomp_t dec;
    build_t b;
    memset(out, 0, sizeof(*out));
    memset(&dec, 0, sizeof(dec));
    memset(&b, 0, sizeof(b));
    dec.code = &an->code;
    dec.xrefs = &an->xs;
    dec.jtables = &an->jtables;
    dec.tables = &an->tables;
    dec.scan = &an->scan;
    dec.arena = a;
    *why = "this build has no disassembler for the file, so there is no graph";
    if (!an->has_code || !an->code.dis)
        return false;
    *why = "no graph: nothing at the start of this function decodes";
    if (!re_fgraph_build(&dec, f, max_blocks, a, &out->fg))
        return false;
    *why = "no graph: out of memory";
    b.an = an;
    b.f = f;
    b.d = out;
    b.a = a;
    out->n = RE_VEC_LEN(&out->fg.blocks);
    out->box = (re_gbox_t *)re_arena_calloc(a, out->n + 1, sizeof(re_gbox_t));
    if (!out->box)
        return false;
    re_rb_init(&b.rb, a);
    for (size_t i = 0; i < out->n; i++)
        if (!fill(&b, i))
            return false;
    if (!lay_out(&b))
        return false;
    *why = NULL;
    return true;
}

bool re_gbox_find(const re_gdraw_t *d, uint64_t va, uint32_t *box, uint32_t *line) {
    long b = re_fgraph_block_of(&d->fg, va);
    if (b < 0)
        return false;
    *box = (uint32_t)b;
    *line = 0;
    if (va == d->box[b].va)
        return true;
    for (size_t k = 0; k < d->box[b].n; k++)
        if (d->box[b].line[k].va && d->box[b].line[k].va <= va)
            *line = (uint32_t)k;
    return true;
}
