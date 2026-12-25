// re_gui_model.c - the function list and the decompiled text, from the analysis.
// Module: cli (C11).
// Owns: re_gui_model.h's fill functions.
// Depends: re_gui_model.h, re_code, re_strbuf, re_arena, re_disasm. No screen, no
//           terminal, no input.
#include "cli/screen/re_gui_model.h"

#include "features/analysis/re_alt.h"
#include "features/code/re_code.h"
#include "features/code/re_stack.h"
#include "features/db/re_db.h"
#include "features/dec/re_decompile.h"
#include "utils/text/re_strbuf.h"

#include <string.h>

// Asked on every frame, so what it reads goes to an arena of its own.
static bool keep_cached(re_analysis_t *an, const re_func_t *f) {
    re_arena_t tmp;
    re_alt_t m;
    bool bad = false, keep = true;
    if (!an->db)
        return true;
    re_arena_init(&tmp, 0);
    re_alt_init(&m, &tmp);
    if (re_db_user_load(an->db, &m, &bad) && !bad)
        keep = !re_user_text_stale(&m, &an->xs, an->image.base, f);
    re_arena_free(&tmp);
    return keep;
}

static void pseudo_index(re_gui_pseudo_t *ps, re_arena_t *a) {
    size_t need = re_pseudo_line_count(ps->buf.p);
    ps->line = NULL;
    ps->mark = NULL;
    ps->n = 0;
    if (!need)
        return;
    ps->line = (const char **)re_arena_alloc(a, need * sizeof(*ps->line));
    ps->mark = (uint8_t *)re_arena_alloc(a, need * sizeof(*ps->mark));
    if (!ps->line || !ps->mark)
        return;
    ps->n = re_pseudo_split(ps->buf.p, ps->line, ps->mark, need);
}

void re_gui_pseudo_fill(re_gui_pseudo_t *ps, re_arena_t *a, re_analysis_t *an, size_t sel) {
    const re_func_t *f = NULL;
    bool stale = false;
    if (!ps->started) {
        re_strbuf_init(&ps->buf, a);
        ps->started = true;
        ps->built_for = (size_t)-1;
    }
    if (sel < RE_VEC_LEN(&an->scan.funcs))
        f = RE_VEC_PTR(&an->scan.funcs, re_func_t, sel);
    if (f)
        stale = !keep_cached(an, f);
    if (stale)
        ps->built_for = (size_t)-1;
    if (ps->built_for == sel)
        return;
    ps->built_for = sel;
    re_strbuf_clear(&ps->buf);
    ps->n = 0;
    ps->line = NULL;
    ps->mark = NULL;
    if (!f)
        return;
    re_str_t pre;
    bool pre_ok = false;
    // The deep tier already decompiled every function into the database, so the pane
    // reads that text instead of decompiling again. A function without one falls
    // through to the live decompiler, which is what the entry tier always does.
    if (!stale && an->db && re_db_decomp(an->db, sel, &pre, &pre_ok) && pre_ok && pre.n) {
        re_strbuf_append(&ps->buf, pre.p, pre.n);
        re_strbuf_putc(&ps->buf, 0);
        pseudo_index(ps, a);
        return;
    }
    re_decomp_t d;
    re_stack_t st;
    memset(&d, 0, sizeof(d));
    d.jtables = &an->jtables;
    d.tables = &an->tables;
    d.scan = &an->scan;
    d.code = &an->code;
    d.xrefs = &an->xs;
    d.arena = a;
    re_stack_analyze(d.code, f, a, &st);
    ps->ok = re_decompile_ok(&d, f);
    if (ps->ok)
        re_decompile_func(&d, f, &st, &ps->buf);
    re_strbuf_putc(&ps->buf, 0);
    pseudo_index(ps, a);
    if (!ps->n) {
        ps->line = (const char **)re_arena_alloc(a, sizeof(*ps->line));
        ps->mark = (uint8_t *)re_arena_alloc(a, sizeof(*ps->mark));
        if (!ps->line || !ps->mark)
            return;
        ps->line[0] = "/\x2f this body did not lower: no instruction was recovered from it";
        ps->mark[0] = 1;
        ps->n = 1;
    }
}

void re_gui_funcs_fit(re_gui_funcs_t *l, size_t rows) {
    if (rows > RE_GUI_LIST_ROWS)
        rows = RE_GUI_LIST_ROWS;
    if (rows > l->n)
        rows = l->n;
    l->vis = rows;
}

// Where the window starts. It follows the selection down to the middle of the pane and
// then stops at the last window that still holds it, so the last function lands on the
// last row instead of the list scrolling past its end. A pane the whole list fits in
// never moves at all.
static size_t window_base(size_t sel, const re_gui_funcs_t *l) {
    if (!l->vis || l->vis >= l->n)
        return 0;
    size_t half = l->vis > 2u ? l->vis / 2u : 0u;
    size_t base = sel > half ? sel - half : 0u;
    size_t last = l->n - l->vis;
    return base > last ? last : base;
}

size_t re_gui_funcs_row(size_t sel, const re_gui_funcs_t *l) {
    size_t base = window_base(sel, l);
    return sel > base ? sel - base : 0u;
}

size_t re_gui_funcs_index(size_t sel, const re_gui_funcs_t *l, size_t row) {
    size_t idx = window_base(sel, l) + row;
    if (l->n && idx >= l->n)
        return l->n - 1u;
    return idx;
}

static const char *row_name(const re_func_t *f, re_arena_t *a) {
    re_strbuf_t b;
    if (f->name.p && f->name.n)
        return re_str_dup(a, f->name);
    re_strbuf_init(&b, a);
    re_strbuf_appendf(&b, "sub_%llX", (unsigned long long)f->va);
    return re_strbuf_detach(&b);
}

void re_gui_funcs_window(size_t sel, const re_gui_funcs_t *l, const re_fscan_t *scan, re_arena_t *a,
                         const char **rows, size_t cap) {
    // A list with no rows to show still has one row to draw, and it is the row that says
    // so, so a caller is never handed an array with a hole in its first slot.
    size_t n = l->vis ? l->vis : 1u;
    for (size_t i = 0; i < n && i < cap; i++) {
        const re_func_t *f = l->n ? re_func_at(scan, re_gui_funcs_index(sel, l, i)) : NULL;
        rows[i] = f ? row_name(f, a) : "(no functions)";
    }
}
