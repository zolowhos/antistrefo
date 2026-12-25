// re_pages.c - builds the lines of the view's pages.
// Module: cli (C11).
// Owns: re_pages.h.
// Depends: re_pages.h. What is about one function goes when another is selected.
#include "cli/screen/view/re_pages.h"

#include "features/code/re_code.h"
#include "utils/algo/re_sort.h"
#include "utils/mem/re_buf.h"
#include "utils/tui/re_tui.h"
#include "cli/screen/nav/re_itext.h"
#include "cli/screen/nav/re_ptext.h"

#include <string.h>

typedef struct {
    uint64_t va;
    uint8_t kind; // 0 an instruction, 1 a label, 2 a byte that does not decode
} re_lrow_t;

static void drop_func(re_pages_t *p) {
    if (p->fready)
        re_arena_free(&p->farena);
    p->fready = false;
    p->listed = false;
    p->func = 0;
    memset(&p->text, 0, sizeof(p->text));
    memset(&p->pos[RE_PG_GRAPH], 0, sizeof(re_pos_t));
    memset(&p->pos[RE_PG_CODE], 0, sizeof(re_pos_t));
}

void re_pages_bind(re_pages_t *p, re_analysis_t *an) {
    drop_func(p);
    re_nameidx_free(&p->names);
    if (p->cready)
        re_arena_free(&p->carena);
    memset(p, 0, sizeof(*p));
    p->an = an;
    if (an)
        re_nameidx_build(&p->names, an);
}

void re_pages_func(re_pages_t *p, const re_func_t *f) {
    uint64_t va = f ? f->va : 0;
    if (p->fready && p->func == va)
        return;
    drop_func(p);
    re_arena_init(&p->farena, 1u << 18);
    p->fready = true;
    p->func = va;
}

void re_pages_stale(re_pages_t *p) {
    memset(&p->text, 0, sizeof(p->text));
}

bool re_pages_hex(re_pages_t *p, uint64_t va) {
    uint64_t lo = 0, hi = 0;
    char name[16];
    if (!p->an || !re_target_range(p->an, va, &lo, &hi, name))
        return false;
    memcpy(p->hex_name, name, sizeof(name));
    p->hex_at = va;
    p->hex_lo = lo & ~15ull;
    p->hex_hi = hi;
    p->pos[RE_PG_HEX].cur = (size_t)((va - p->hex_lo) / 16u);
    p->pos[RE_PG_HEX].top = p->pos[RE_PG_HEX].cur;
    p->pos[RE_PG_HEX].ord = 0;
    return true;
}

void re_pages_xrefs(re_pages_t *p, uint64_t va) {
    p->xref_at = va;
    memset(&p->pos[RE_PG_XREFS], 0, sizeof(re_pos_t));
}

static int by_va(const void *a, const void *b, void *user) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    (void)user;
    return (x > y) - (x < y);
}

// The addresses branches inside the function go to, so the listing can label them.
static void labels(const re_pages_t *p, const re_func_t *f, re_arena_t *a, re_vec_t *out) {
    uint64_t end = f->va + f->size;
    re_insn_t in;
    re_vec_init(out, sizeof(uint64_t));
    for (uint64_t va = f->va; va < end;) {
        if (!re_code_insn(&p->an->code, va, &in) || !in.size) {
            va++;
            continue;
        }
        if (in.has_target && !in.is_call && in.target > f->va && in.target < end &&
            !RE_VEC_PUSH(out, a, in.target))
            break;
        va += in.size;
    }
    re_sort_(out->base, RE_VEC_LEN(out), sizeof(uint64_t), by_va, NULL);
}

static void list_rows(re_pages_t *p, const re_func_t *f) {
    uint64_t end = f->va + (f->size ? f->size : 1u);
    re_vec_t mark;
    size_t m = 0;
    re_insn_t in;
    p->listed = true;
    re_vec_init(&p->rows, sizeof(re_lrow_t));
    if (!p->an->code.dis)
        return;
    labels(p, f, &p->farena, &mark);
    for (uint64_t va = f->va; va < end;) {
        re_lrow_t r = {va, 1};
        bool ok = re_code_insn(&p->an->code, va, &in) && in.size;
        while (m < RE_VEC_LEN(&mark) && *RE_VEC_PTR(&mark, uint64_t, m) < va)
            m++;
        bool named =
            va == f->va || (m < RE_VEC_LEN(&mark) && *RE_VEC_PTR(&mark, uint64_t, m) == va);
        if (named && !RE_VEC_PUSH(&p->rows, &p->farena, r))
            return;
        r.kind = ok ? 0u : 2u;
        if (!RE_VEC_PUSH(&p->rows, &p->farena, r))
            return;
        va += ok ? in.size : 1u;
    }
}

static void need_classes(re_pages_t *p) {
    if (p->cready)
        return;
    re_arena_init(&p->carena, 1u << 18);
    p->cready = true;
    re_vec_init(&p->class_rows, sizeof(re_class_row_t));
    if (!p->an->has_pe || !p->an->has_code)
        return;
    re_vtable_scan(&p->an->pe, &p->an->code, &p->carena, &p->classes);
    re_rows_classes(&p->classes, &p->carena, &p->class_rows);
}

size_t re_pages_total(re_pages_t *p, size_t tab, const re_func_t *f) {
    if (!p->an)
        return 0;
    re_pages_func(p, f);
    switch (tab) {
        case RE_PG_GRAPH:
            if (f && !p->listed)
                list_rows(p, f);
            return f ? RE_VEC_LEN(&p->rows) : 0;
        case RE_PG_CODE:
            if (f)
                re_gui_pseudo_fill(&p->text, &p->farena, p->an,
                                   (size_t)(f - re_func_at(&p->an->scan, 0)));
            return f ? p->text.n : 0;
        case RE_PG_HEX:
            return (size_t)((p->hex_hi - p->hex_lo + 15u) / 16u);
        case RE_PG_TYPES:
            need_classes(p);
            return RE_VEC_LEN(&p->class_rows);
        case RE_PG_IMPORTS:
            return RE_VEC_LEN(&p->an->image.imports);
        case RE_PG_EXPORTS:
            return RE_VEC_LEN(&p->an->image.exports);
        case RE_PG_XREFS:
            return p->xref_at ? re_xref_to_count(&p->an->xs, p->xref_at) : 0;
        case RE_PG_STRINGS:
            return RE_VEC_LEN(&p->an->strs.hits);
        default:
            return 0;
    }
}

static re_rline_t listing_line(re_pages_t *p, size_t i, re_rb_t *rb) {
    const re_lrow_t *r = RE_VEC_PTR(&p->rows, re_lrow_t, i);
    char name[RE_TARGET_NAME];
    re_insn_t in;
    if (r->kind == 1u) {
        re_target_name(p->an, r->va, name);
        re_rb_span(rb, name, re_str(name).n, (uint8_t)RE_ST_HEAD, (uint8_t)RE_LK_XREFS, r->va);
        re_rb_puts(rb, ":");
        return re_rb_end(rb, (uint8_t)RE_ST_NONE, r->va);
    }
    re_rb_putf(rb, "%llX  ", (unsigned long long)r->va);
    if (r->kind == 0 && re_code_insn(&p->an->code, r->va, &in)) {
        re_itext_put(rb, p->an, &in, rb->a);
    } else {
        uint64_t off = 0;
        uint8_t v = 0;
        if (re_image_va2off(&p->an->image, r->va, &off) && re_rd8(p->an->image.bytes, off, &v))
            re_rb_putf(rb, "db 0x%02x", v);
        else
            re_rb_puts(rb, "db ?");
    }
    return re_rb_end(rb, (uint8_t)RE_ST_NONE, r->va);
}

re_rline_t re_pages_line(re_pages_t *p, size_t tab, size_t i, re_rb_t *rb, const re_func_t *f) {
    re_ptext_t t = {&p->names, p->an, f, p->text.line, p->text.n, f ? f->va : 0};
    switch (tab) {
        case RE_PG_GRAPH:
            return listing_line(p, i, rb);
        case RE_PG_CODE:
            return re_ptext_line(rb, &t, i);
        case RE_PG_HEX:
            return re_rows_hex(rb, p->an, p->hex_lo + i * 16u, p->hex_hi, p->hex_at);
        case RE_PG_TYPES:
            return re_rows_class(rb, p->an, &p->classes,
                                 RE_VEC_PTR(&p->class_rows, re_class_row_t, i));
        case RE_PG_IMPORTS:
            return re_rows_import(rb, p->an, i);
        case RE_PG_EXPORTS:
            return re_rows_export(rb, p->an, i);
        case RE_PG_XREFS:
            return re_rows_xref(rb, p->an, p->xref_at, i);
        default:
            return re_rows_string(rb, p->an, i);
    }
}

static const char *waiting(const re_pages_t *p, re_pass_t pass, const char *none) {
    const re_pass_stat_t *st = re_analysis_pass(p->an, pass);
    return st && st->ran ? none : "not known yet: the deep pass has not finished";
}

static void count(re_rb_t *rb, size_t n, const char *what, const char *many) {
    if (n)
        re_rb_putf(rb, "%zu %s%s", n, what, n == 1 ? "" : many);
    else
        re_rb_putf(rb, "no %s%s", what, many);
}

static void strings_head(const re_pages_t *p, size_t total, re_rb_t *rb) {
    uint64_t all = p->an->strs.ascii_count + p->an->strs.wide_count;
    if (!total) {
        re_rb_puts(rb, waiting(p, RE_PASS_STRINGS, "no strings"));
        return;
    }
    count(rb, total, "string", "s");
    if (all > total)
        re_rb_putf(rb, " of %llu, the rest is past the cap", (unsigned long long)all);
}

static void xrefs_head(const re_pages_t *p, size_t total, re_rb_t *rb) {
    if (!p->xref_at) {
        re_rb_puts(rb, "nothing chosen: press x on a name, or click an import or a string");
        return;
    }
    if (!total) {
        re_rb_puts(rb, waiting(p, RE_PASS_XREFS, "no references"));
        re_rb_puts(rb, ": ");
    } else {
        count(rb, total, "reference", "s");
        re_rb_puts(rb, " to ");
    }
    re_itext_addr(rb, p->an, p->xref_at);
}

void re_pages_head(re_pages_t *p, size_t tab, size_t total, re_rb_t *rb, const re_func_t *f) {
    char name[RE_TARGET_NAME] = "";
    switch (tab) {
        case RE_PG_HEX:
            if (total)
                re_rb_putf(rb, "%s  %llX to %llX", p->hex_name, (unsigned long long)p->hex_lo,
                           (unsigned long long)p->hex_hi);
            else
                re_rb_puts(rb, "no bytes: nothing is mapped at this address");
            return;
        case RE_PG_TYPES:
            count(rb, RE_VEC_LEN(&p->classes.vtables), "class table", "s");
            return;
        case RE_PG_IMPORTS:
            count(rb, total, "import", "s");
            return;
        case RE_PG_EXPORTS:
            count(rb, total, "export", "s");
            return;
        case RE_PG_XREFS:
            xrefs_head(p, total, rb);
            return;
        case RE_PG_STRINGS:
            strings_head(p, total, rb);
            return;
        default:
            break;
    }
    if (!f) {
        re_rb_puts(rb, "no function selected");
        return;
    }
    re_target_name(p->an, f->va, name);
    re_rb_putf(rb, "%s  %u bytes", name, (unsigned)f->size);
}

bool re_pages_row_of(re_pages_t *p, const re_func_t *f, uint64_t va, size_t *row) {
    size_t n = re_pages_total(p, RE_PG_GRAPH, f), lo = 0, hi = n;
    if (!f || !n || va < f->va || va >= f->va + (f->size ? f->size : 1u))
        return false;
    while (lo < hi) { // the first row past va
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_PTR(&p->rows, re_lrow_t, mid)->va <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    *row = lo - 1;
    return true;
}
