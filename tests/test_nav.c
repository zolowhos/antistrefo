// test_nav.c - lines with links, hit testing, the way back, and links in pseudo-code.
// Module: test (C11).
// Owns: the pure half of following: no screen, no keys, and no function graph drawn.
// Depends: re_test, re_view_fixture for a file to resolve names in, cli/screen/nav.
#include "re_test.h"
#include "re_view_fixture.h"

#include "features/dec/graph/re_fgraph.h"
#include "cli/screen/nav/re_hist.h"
#include "cli/screen/nav/re_itext.h"
#include "cli/screen/nav/re_links.h"
#include "cli/screen/nav/re_ptext.h"
#include "cli/screen/nav/re_rline.h"

int re_test_count = 0;
int re_test_fail = 0;

static const char kBin[] = "re_test_nav_fixture.dll";

static void test_line_builder(re_arena_t *a) {
    re_rb_t rb;
    re_rb_init(&rb, a);
    re_rb_puts(&rb, "call ");
    re_rb_span(&rb, "f", 1, 1, (uint8_t)RE_LK_ADDR, 0x10);
    re_rb_puts(&rb, "\t\x01\xC3");
    re_rb_span(&rb, "note", 4, 2, (uint8_t)RE_LK_NONE, 0);
    re_rb_span(&rb, "", 0, 2, (uint8_t)RE_LK_ADDR, 0x20);
    size_t at = rb.b.len;
    re_rb_putf(&rb, "%s+%u", "g", 7u);
    re_rb_mark(&rb, at, 3, (uint8_t)RE_LK_XREFS, 0x30);
    re_rline_t l = re_rb_end(&rb, 0, 0x1234);
    // A control byte would move the pane, so it is shown as something with a width.
    RE_CHECK_EQ_STR(l.text, "call f???noteg+7");
    RE_CHECK_EQ_U(l.n, 16);
    RE_CHECK_EQ_HEX(l.va, 0x1234);
    RE_CHECK_EQ_U(l.n_span, 3);
    RE_CHECK_EQ_U(re_rline_links(&l), 2); // colour alone is not a link, nor is no text
    RE_CHECK_EQ_HEX(re_rline_link(&l, 0)->va, 0x10);
    RE_CHECK_EQ_U(re_rline_link(&l, 0)->col, 5);
    RE_CHECK_EQ_HEX(re_rline_link(&l, 1)->va, 0x30);
    RE_CHECK_EQ_U(re_rline_link(&l, 1)->col, 13);
    RE_CHECK_EQ_U(re_rline_link(&l, 1)->n, 3);
    RE_CHECK(re_rline_link(&l, 2) == NULL);
    // The next line starts empty, and the first keeps its text.
    re_rb_puts(&rb, "next");
    re_rline_t m = re_rb_end(&rb, 0, 0);
    RE_CHECK_EQ_STR(m.text, "next");
    RE_CHECK_EQ_U(m.n_span, 0);
    RE_CHECK_EQ_STR(l.text, "call f???noteg+7");
}

// A name can be megabytes. What does not fit is cut, and no span points past the text.
static void test_line_limits(re_arena_t *a) {
    static char big[3000];
    re_rb_t rb;
    memset(big, 'x', sizeof(big));
    re_rb_init(&rb, a);
    re_rb_puts(&rb, "ab");
    re_rb_span(&rb, big, sizeof(big), 1, (uint8_t)RE_LK_ADDR, 1);
    re_rb_span(&rb, "gone", 4, 1, (uint8_t)RE_LK_ADDR, 2);
    re_rline_t l = re_rb_end(&rb, 0, 0);
    RE_CHECK_EQ_U(l.n, RE_RLINE_COLS);
    RE_CHECK_EQ_U(re_rline_links(&l), 1);
    RE_CHECK_EQ_U((size_t)l.span[0].col + l.span[0].n, l.n);
    for (size_t i = 0; i < RE_RLINE_SPANS + 5u; i++)
        re_rb_span(&rb, "s", 1, 1, (uint8_t)RE_LK_ADDR, i + 1u);
    l = re_rb_end(&rb, 0, 0);
    RE_CHECK_EQ_U(l.n, RE_RLINE_SPANS + 5u); // the text is all there
    RE_CHECK_EQ_U(re_rline_links(&l), RE_RLINE_SPANS);
}

static re_hit_t hit(re_hit_kind_t kind, uint16_t row, uint16_t col, uint16_t w, uint16_t h) {
    re_hit_t x;
    memset(&x, 0, sizeof(x));
    x.kind = (uint8_t)kind;
    x.row = row;
    x.col = col;
    x.w = w;
    x.h = h;
    return x;
}

static void test_hits(re_arena_t *a) {
    re_links_t *t = re_arena_calloc(a, 1, sizeof(*t));
    RE_CHECK(t != NULL);
    if (!t)
        return;
    re_hit_t box = hit(RE_HIT_BLOCK, 10, 20, 30, 5), line = hit(RE_HIT_LINE, 11, 21, 28, 1),
             link = hit(RE_HIT_LINK, 11, 26, 4, 1);
    link.va = 0x1000;
    link.ord = 1;
    RE_CHECK(re_links_at(t, 0, 0) == NULL);
    RE_CHECK(re_links_add(t, &box) && re_links_add(t, &line) && re_links_add(t, &link));
    // The last one added is on top, and the edges of each belong to it and end with it.
    RE_CHECK_EQ_U(re_links_at(t, 10, 20)->kind, RE_HIT_BLOCK);
    RE_CHECK_EQ_U(re_links_at(t, 14, 49)->kind, RE_HIT_BLOCK);
    RE_CHECK_EQ_U(re_links_at(t, 11, 20)->kind, RE_HIT_BLOCK);
    RE_CHECK_EQ_U(re_links_at(t, 11, 25)->kind, RE_HIT_LINE);
    RE_CHECK_EQ_U(re_links_at(t, 11, 26)->kind, RE_HIT_LINK);
    RE_CHECK_EQ_U(re_links_at(t, 11, 29)->kind, RE_HIT_LINK);
    RE_CHECK_EQ_U(re_links_at(t, 11, 30)->kind, RE_HIT_LINE);
    RE_CHECK(re_links_at(t, 9, 20) == NULL && re_links_at(t, 15, 20) == NULL);
    RE_CHECK(re_links_at(t, 10, 19) == NULL && re_links_at(t, 10, 50) == NULL);
    // The same link drawn elsewhere is still the same link. Its neighbour is not.
    re_hit_t moved = link, other = link;
    moved.row = 3;
    other.ord = 2;
    RE_CHECK(re_hit_same(&link, &moved));
    RE_CHECK(!re_hit_same(&link, &other));
    RE_CHECK(!re_hit_same(&link, &line));
    // Nothing is clickable that was not there: an empty rectangle, or one past the table.
    re_links_clear(t);
    RE_CHECK(re_links_at(t, 11, 26) == NULL);
    re_hit_t none = hit(RE_HIT_LINK, 1, 1, 0, 1);
    (void)re_links_add(t, &none);
    RE_CHECK(re_links_at(t, 1, 1) == NULL);
    re_links_clear(t);
    for (size_t i = 0; i < RE_LINKS_MAX; i++)
        RE_CHECK(re_links_add(t, &line));
    RE_CHECK(!t->full);
    RE_CHECK(!re_links_add(t, &link));
    RE_CHECK(t->full);
    RE_CHECK_EQ_U(re_links_at(t, 11, 26)->kind, RE_HIT_LINE);
}

static re_loc_t loc(uint64_t at) {
    re_loc_t l;
    memset(&l, 0, sizeof(l));
    l.func = at & ~0xFFull;
    l.at = at;
    return l;
}

static void test_history(void) {
    static re_hist_t h;
    re_loc_t a = loc(0x100), b = loc(0x200), c = loc(0x300), d = loc(0x400), to;
    re_hist_clear(&h);
    RE_CHECK(!re_hist_back(&h, &a, &to) && !re_hist_forward(&h, &a, &to));
    re_hist_push(&h, &a); // a -> b -> c
    re_hist_push(&h, &b);
    RE_CHECK(re_hist_back(&h, &c, &to));
    RE_CHECK_EQ_HEX(to.at, 0x200);
    RE_CHECK(re_hist_back(&h, &b, &to));
    RE_CHECK_EQ_HEX(to.at, 0x100);
    RE_CHECK(!re_hist_back(&h, &a, &to));
    RE_CHECK(re_hist_forward(&h, &a, &to));
    RE_CHECK_EQ_HEX(to.at, 0x200);
    RE_CHECK(re_hist_forward(&h, &b, &to));
    RE_CHECK_EQ_HEX(to.at, 0x300);
    RE_CHECK(!re_hist_forward(&h, &c, &to));
    // Going somewhere new from the middle drops what was ahead.
    RE_CHECK(re_hist_back(&h, &c, &to));
    re_hist_push(&h, &b); // from b to d
    RE_CHECK(!re_hist_forward(&h, &d, &to));
    RE_CHECK(re_hist_back(&h, &d, &to));
    RE_CHECK_EQ_HEX(to.at, 0x200);
    RE_CHECK(re_hist_back(&h, &b, &to));
    RE_CHECK_EQ_HEX(to.at, 0x100);
    // Leaving the same place twice is one step back.
    re_hist_clear(&h);
    re_hist_push(&h, &a);
    re_hist_push(&h, &a);
    RE_CHECK_EQ_U(h.n_back, 1);
    // A full history forgets its oldest place, not its newest.
    re_hist_clear(&h);
    for (uint64_t i = 1; i <= RE_HIST_MAX + 3u; i++) {
        re_loc_t l = loc(i * 0x1000u);
        re_hist_push(&h, &l);
    }
    size_t steps = 0;
    uint64_t first = 0, last = 0;
    for (re_loc_t now = d; re_hist_back(&h, &now, &to); now = to) {
        first = steps++ ? first : to.at;
        last = to.at;
    }
    RE_CHECK_EQ_U(steps, RE_HIST_MAX);
    RE_CHECK_EQ_HEX(first, (RE_HIST_MAX + 3u) * 0x1000u);
    RE_CHECK_EQ_HEX(last, 4u * 0x1000u);
}

static bool open_bin(re_analysis_t *an, re_arena_t *a) {
    static uint8_t img[VIEW_IMG_BYTES];
    view_build_pe(img);
    FILE *fh = fopen(kBin, "wb");
    if (!fh)
        return false;
    size_t n = fwrite(img, 1, sizeof(img), fh);
    fclose(fh);
    return n == sizeof(img) && re_analysis_open(an, a, kBin) &&
           re_analysis_ensure(an, RE_PASS_STRINGS);
}

// The links of one line of a body, as "word=target" pairs.
static const char *links_of(re_arena_t *a, const re_ptext_t *p, size_t i) {
    re_rb_t rb;
    re_strbuf_t out;
    re_rb_init(&rb, a);
    re_strbuf_init(&out, a);
    re_rline_t l = re_ptext_line(&rb, p, i);
    RE_CHECK_EQ_STR(l.text, p->line[i]); // only colours and links are added
    for (size_t k = 0; k < re_rline_links(&l); k++) {
        const re_lspan_t *s = re_rline_link(&l, k);
        re_strbuf_appendf(&out, "%s%.*s=%llx", k ? " " : "", (int)s->n, l.text + s->col,
                          (unsigned long long)s->va);
    }
    re_strbuf_putc(&out, '\0');
    return out.p;
}

static void test_pseudo_links(re_arena_t *a, const re_analysis_t *an) {
    static const char *const kBody[] = {
        "// Start @ 0x140001000, calls Pick",
        "int Start(void)",
        "{",
        "    v1 = sub_140001040(0x140001040);",
        "    Sleep(\"Pick said \\\" Pick\", 'x');",
        "    __imp_Sleep(1); // Pick",
        "    if (Picky || myPick || Pick(Greeting)) goto L_2;",
        "    goto nowhere;",
        "    sub_150000000(sub_14000104, sub_140001040_2, sub_140001040x);",
        "L_2:",
        "    return Start;",
        "}"};
    re_nameidx_t x;
    memset(&x, 0, sizeof(x));
    re_nameidx_build(&x, an);
    re_ptext_t p = {&x,
                    an,
                    re_func_at(&an->scan, (size_t)re_target_func(&an->scan, VIEW_START)),
                    kBody,
                    sizeof(kBody) / sizeof(kBody[0]),
                    VIEW_START};
    RE_CHECK_EQ_STR(links_of(a, &p, 0), "");
    RE_CHECK_EQ_STR(links_of(a, &p, 1), ""); // its own name leads nowhere new
    RE_CHECK_EQ_STR(links_of(a, &p, 3), "sub_140001040=140001040");
    RE_CHECK_EQ_STR(links_of(a, &p, 4), "Sleep=140002000");
    RE_CHECK_EQ_STR(links_of(a, &p, 5), "__imp_Sleep=140002000");
    // A name inside a longer word is not that name.
    RE_CHECK_EQ_STR(links_of(a, &p, 6), "Pick=140001060 Greeting=140002100 L_2=9");
    RE_CHECK_EQ_STR(links_of(a, &p, 7), "");
    RE_CHECK_EQ_STR(links_of(a, &p, 8), "");
    RE_CHECK_EQ_U(re_ptext_label(kBody, p.n, "L_2", 3), 9);
    RE_CHECK(re_ptext_label(kBody, p.n, "L_", 2) < 0);
    re_nameidx_free(&x);
}

static const char *insn_text(re_arena_t *a, const re_analysis_t *an, uint64_t va, uint64_t *to) {
    re_rb_t rb;
    re_insn_t in;
    re_rb_init(&rb, a);
    RE_CHECK(re_code_insn(&an->code, va, &in));
    re_itext_put(&rb, an, &in, a);
    re_rline_t l = re_rb_end(&rb, 0, va);
    *to = re_rline_links(&l) ? re_rline_link(&l, 0)->va : 0;
    return l.text;
}

static void test_insn_links(re_arena_t *a, const re_analysis_t *an) {
    uint64_t to = 0;
    RE_CHECK_EQ_STR(insn_text(a, an, VIEW_AFTER, &to), "call sub_140001040");
    RE_CHECK_EQ_HEX(to, VIEW_HELPER);
    RE_CHECK_EQ_STR(insn_text(a, an, VIEW_BASE + 0x100Bu, &to), "jl loc_140001006");
    RE_CHECK_EQ_HEX(to, VIEW_LOOP);
    RE_CHECK_EQ_STR(insn_text(a, an, VIEW_LEA, &to),
                    "lea rcx, [Greeting]  ; \"hello from the fixture\"");
    RE_CHECK_EQ_HEX(to, VIEW_TEXT_VA);
    // A plain number is a number, and a register is not a target.
    RE_CHECK_EQ_STR(insn_text(a, an, VIEW_START, &to), "sub rsp, 0x28");
    RE_CHECK_EQ_HEX(to, 0);
    RE_CHECK_EQ_STR(insn_text(a, an, VIEW_ODD, &to), "jmp rax");
    RE_CHECK_EQ_HEX(to, 0);
}

static bool graph_of(re_fgraph_t *g, re_arena_t *a, re_analysis_t *an, uint64_t va, size_t cap) {
    re_decomp_t d;
    memset(&d, 0, sizeof(d));
    d.code = &an->code;
    d.xrefs = &an->xs;
    d.jtables = &an->jtables;
    d.scan = &an->scan;
    d.arena = a;
    return re_fgraph_build(&d, re_func_at(&an->scan, (size_t)re_target_func(&an->scan, va)), cap, a,
                           g);
}

// The edges as "from>to" with a letter for the kind, addresses as offsets in the image.
static const char *edges_of(re_arena_t *a, const re_fgraph_t *g) {
    re_strbuf_t out;
    re_strbuf_init(&out, a);
    for (size_t i = 0; i < RE_VEC_LEN(&g->edges); i++) {
        const re_fg_edge_t *e = RE_VEC_PTR(&g->edges, re_fg_edge_t, i);
        re_strbuf_appendf(
            &out, "%s%llx%c%llx", i ? " " : "",
            (unsigned long long)(RE_VEC_PTR(&g->blocks, re_fg_block_t, e->from)->va - VIEW_BASE),
            "jtfs"[e->kind],
            (unsigned long long)(RE_VEC_PTR(&g->blocks, re_fg_block_t, e->to)->va - VIEW_BASE));
        if (e->kind == (uint8_t)RE_FG_CASE)
            re_strbuf_appendf(&out, "*%u", (unsigned)e->n_case);
    }
    re_strbuf_putc(&out, '\0');
    return out.p;
}

static void test_function_graph(re_arena_t *a, re_analysis_t *an) {
    re_fgraph_t g;
    RE_CHECK(graph_of(&g, a, an, VIEW_START, 0));
    // Running into the loop is an edge although no instruction there is a branch.
    RE_CHECK_EQ_STR(edges_of(a, &g), "1000j1006 1006t1006 1006f100d");
    RE_CHECK_EQ_U(RE_VEC_PTR(&g.blocks, re_fg_block_t, 2)->ending, RE_FG_END_RET);
    RE_CHECK_EQ_U(re_fgraph_block_of(&g, VIEW_CALL_PICK), 2);
    RE_CHECK_EQ_U(re_fgraph_block_of(&g, VIEW_CALL_PICK + 2u), 2);
    RE_CHECK(re_fgraph_block_of(&g, VIEW_HELPER) < 0);
    RE_CHECK(re_fgraph_block_of(&g, VIEW_START - 1u) < 0);
    RE_CHECK(!g.truncated);

    RE_CHECK(graph_of(&g, a, an, VIEW_PICK, 0));
    RE_CHECK_EQ_STR(edges_of(a, &g), "1060t108d 1060f1065 1065s107b*1 1065s1081*1 1065s1087*2");

    RE_CHECK(graph_of(&g, a, an, VIEW_ODD, 0));
    RE_CHECK_EQ_STR(edges_of(a, &g), "");
    RE_CHECK_EQ_U(RE_VEC_PTR(&g.blocks, re_fg_block_t, 0)->ending, RE_FG_END_UNKNOWN);

    // At the cap the nearest blocks stay, and each says how many ways out it lost.
    RE_CHECK(graph_of(&g, a, an, VIEW_PICK, 3));
    RE_CHECK(g.truncated);
    RE_CHECK_EQ_U(g.n_all, 6);
    RE_CHECK_EQ_U(RE_VEC_LEN(&g.blocks), 3);
    RE_CHECK_EQ_STR(edges_of(a, &g), "1060t108d 1060f1065");
    RE_CHECK_EQ_U(RE_VEC_PTR(&g.blocks, re_fg_block_t, 1)->lost, 3);
    RE_CHECK_EQ_U(RE_VEC_PTR(&g.blocks, re_fg_block_t, 0)->lost, 0);
}

int main(void) {
    re_arena_t a;
    re_analysis_t an;
    re_arena_init(&a, 0);
    test_line_builder(&a);
    test_line_limits(&a);
    test_hits(&a);
    test_history();
    if (open_bin(&an, &a)) {
        test_pseudo_links(&a, &an);
        test_insn_links(&a, &an);
        test_function_graph(&a, &an);
        re_analysis_close(&an);
    } else {
        RE_FAIL("the fixture did not open");
    }
    remove(kBin);
    re_arena_free(&a);
    return re_test_report("nav");
}
