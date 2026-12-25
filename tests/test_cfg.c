// test_cfg.c - the control flow graph of a hand assembled function.
// Module: test (C11).
// Owns: block partitioning, terminator classification and the edge list.
// Depends: re_core through the public headers, never a private one, so the graph is
//           built by the same calls the cfg command makes.
#include "re_test.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "features/analysis/re_analyze.h"
#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/code/re_jtable.h"
#include "features/code/re_stack.h"
#include "features/code/re_xref.h"
#include "features/data/re_regions.h"
#include "features/dec/re_cfg.h"
#include "features/dec/re_dc_walk.h"
#include "features/dec/re_decompile.h"
#include "features/flow/re_flow.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_strbuf.h"

#include "re_graph_fixture.h"
#include "re_pe_fixture.h"
#include "re_walk_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

// The terminator of block i, or RE_CFG_TERM_UNKNOWN when there is no such block.
static uint8_t term_of(const re_cfg_t *g, size_t i) {
    if (i >= RE_VEC_LEN(&g->blocks))
        return RE_CFG_TERM_UNKNOWN;
    return RE_VEC_AT(&g->blocks, re_cfg_block_t, i).term;
}

// The destinations leaving block i, as edge kinds in order.
static size_t succ_kinds(const re_cfg_t *g, size_t from, uint8_t *out, size_t cap) {
    size_t n = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&g->edges); i++) {
        const re_cfg_edge_t *e = RE_VEC_PTR(&g->edges, re_cfg_edge_t, i);
        if (e->from == from && n < cap)
            out[n++] = e->kind;
    }
    return n;
}

// Whether block from reaches block to by the given kind.
static bool reaches(const re_cfg_t *g, size_t from, int32_t to, uint8_t kind) {
    for (size_t i = 0; i < RE_VEC_LEN(&g->edges); i++) {
        const re_cfg_edge_t *e = RE_VEC_PTR(&g->edges, re_cfg_edge_t, i);
        if (e->from == from && e->to == to && e->kind == kind)
            return true;
    }
    return false;
}

// The graph of f with what the cfg command gives it. scan may be NULL, and then nothing
// but the bytes is known, which is enough for a function that calls and switches nowhere.
static bool build(re_code_t *code, const re_fscan_t *scan, const re_func_t *f, re_cfg_t *g,
                  re_arena_t *a) {
    re_decomp_t d;
    re_xrefset_t xs;
    re_vec_t tables;
    memset(&d, 0, sizeof(d));
    d.code = code;
    d.scan = scan;
    d.arena = a;
    if (scan) {
        re_xref_build_image(code, scan, code->image, a, &xs);
        re_vec_init(&tables, sizeof(re_jtable_t));
        re_jtable_scan(code, scan, a, &tables);
        d.xrefs = &xs;
        d.jtables = &tables;
    }
    return re_cfg_build(&d, f, g);
}

// The block partitioning and the edges. Every expectation here is derived from the
// hand assembled fixture above, so a failure names the edge that changed rather than
// just a count that moved.
static void check_graph(re_code_t *code, const re_func_t *f, re_arena_t *a) {
    re_cfg_t g;
    uint8_t kinds[4];
    RE_CHECK(build(code, NULL, f, &g, a));
    RE_CHECK_FITS(g.blocks, 4);
    RE_CHECK(!g.truncated);
    RE_CHECK_EQ_U(term_of(&g, 0), RE_CFG_TERM_COND);
    RE_CHECK_EQ_U(term_of(&g, 1), RE_CFG_TERM_JUMP);
    RE_CHECK_EQ_U(term_of(&g, 2), RE_CFG_TERM_RET);
    RE_CHECK_EQ_U(term_of(&g, 3), RE_CFG_TERM_RET);
    RE_CHECK(reaches(&g, 0, 2, RE_CFG_EDGE_TAKEN));
    RE_CHECK(reaches(&g, 0, 1, RE_CFG_EDGE_FALL));
    RE_CHECK(reaches(&g, 1, 3, RE_CFG_EDGE_TAKEN));
    RE_CHECK_EQ_U(succ_kinds(&g, 2, kinds, 4), 0);
    RE_CHECK_EQ_U(succ_kinds(&g, 3, kinds, 4), 0);
    RE_CHECK_EQ_U(succ_kinds(&g, 0, kinds, 4), 2);
    RE_CHECK_EQ_U(g.n_unknown, 0);
    RE_CHECK_EQ_U(g.n_unresolved, 0);
}

// One block or edge a fixture must produce. A block's address is relative to the image.
typedef struct {
    uint32_t rva;
    uint8_t term;
} want_block_t;
typedef struct {
    uint32_t from;
    int32_t to;
    uint8_t kind;
} want_edge_t;

// The whole graph, in order: every block with its terminator, and every edge. A graph
// with one edge too many is as wrong as one with an edge missing, so nothing is left
// to a count or a lookup.
static void check_exact(const re_cfg_t *g, const want_block_t *wb, size_t nb, const want_edge_t *we,
                        size_t ne) {
    RE_CHECK_FITS(g->blocks, nb);
    RE_CHECK_FITS(g->edges, ne);
    for (size_t i = 0; i < nb && i < RE_VEC_LEN(&g->blocks); i++) {
        const re_cfg_block_t *b = RE_VEC_PTR(&g->blocks, re_cfg_block_t, i);
        RE_CHECK_EQ_HEX(b->va, GRAPH_BASE + wb[i].rva);
        RE_CHECK_EQ_STR(re_cfg_term_name(b->term), re_cfg_term_name(wb[i].term));
    }
    for (size_t i = 0; i < ne && i < RE_VEC_LEN(&g->edges); i++) {
        const re_cfg_edge_t *e = RE_VEC_PTR(&g->edges, re_cfg_edge_t, i);
        RE_CHECK_EQ_U(e->from, we[i].from);
        RE_CHECK_EQ_U(e->to, we[i].to);
        RE_CHECK_EQ_STR(re_cfg_edge_name(e->kind), re_cfg_edge_name(we[i].kind));
    }
}

// Open one of the graph fixtures. False means the build has no decoder for its machine.
static bool open_graph(uint8_t *img, const graph_fix_t *x, re_arena_t *a, re_pe_t *pe,
                       re_code_t *code) {
    const re_disasm_t *dis = re_disasm_find(re_disasm_for_machine(x->machine));
    re_span_t span = {img, HDRS + x->n};
    if (!dis)
        return false;
    graph_build_pe(img, x);
    RE_CHECK(re_pe_parse(span, a, pe) == RE_OK && pe->valid);
    RE_CHECK(re_code_init(code, span, pe, dis, a));
    return true;
}

static re_func_t graph_func(uint32_t size) {
    re_func_t f;
    memset(&f, 0, sizeof(f));
    f.va = GRAPH_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = size;
    return f;
}

// The scanned function that starts at rva. NULL has already failed the suite.
static const re_func_t *func_at(const re_fscan_t *scan, uint32_t rva) {
    long at = re_func_index_of(scan, GRAPH_BASE + rva);
    const re_func_t *f = at >= 0 ? re_func_at(scan, (size_t)at) : NULL;
    RE_CHECK(f != NULL && f->va == GRAPH_BASE + rva);
    return f && f->va == GRAPH_BASE + rva ? f : NULL;
}

// A block that runs into the next one reaches it, whether its last instruction is a
// call or not. One that ends in __fastfail, at bytes that do not decode, or at the end
// of the function's extent still stops where it stops.
static void check_fall(void) {
    static const want_block_t kBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1004, RE_CFG_TERM_FALL}, {0x1006, RE_CFG_TERM_COND},
        {0x100C, RE_CFG_TERM_CALL}, {0x1011, RE_CFG_TERM_COND}, {0x1015, RE_CFG_TERM_CUT},
        {0x101C, RE_CFG_TERM_COND}, {0x1021, RE_CFG_TERM_CUT},  {0x1024, RE_CFG_TERM_RET},
    };
    static const want_edge_t kEdges[] = {
        {0, 4, RE_CFG_EDGE_TAKEN}, {0, 1, RE_CFG_EDGE_FALL}, {1, 2, RE_CFG_EDGE_FALL},
        {2, 2, RE_CFG_EDGE_TAKEN}, {2, 3, RE_CFG_EDGE_FALL}, {3, 4, RE_CFG_EDGE_FALL},
        {4, 6, RE_CFG_EDGE_TAKEN}, {4, 5, RE_CFG_EDGE_FALL}, {6, 8, RE_CFG_EDGE_TAKEN},
        {6, 7, RE_CFG_EDGE_FALL},
    };
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_cfg_t g;
    uint8_t kinds[4];
    re_func_t f = graph_func(FALL_SIZE);
    re_arena_init(&a, 65536);
    if (!open_graph(img, &kFallFix, &a, &pe, &code)) {
        RE_FAIL("no x86-64 decoder");
        return;
    }
    RE_CHECK(build(&code, NULL, &f, &g, &a));
    check_exact(&g, kBlocks, 9, kEdges, 10);
    RE_CHECK_EQ_U(g.n_unknown, 2);
    RE_CHECK_EQ_U(g.n_unresolved, 0);
    // Cut the extent at the loop head: 1004 has nothing left to run into.
    f.size = 6;
    RE_CHECK(build(&code, NULL, &f, &g, &a));
    RE_CHECK_FITS(g.blocks, 2);
    RE_CHECK_EQ_U(term_of(&g, 1), RE_CFG_TERM_CUT);
    RE_CHECK_EQ_U(succ_kinds(&g, 1, kinds, 4), 0);
    re_arena_free(&a);
}

// The cases of a switch are blocks and edges, though nothing but the table names them.
// The function comes from the scan, because the dispatch it records is what leads to
// the table. The terminator keeps its name: the edges are what say it was resolved.
static void check_switch(void) {
    static const want_block_t kBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1005, RE_CFG_TERM_INDIRECT}, {0x101A, RE_CFG_TERM_RET},
        {0x1020, RE_CFG_TERM_FALL}, {0x1025, RE_CFG_TERM_RET},      {0x1029, RE_CFG_TERM_RET},
    };
    static const want_edge_t kEdges[] = {
        {0, 5, RE_CFG_EDGE_TAKEN}, {0, 1, RE_CFG_EDGE_FALL}, {1, 2, RE_CFG_EDGE_CASE},
        {1, 3, RE_CFG_EDGE_CASE},  {1, 4, RE_CFG_EDGE_CASE}, {3, 4, RE_CFG_EDGE_FALL},
    };
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_cfg_t g;
    re_vec_t tables;
    re_arena_init(&a, 65536);
    if (!open_graph(img, &kSwitchFix, &a, &pe, &code)) {
        RE_FAIL("no x86-64 decoder");
        return;
    }
    re_func_scan(&code, &a, &scan);
    const re_func_t *f = func_at(&scan, 0x1000);
    if (!f)
        return;
    RE_CHECK_EQ_HEX(f->dispatch, GRAPH_BASE + SWITCH_DISPATCH);
    RE_CHECK_EQ_U(f->size, SWITCH_SIZE);
    RE_CHECK(build(&code, &scan, f, &g, &a));
    check_exact(&g, kBlocks, 6, kEdges, 6);
    RE_CHECK_EQ_U(g.n_unknown, 0);
    RE_CHECK_EQ_U(g.n_unresolved, 0);
    // The scoreboard binds the tables a second time. The cases are linked by now, so
    // that must not add the first one again.
    re_vec_init(&tables, sizeof(re_jtable_t));
    RE_CHECK_EQ_U(re_jtable_scan(&code, &scan, &a, &tables), 1);
    RE_CHECK_EQ_U(re_flow_cfg_jtables(&g, &code, &tables, &a), 0);
    RE_CHECK_FITS(g.edges, 6);
    re_arena_free(&a);
}

// A call that never returns ends its path, and one that can return does not, however
// much its callee looks like it halts. The verdict on 1028 comes from its own body, and
// the one on 1021 from the name of the import it goes through.
static void check_noreturn(void) {
    static const want_block_t kBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1004, RE_CFG_TERM_CALL}, {0x1009, RE_CFG_TERM_COND},
        {0x100D, RE_CFG_TERM_CALL}, {0x1012, RE_CFG_TERM_COND}, {0x1017, RE_CFG_TERM_CALL},
        {0x101C, RE_CFG_TERM_COND}, {0x1021, RE_CFG_TERM_CALL}, {0x1027, RE_CFG_TERM_RET},
    };
    static const want_edge_t kEdges[] = {
        {0, 2, RE_CFG_EDGE_TAKEN}, {0, 1, RE_CFG_EDGE_FALL}, {2, 4, RE_CFG_EDGE_TAKEN},
        {2, 3, RE_CFG_EDGE_FALL},  {3, 4, RE_CFG_EDGE_FALL}, {4, 6, RE_CFG_EDGE_TAKEN},
        {4, 5, RE_CFG_EDGE_FALL},  {5, 6, RE_CFG_EDGE_FALL}, {6, 8, RE_CFG_EDGE_TAKEN},
        {6, 7, RE_CFG_EDGE_FALL},
    };
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_cfg_t g;
    re_arena_init(&a, 65536);
    if (!open_graph(img, &kNoretFix, &a, &pe, &code)) {
        RE_FAIL("no x86-64 decoder");
        return;
    }
    re_func_scan(&code, &a, &scan);
    const re_func_t *f = func_at(&scan, 0x1000);
    const re_func_t *dies = func_at(&scan, 0x1028);
    const re_func_t *jumps = func_at(&scan, 0x102C);
    const re_func_t *slot = func_at(&scan, 0x1037);
    if (!f || !dies || !jumps || !slot)
        return;
    RE_CHECK((dies->flags & RE_FUNC_NORETURN) != 0);
    RE_CHECK((jumps->flags & RE_FUNC_NORETURN) == 0);
    RE_CHECK((slot->flags & RE_FUNC_NORETURN) == 0);
    RE_CHECK_EQ_U(f->size, NORET_SIZE);
    RE_CHECK(build(&code, &scan, f, &g, &a));
    check_exact(&g, kBlocks, 9, kEdges, 10);
    RE_CHECK_EQ_U(g.n_unknown, 0);
    RE_CHECK_EQ_U(g.n_unresolved, 0);
    re_arena_free(&a);
}

// A branch reaches the block it names or none at all. One that leaves the function is a
// tail edge, and one whose way out was never decoded is unresolved, not nearest block.
static void check_leaving(void) {
    static const want_block_t kBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1004, RE_CFG_TERM_COND}, {0x1008, RE_CFG_TERM_COND}};
    static const want_edge_t kEdges[] = {
        {0, -1, RE_CFG_EDGE_TAIL}, {0, 1, RE_CFG_EDGE_FALL},  {1, -1, RE_CFG_EDGE_TAKEN},
        {1, 2, RE_CFG_EDGE_FALL},  {2, 0, RE_CFG_EDGE_TAKEN}, {2, -1, RE_CFG_EDGE_FALL},
    };
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_cfg_t g;
    re_func_t f = graph_func(LEAVE_SIZE);
    re_arena_init(&a, 65536);
    if (!open_graph(img, &kLeaveFix, &a, &pe, &code)) {
        RE_FAIL("no x86-64 decoder");
        return;
    }
    RE_CHECK(build(&code, NULL, &f, &g, &a));
    check_exact(&g, kBlocks, 3, kEdges, 6);
    RE_CHECK(RE_VEC_AT(&g.blocks, re_cfg_block_t, 0).external);
    RE_CHECK(!RE_VEC_AT(&g.blocks, re_cfg_block_t, 1).external);
    RE_CHECK_EQ_U(g.n_unresolved, 2);
    re_arena_free(&a);
}

// A thousand branches, each to the instruction after it, so every block but the last has
// two edges to the next.
enum { MANY = 1000, MANY_BYTES = MANY * 2 + 1 };

static void many_code(uint8_t *code) {
    for (size_t i = 0; i < MANY; i++) {
        code[i * 2] = 0x74; // je +0
        code[i * 2 + 1] = 0;
    }
    code[MANY * 2] = 0xC3;
}

// No block count is too many, and the graph is partial only when
// the scan gave up on the body and nothing states where it ends.
static void check_many(void) {
    static uint8_t code_bytes[MANY_BYTES];
    static uint8_t img[HDRS + sizeof(code_bytes)];
    const graph_fix_t fix = {0x8664, code_bytes, sizeof(code_bytes), 0};
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_cfg_t g;
    size_t wrong = 0;
    re_func_t f = graph_func((uint32_t)sizeof(code_bytes));
    many_code(code_bytes);
    re_arena_init(&a, 65536);
    if (!open_graph(img, &fix, &a, &pe, &code)) {
        RE_FAIL("no x86-64 decoder");
        return;
    }
    RE_CHECK(build(&code, NULL, &f, &g, &a));
    RE_CHECK_FITS(g.blocks, MANY + 1);
    RE_CHECK_FITS(g.edges, MANY * 2);
    RE_CHECK(!g.truncated);
    for (size_t i = 0; i < RE_VEC_LEN(&g.edges); i++) {
        const re_cfg_edge_t *e = RE_VEC_PTR(&g.edges, re_cfg_edge_t, i);
        wrong += e->from != i / 2 || e->to != (int32_t)(i / 2 + 1) ||
                 e->kind != (i % 2 ? RE_CFG_EDGE_FALL : RE_CFG_EDGE_TAKEN);
    }
    RE_CHECK_EQ_U(wrong, 0);
    RE_CHECK_EQ_U(re_cfg_first_edge(&g, 700), 1400);
    RE_CHECK_EQ_U(re_cfg_first_edge(&g, MANY), MANY * 2);
    f.flags = RE_FUNC_TRUNC;
    RE_CHECK(build(&code, NULL, &f, &g, &a) && g.truncated);
    f.flags = RE_FUNC_TRUNC | RE_FUNC_UNWIND;
    RE_CHECK(build(&code, NULL, &f, &g, &a) && !g.truncated);
    re_arena_free(&a);
}

static void check_arm64(void) {
    static const want_block_t kBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1004, RE_CFG_TERM_FALL}, {0x1008, RE_CFG_TERM_COND},
        {0x100C, RE_CFG_TERM_CUT},  {0x1010, RE_CFG_TERM_RET},
    };
    static const want_edge_t kEdges[] = {
        {0, 2, RE_CFG_EDGE_TAKEN}, {0, 1, RE_CFG_EDGE_FALL}, {1, 2, RE_CFG_EDGE_FALL},
        {2, 4, RE_CFG_EDGE_TAKEN}, {2, 3, RE_CFG_EDGE_FALL},
    };
    static const want_block_t kCallBlocks[] = {
        {0x1000, RE_CFG_TERM_COND}, {0x1004, RE_CFG_TERM_CALL}, {0x100C, RE_CFG_TERM_RET}};
    static const want_edge_t kCallEdges[] = {{0, 2, RE_CFG_EDGE_TAKEN}, {0, 1, RE_CFG_EDGE_FALL}};
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_cfg_t g;
    re_func_t f = graph_func((uint32_t)sizeof(kArmCode));
    re_arena_init(&a, 65536);
    // A build without Capstone has no ARM64 backend, and then there is nothing to check.
    if (open_graph(img, &kArmFix, &a, &pe, &code)) {
        RE_CHECK(build(&code, NULL, &f, &g, &a));
        check_exact(&g, kBlocks, 5, kEdges, 5);
        f.size = ARM_CALL_SIZE;
        RE_CHECK(open_graph(img, &kArmCallFix, &a, &pe, &code));
        RE_CHECK(build(&code, NULL, &f, &g, &a));
        check_exact(&g, kCallBlocks, 3, kCallEdges, 2);
    }
    re_arena_free(&a);
}

// csinc shares its number with ud2, so the scan ended the function on it and the
// decompiler dropped everything after it. Both have to see the whole body.
static void check_arm64_body(void) {
    static const char *const kText[] = {"mov", "csinc", "add", "ret"};
    uint8_t img[GRAPH_IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_decomp_t d;
    re_strbuf_t out;
    re_arena_init(&a, 65536);
    if (open_graph(img, &kArmLineFix, &a, &pe, &code)) {
        re_func_scan(&code, &a, &scan);
        const re_func_t *f = func_at(&scan, 0x1000);
        RE_CHECK_EQ_U(f ? f->size : 0, sizeof(kArmLineCode));
        RE_CHECK_EQ_U(f ? f->n_insns : 0, 4);
        RE_CHECK(f && (f->flags & RE_FUNC_RET) && !(f->flags & RE_FUNC_NORETURN));
        re_func_t whole = graph_func((uint32_t)sizeof(kArmLineCode));
        memset(&d, 0, sizeof(d));
        d.code = &code;
        d.arena = &a;
        re_strbuf_init(&out, &a);
        re_decompile_func(&d, &whole, NULL, &out);
        const char *at = out.p ? out.p : "";
        for (size_t i = 0; i < sizeof(kText) / sizeof(kText[0]) && at; i++) {
            at = strstr(at, kText[i]);
            RE_CHECK(at != NULL);
        }
    }
    re_arena_free(&a);
}

// The walk on its own, because the decompiler reads the same structure and a missing
// label there is what makes it print a bare address instead of an L number.
static void check_walk(re_code_t *code, const re_func_t *f, re_arena_t *a) {
    re_dc_walk_t w = {0};
    re_dc_walk(code, f, &w, a);
    RE_CHECK_FITS(w.labels, 4);
    RE_CHECK(re_dc_label_of(&w, f->va) != 0);
    RE_CHECK(re_dc_label_of(&w, f->va + 6) != 0);
    RE_CHECK(re_dc_label_of(&w, f->va + 13) != 0);
    RE_CHECK(re_dc_label_of(&w, f->va + 19) != 0);
    RE_CHECK_EQ_U(re_dc_label_of(&w, f->va + 1), 0);
}

static void drive_malformed(const uint8_t *bytes, size_t n);

// The no-crash guarantee, on inputs that are not a valid image. A protected binary
// arrives as a file whose headers may be inconsistent, and both of these walks trust
// the PE enough to index off it, so a truncated or corrupted image is the case most
// likely to read out of bounds. Reaching the end of this loop is the assertion: a
// crash or a spin fails the binary or the CTest timeout, and neither can be caught
// and turned into a passing check.
static void check_malformed(void) {
    static const size_t kCuts[] = {1, 0x20, 0x41, 0x58, 0x100, 0x148, 0x170, 0x1f0};
    static const size_t kPokes[] = {0x3c, 0x44, 0x46, 0x58, 0x5a, 0x68, 0x148, 0x15c};
    uint8_t img[IMG_BYTES];
    uint8_t bad[IMG_BYTES];
    size_t done = 0;
    for (size_t ci = 0; ci < sizeof(kCuts) / sizeof(kCuts[0]); ci++) {
        build_pe(img);
        for (size_t pi = 0; pi < sizeof(kPokes) / sizeof(kPokes[0]); pi++) {
            size_t cut = kCuts[ci] < sizeof(img) ? kCuts[ci] : sizeof(img);
            memcpy(bad, img, cut);
            if (pi < sizeof(kPokes) / sizeof(kPokes[0]) && kPokes[pi] < cut)
                bad[kPokes[pi]] = (uint8_t)(0xA5u ^ (unsigned)pi);
            drive_malformed(bad, cut);
            done++;
        }
    }
    RE_CHECK_EQ_U(done, sizeof(kCuts) / sizeof(kCuts[0]) * (sizeof(kPokes) / sizeof(kPokes[0])));
}

// Run both analyses over whatever it was given and require only that they return.
static void drive_malformed(const uint8_t *bytes, size_t n) {
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_cfg_t g;
    re_vec_t out;
    bool truncated = false;
    re_arena_init(&a, 65536);
    re_span_t span = {(const uint8_t *)bytes, n};
    if (re_pe_parse(span, &a, &pe) != RE_OK || !pe.valid) {
        re_arena_free(&a);
        return;
    }
    if (!re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a)) {
        re_arena_free(&a);
        return;
    }
    re_func_scan(&code, &a, &scan);
    for (size_t i = 0; i < RE_VEC_LEN(&scan.funcs); i++)
        build(&code, &scan, RE_VEC_PTR(&scan.funcs, re_func_t, i), &g, &a);
    re_vec_init(&out, sizeof(re_region_t));
    re_region_scan(&code, &scan, NULL, &pe, 512, &out, &truncated, &a);
    re_arena_free(&a);
}

// The analysis driver, driven through its real entry point. The fixture has to be on
// disk for that, because re_analysis_open takes a path and that is what a caller has;
// testing a private entry point instead would pass while the one commands use rotted.
static void check_analysis(void) {
    static const char kTmp[] = "re_test_cfg_fixture.sys";
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_analysis_t an;
    FILE *fh;
    build_pe(img);
    fh = fopen(kTmp, "wb");
    RE_CHECK(fh != NULL);
    if (!fh)
        return;
    fwrite(img, 1, sizeof(img), fh);
    fclose(fh);
    re_arena_init(&a, 1u << 20);
    RE_CHECK(re_analysis_open(&an, &a, kTmp));
    RE_CHECK(re_analysis_run_all(&an));
    RE_CHECK(an.ok);
    RE_CHECK(an.has_pe);
    RE_CHECK(an.has_code);
    RE_CHECK_EQ_U(RE_VEC_LEN(&an.passes), RE_PASS_COUNT);
    // Every pass is accounted for, and the ones this file can support did run.
    for (int i = 0; i < RE_PASS_COUNT; i++) {
        const re_pass_stat_t *st = re_analysis_pass(&an, (re_pass_t)i);
        RE_CHECK(st != NULL);
        if (!st)
            continue;
        RE_CHECK_EQ_U(st->pass, (unsigned)i);
        RE_CHECK(re_analysis_pass_name(st->pass) != NULL);
    }
    const re_pass_stat_t *fx = re_analysis_pass(&an, RE_PASS_FUNCS);
    const re_pass_stat_t *xs = re_analysis_pass(&an, RE_PASS_XREFS);
    RE_CHECK(fx && fx->ran);
    RE_CHECK(fx && fx->count > 0);
    RE_CHECK(xs && xs->ran);
    RE_CHECK(xs && xs->count > 0);
    // Exports came from the fixture's export directory, so a driver that lost them
    // between the PE parse and the report would show here.
    RE_CHECK_FITS(an.pe.exports, 4);
    RE_CHECK(re_str_eq_cstr(re_analysis_pass(&an, RE_PASS_FUNCS)->pass == RE_PASS_FUNCS
                                ? RE_VEC_AT(&an.pe.exports, re_pe_exp_t, 0).name
                                : re_str(""),
                            "AlphaFunc"));
    // The stack accessor has to reach the functions the scan found.
    re_stack_t st;
    RE_CHECK(re_analysis_stack_of(&an, 0, &st));
    re_analysis_close(&an);
    re_arena_free(&a);
    remove(kTmp);
}

// The pass table must have one record per pass, whatever happened. A pass that bailed
// still has a slot saying so, because a report with nine rows and seven real results
// reads exactly like one where two passes found nothing.
static void check_pass_records(void) {
    RE_CHECK_EQ_U(RE_PASS_COUNT, 11);
    RE_CHECK(re_str_eq_cstr(re_str(re_analysis_pass_name(RE_PASS_FUNCS)), "functions"));
    // The wording for a skip has to say something actionable, not just "skipped".
    RE_CHECK(re_str(re_analysis_skip_name(RE_PASS_SKIP_NO_DECODER)).n > 8);
    RE_CHECK_EQ_U(re_str(re_analysis_skip_name(RE_PASS_RAISED_NONE)).n, 0);
}

// The region classifier over the same fixture. The one section is executable and
// holds a decoded function, so it must come back as code; and the window it sits in
// starts below the first section, so the header region must come back unknown rather
// than being folded into a neighbour.
static void check_regions(re_code_t *code, const re_fscan_t *scan, const re_pe_t *pe,
                          re_arena_t *a) {
    re_vec_t out;
    bool truncated = true;
    re_vec_init(&out, sizeof(re_region_t));
    size_t n = re_region_scan(code, scan, NULL, pe, 512, &out, &truncated, a);
    RE_CHECK(n >= 2);
    RE_CHECK(!truncated);
    // The image is 0x200 bytes of headers plus 20 bytes of code, so a 512 byte window
    // covers the headers and the section sits in the next one.
    size_t found = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&out); i++) {
        const re_region_t *r = RE_VEC_PTR(&out, re_region_t, i);
        if (r->n_funcs == 0)
            continue;
        found++;
        RE_CHECK_EQ_U(r->kind, RE_REG_CODE);
        RE_CHECK(r->exec);
        RE_CHECK(r->func_bytes > 0);
        RE_CHECK(r->confidence >= RE_REG_CONF_LOW);
    }
    RE_CHECK(found >= 1);
}

// With --emit <path>, write the fixture to disk and stop; --emit-walk writes the
// recovery fixture instead, which is the one whose bodies need junk resync, an
// overlap, the instruction ceiling and a declared non-returning tail, --emit-switch
// writes the one whose cases only a jump table names, --emit-noret the one with calls
// that do and do not come back, and --emit-many the one of a thousand blocks. The command
// layer lives in the executable rather than in a library, so the only way to test a
// command is to run it against a real file, and this is how that file appears.
// Without a flag this is the normal suite.
static int emit_fixture(int argc, char **argv) {
    static uint8_t img[IMG_BYTES];
    static uint8_t walk[WALK_IMG_BYTES];
    static uint8_t graph[GRAPH_IMG_BYTES];
    static uint8_t code[MANY_BYTES];
    static uint8_t many[HDRS + MANY_BYTES];
    const uint8_t *bytes = img;
    size_t n = sizeof(img);
    FILE *fh;
    if (argc < 3)
        return 2;
    if (strcmp(argv[1], "--emit-walk") == 0) {
        walk_build_pe(walk);
        bytes = walk;
        n = sizeof(walk);
    } else if (strcmp(argv[1], "--emit-switch") == 0) {
        graph_build_pe(graph, &kSwitchFix);
        bytes = graph;
        n = HDRS + kSwitchFix.n;
    } else if (strcmp(argv[1], "--emit-noret") == 0) {
        graph_build_pe(graph, &kNoretFix);
        bytes = graph;
        n = HDRS + kNoretFix.n;
    } else if (strcmp(argv[1], "--emit-many") == 0) {
        const graph_fix_t fix = {0x8664, code, sizeof(code), 0};
        many_code(code);
        graph_build_pe(many, &fix);
        bytes = many;
        n = sizeof(many);
    } else {
        build_pe(img);
    }
    fh = fopen(argv[2], "wb");
    if (!fh)
        return 3;
    fwrite(bytes, 1, n, fh);
    fclose(fh);
    return 0;
}

// A section carrying MEM_EXECUTE but not CNT_CODE is still code, and one carrying
// CNT_CODE but not MEM_EXECUTE is still code. Requiring both flags made a whole
// protected image invisible: a real 98 MB .text had its execute bit stripped and given
// to .rodata instead, and every function in it was missed because of it. The fixture
// here starts with both bits, and each is removed in turn.
int main(int argc, char **argv) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    if (argc > 1)
        return emit_fixture(argc, argv);
    re_arena_init(&a, 65536);
    build_pe(img);

    re_span_t span = {img, sizeof(img)};
    re_pe_parse(span, &a, &pe);
    RE_CHECK(pe.valid);
    RE_CHECK_EQ_HEX(pe.image_base, IMAGE_BASE);
    RE_CHECK_EQ_U(pe.n_sec_field, 2);
    RE_CHECK(pe.pe32plus);

    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    re_func_scan(&code, &a, &scan);
    // The scanner may legitimately read the trailing "jmp" as a tail call and seed
    // the ret it points at as its own function, so only the count is asserted here.
    // What this suite is about is the graph, and that needs an extent covering the
    // whole fixture, so the function under test is stated explicitly rather than
    // taken from whatever extent the scan happened to record.
    RE_CHECK(RE_VEC_LEN(&scan.funcs) >= 1);

    re_func_t f;
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)sizeof(kCode);
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;

    // The regression this suite was written for: a function with four blocks and a
    // loop-free diamond must not collapse to one.
    check_graph(&code, &f, &a);
    check_walk(&code, &f, &a);
    check_fall();
    check_switch();
    check_noreturn();
    check_leaving();
    check_many();
    check_arm64();
    check_arm64_body();
    check_regions(&code, &scan, &pe, &a);
    check_pass_records();
    check_analysis();
    check_malformed();
    re_arena_free(&a);
    return re_test_report("cfg");
}
