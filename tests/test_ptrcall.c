// test_ptrcall.c - calls through a pointer: the certain targets, and the ones left open.
// Module: test (C11).
// Owns: imports kept in registers, guard helpers, fixed slots, GetProcAddress, refusals.
// Depends: re_ptrcall, re_score, re_decompile, re_img_fixture.h. Each proof has a near miss.
#include "re_test.h"

#include "features/analysis/re_score.h"
#include "features/code/re_jtable.h"
#include "features/code/re_stack.h"
#include "features/code/re_xref.h"
#include "features/dec/re_decompile.h"
#include "features/flow/ptr/re_ptrcall.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define BASE 0x140000000ull
#define LEAF 0x1080u
#define HELPER 0x10A0u
#define FN(i) (0x1100u + (uint32_t)(i) * 0x40u)
#define SLEEP 0x4000u
#define LOOKUP 0x4008u
#define DELAYED 0x4010u
#define WRITABLE 0x4100u
#define CHECK_SLOT 0x2A00u
#define DISPATCH 0x2A08u
#define FIXED 0x2B00u
#define PLAIN_TEXT 0x2900u
#define ODD_TEXT 0x2940u
#define N_FN 22u
#define OPEN "?"
#define NOT_ONE NULL

typedef struct {
    uint32_t at;
    uint32_t to;
    const char *name;
} want_t;

static ti_t t;
static want_t want[N_FN];
static uint32_t len[N_FN];

static uint32_t rel(uint32_t at, const char *hex, uint32_t to) {
    at = ti_hex(&t, at, hex);
    ti_put(&t, at, to - (at + 4), 4);
    return at + 4;
}

static uint32_t enter(unsigned i) {
    return ti_hex(&t, FN(i), "53 4883ec20");
}

static void leave(unsigned i, uint32_t at, const char *name, uint32_t to, const char *call) {
    want_t w = {at, to, name};
    want[i] = w;
    len[i] = ti_hex(&t, ti_hex(&t, at, call), "4883c420 5b c3") - FN(i);
}

static void leave_rel(unsigned i, uint32_t at, const char *name, uint32_t to, const char *op,
                      uint32_t dest) {
    want_t w = {at, to, name};
    want[i] = w;
    len[i] = ti_hex(&t, rel(at, op, dest), "4883c420 5b c3") - FN(i);
}

static void put_tables(void) {
    ti_dir(&t, 1, 0x5000, 40);
    ti_put(&t, 0x5000, 0x5100, 4);
    ti_put(&t, 0x500C, 0x5200, 4);
    ti_put(&t, 0x5010, SLEEP, 4);
    ti_text(&t, 0x5200, "KERNEL32.dll");
    for (unsigned i = 0; i < 3; i++) {
        static const char *const kName[3] = {"Sleep", "GetProcAddress", "OpenLater"};
        ti_put(&t, 0x5100 + i * 8, 0x5240 + i * 0x40, 8);
        ti_put(&t, SLEEP + i * 8, 0x5240 + i * 0x40, 8);
        ti_text(&t, 0x5242 + i * 0x40, kName[i]);
    }
    ti_put(&t, DELAYED, BASE + LEAF, 8);
    ti_dir(&t, 10, 0x2800, 0x130);
    ti_put(&t, 0x2800, 0x130, 4);
    ti_put(&t, 0x2870, BASE + CHECK_SLOT, 8);
    ti_put(&t, 0x2878, BASE + DISPATCH, 8);
    ti_put(&t, CHECK_SLOT, BASE + LEAF, 8);
    ti_put(&t, DISPATCH, BASE + HELPER, 8);
    ti_put(&t, FIXED, BASE + LEAF, 8);
    ti_put(&t, WRITABLE, BASE + LEAF, 8);
    ti_text(&t, PLAIN_TEXT, "MessageBoxW");
    ti_text(&t, ODD_TEXT, "not a name");
}

static void put_function(unsigned n, uint32_t at, uint32_t size, uint32_t unwind) {
    ti_put(&t, 0x5400 + n * 12, at, 4);
    ti_put(&t, 0x5404 + n * 12, at + size, 4);
    ti_put(&t, 0x5408 + n * 12, unwind, 4);
}

static void put_unwind(void) {
    ti_hex(&t, 0x5700, "01000000");
    ti_hex(&t, 0x5710, "09000000");
    ti_put(&t, 0x5714, LEAF, 4);
    ti_dir(&t, 3, 0x5400, (N_FN + 3) * 12);
    put_function(0, TI_TEXT, 1, 0x5700);
    put_function(1, LEAF, 6, 0x5700);
    put_function(2, HELPER, 2, 0x5700);
    for (unsigned i = 0; i < N_FN; i++)
        put_function(3 + i, FN(i), len[i], i == 12 ? 0x5710 : 0x5700);
}

static void put_registers(void) {
    uint32_t at = rel(rel(enter(0), "488b1d", SLEEP), "e8", LEAF);
    leave(0, at, "Sleep", SLEEP, "ffd3");
    at = rel(rel(enter(1), "488b05", SLEEP), "e8", LEAF);
    leave(1, at, OPEN, 0, "ffd0");
    at = ti_hex(&t, rel(enter(13), "488b1d", SLEEP), "b301");
    leave(13, at, OPEN, 0, "ffd3");
    at = ti_hex(&t, rel(enter(14), "488b05", SLEEP), "89c1");
    leave(14, at, OPEN, 0, "ffd1");
    at = ti_hex(&t, rel(enter(15), "488b05", SLEEP), "4889c1");
    leave(15, at, "Sleep", SLEEP, "ffd1");
    at = rel(enter(16), "65488b05", SLEEP);
    leave(16, at, OPEN, 0, "ffd0");
    at = ti_hex(&t, rel(enter(19), "488b1d", SLEEP), "f30fb8d8");
    leave(19, at, OPEN, 0, "ffd3");
    at = ti_hex(&t, rel(enter(20), "488b1d", SLEEP), "480f44d8");
    leave(20, at, OPEN, 0, "ffd3");
}

static void put_slots(void) {
    uint32_t at = rel(enter(2), "488b05", SLEEP);
    leave_rel(2, at, "Sleep", SLEEP, "e8", HELPER);
    leave_rel(3, ti_hex(&t, enter(3), "488b01"), OPEN, 0, "e8", HELPER);
    leave_rel(4, rel(enter(4), "488d05", LEAF), "", LEAF, "ff15", DISPATCH);
    leave_rel(5, enter(5), "", LEAF, "ff15", FIXED);
    leave_rel(6, enter(6), OPEN, 0, "ff15", WRITABLE);
    leave_rel(7, enter(7), NOT_ONE, 0, "ff15", CHECK_SLOT);
    at = rel(rel(enter(8), "488d15", PLAIN_TEXT), "ff15", LOOKUP);
    leave(8, at, "MessageBoxW", 0, "ffd0");
    at = rel(rel(enter(9), "488d15", ODD_TEXT), "ff15", LOOKUP);
    leave(9, at, OPEN, 0, "ffd0");
    leave_rel(11, enter(11), NOT_ONE, 0, "ff15", SLEEP);
    leave_rel(21, ti_hex(&t, enter(21), "b905000000"), NOT_ONE, 0, "ff15", DELAYED);
}

static void put_flow(void) {
    uint32_t at = rel(ti_hex(&t, enter(10), "488b01 85c9 7407"), "488b05", SLEEP);
    leave(10, at, OPEN, 0, "ffd0");
    at = rel(enter(12), "488b1d", SLEEP);
    leave(12, at, OPEN, 0, "ffd3");
    at = rel(enter(17), "488b05", SLEEP);
    leave(17, at, OPEN, 0, "ffd0");
    len[17] = ti_hex(&t, FN(17) + len[17] - 1, "ffe1") - FN(17);
    at = rel(FN(18), "488b05", SLEEP);
    want[18].at = at;
    want[18].to = SLEEP;
    want[18].name = "Sleep";
    len[18] = rel(at, "e9", HELPER) - FN(18);
}

static bool open_all(re_xrefset_t *xs, re_vec_t *jt) {
    ti_pe(&t, 0x8664, BASE, TI_TEXT);
    memset(t.b + TI_TEXT, 0xCC, 0x1000);
    ti_hex(&t, TI_TEXT, "c3");
    ti_hex(&t, LEAF, "b801000000 c3");
    ti_hex(&t, HELPER, "ffe0");
    put_tables();
    put_registers();
    put_slots();
    put_flow();
    put_unwind();
    if (!ti_open(&t))
        return false;
    re_xref_build_image(&t.code, &t.scan, &t.im, &t.a, xs);
    re_vec_init(jt, sizeof(re_jtable_t));
    re_jtable_scan(&t.code, &t.scan, &t.a, jt);
    return true;
}

static void check_site(const want_t *w, const re_ptrsite_t *s, bool whole) {
    if (!w->name) {
        RE_CHECK(s == NULL);
        return;
    }
    if (strcmp(w->name, OPEN) == 0) {
        RE_CHECK(whole ? s && !re_ptrsite_known(s) : s == NULL);
        return;
    }
    RE_CHECK(s && re_ptrsite_known(s));
    if (!s)
        return;
    RE_CHECK_EQ_HEX(s->to, w->to ? BASE + w->to : 0);
    RE_CHECK(re_str_eq_cstr(s->name, w->name));
}

static void check_image(re_ptrcall_t *p, size_t *n, size_t *known) {
    re_vec_t sites;
    RE_CHECK(re_ptrcall_is_helper(p, BASE + HELPER));
    RE_CHECK(!re_ptrcall_is_helper(p, BASE + LEAF));
    RE_CHECK(re_ptrcall_image(p, &sites));
    *n = 1;
    *known = 0;
    for (unsigned i = 0; i < N_FN; i++) {
        check_site(&want[i], re_ptrcall_at(&sites, BASE + want[i].at), true);
        *n += want[i].name ? 1u : 0u;
        *known += want[i].name && strcmp(want[i].name, OPEN) != 0 ? 1u : 0u;
    }
    RE_CHECK_EQ_U(RE_VEC_LEN(&sites), *n);
    RE_CHECK(re_ptrcall_at(&sites, BASE + HELPER) == NULL);
}

static void check_functions(const re_xrefset_t *xs, const re_vec_t *jt) {
    for (unsigned i = 0; i < N_FN; i++) {
        re_ptrcall_t p;
        re_insn_t in[24];
        re_vec_t sites;
        size_t n = 0;
        for (uint32_t at = 0; at < len[i] && n < 24; at += in[n++].size) {
            if (!re_code_insn(&t.code, BASE + FN(i) + at, &in[n]))
                break;
        }
        re_ptrcall_init(&p, &t.code, &t.scan, xs, jt, &t.a);
        RE_CHECK(re_ptrcall_insns(&p, in, n, &sites));
        check_site(&want[i], re_ptrcall_at(&sites, BASE + want[i].at), false);
    }
}

static void check_score(const re_xrefset_t *xs, const re_vec_t *jt, size_t n, size_t known) {
    re_score_t s;
    RE_CHECK_EQ_U(RE_VEC_LEN(jt), 0);
    re_score_run(re_code_pe(&t.code), &t.code, &t.scan, xs, jt, NULL, &t.a, &s);
    RE_CHECK_EQ_U(s.n_indirect, n);
    RE_CHECK_EQ_U(s.n_indirect_ok, known);
    RE_CHECK_EQ_U(s.n_calls, 7);
    RE_CHECK_EQ_U(s.n_calls_named, 4);
}

static void check_text(const re_xrefset_t *xs, const re_vec_t *jt, unsigned i, const char *text) {
    const re_func_t *f = ti_func(&t, FN(i));
    re_decomp_t d;
    re_stack_t st;
    re_strbuf_t out;
    RE_CHECK(f != NULL);
    if (!f)
        return;
    memset(&d, 0, sizeof(d));
    d.code = &t.code;
    d.xrefs = xs;
    d.jtables = jt;
    d.arena = &t.a;
    d.scan = &t.scan;
    re_stack_analyze(&t.code, f, &t.a, &st);
    re_strbuf_init(&out, &t.a);
    re_decompile_func(&d, f, &st, &out);
    RE_CHECK(out.p && strstr(out.p, text) != NULL);
    if (out.p && !strstr(out.p, text))
        printf("%s\n", out.p);
}

int main(void) {
    re_xrefset_t xs;
    re_vec_t jt;
    re_ptrcall_t p;
    size_t n = 0;
    size_t known = 0;
    RE_CHECK(open_all(&xs, &jt));
    if (re_test_fail)
        return re_test_report("ptrcall");
    re_ptrcall_init(&p, &t.code, &t.scan, &xs, &jt, &t.a);
    check_image(&p, &n, &known);
    check_functions(&xs, &jt);
    check_score(&xs, &jt, n, known);
    check_text(&xs, &jt, 0, "Sleep(");
    check_text(&xs, &jt, 8, "MessageBoxW(");
    check_text(&xs, &jt, 21, "OpenLater(5");
    ti_close(&t);
    return re_test_report("ptrcall");
}
