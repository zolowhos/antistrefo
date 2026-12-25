// test_callers.c - who calls a function, and what it calls, with its own jumps left out.
// Module: test (C11).
// Owns: loops, a call to itself, a tail call, a far away part, and a function run across.
// Depends: re_img_fixture.h. The code is what an assembler made of the listing beside it.
#include "re_test.h"

#include "features/code/find/re_callers.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define F 0x1100u
#define G 0x1200u
#define H 0x1300u
#define COLD 0x1500u

// 1000  sub rsp, 28h;  1004 call F;  1009 call G;  add rsp, 28h;  ret
// 1100  F: push rbx;  mov ebx, ecx;  test ecx, ecx
// 1105  je 1116;  1107 js COLD;  110D call G
// 1112  dec ebx;  jne 1112
// 1116  mov ecx, ebx;  1118 call F;  pop rbx;  ret
// 1200  G: lea rax, [F];  1207 dec ecx;  jne 1207;  ret
// 1300  H: inc ecx;  1302 jmp F
// 1500  COLD: call G;  1505 jmp 1116         a part of F the compiler moved away
static const uint32_t kSpan[5][2] = {
    {TI_TEXT, 0x1013}, {F, 0x111F}, {G, 0x120C}, {H, 0x1307}, {COLD, 0x150A}};

static void build(ti_t *t) {
    ti_pe(t, 0x8664, 0x140000000u, TI_TEXT);
    ti_hex(t, TI_TEXT, "4883ec28 e8f7000000 e8f2010000 4883c428 c3");
    ti_hex(t, F,
           "53 89cb 85c9 740f 0f88f3030000 e8ee000000 ffcb 75fc"
           "89d9 e8e3ffffff 5b c3");
    ti_hex(t, G, "488d05f9feffff ffc9 75fc c3");
    ti_hex(t, H, "ffc1 e9f9fdffff");
    ti_hex(t, COLD, "e8fbfcffff e90cfcffff");
    ti_dir(t, 3, TI_EXTRA, 5 * 12);
    for (uint32_t i = 0; i < 5; i++) {
        ti_put(t, TI_EXTRA + i * 12, kSpan[i][0], 4);
        ti_put(t, TI_EXTRA + i * 12 + 4, kSpan[i][1], 4);
        ti_put(t, TI_EXTRA + i * 12 + 8, i == 4 ? 0x5110u : 0x5100u, 4);
    }
    ti_hex(t, 0x5100, "01000000");
    ti_hex(t, 0x5110, "21000000"); // continues the entry behind it
    ti_put(t, 0x5114, F, 4);
    ti_put(t, 0x5118, 0x111F, 4);
    ti_put(t, 0x511C, 0x5100, 4);
}

// One line of a list: into it for callers of fn, out of it for what fn calls.
typedef struct {
    uint32_t fn;
    bool into;
    uint32_t from, to;
    uint8_t kind;
} want_t;

static const want_t kWant[] = {
    {F, true, 0x1004, F, RE_XR_CALL},
    {F, true, 0x1118, F, RE_XR_CALL}, // it calls itself
    {F, true, 0x1200, F, RE_XR_DATA},
    {F, true, 0x1302, F, RE_XR_JUMP},
    {F, false, 0x110D, G, RE_XR_CALL},
    {F, false, 0x1118, F, RE_XR_CALL},
    {F, false, COLD, G, RE_XR_CALL}, // from its far away part
    {G, true, 0x1009, G, RE_XR_CALL},
    {G, true, 0x110D, G, RE_XR_CALL},
    {G, true, COLD, G, RE_XR_CALL},
    {H, false, 0x1302, F, RE_XR_JUMP},
    // Asked about on its own, the far part has the function it belongs to as a caller.
    {COLD, true, 0x1107, COLD, RE_XR_COND},
};
#define N_WANT (sizeof(kWant) / sizeof(kWant[0]))

static bool has(const re_xrefset_t *xs, const re_vec_t *v, uint64_t from, uint64_t to,
                uint8_t kind) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++) {
        const re_xref_t *r = RE_VEC_PTR(&xs->fwd, re_xref_t, RE_VEC_AT(v, uint32_t, i));
        if (r->from == from && r->to == to && r->kind == kind)
            return true;
    }
    return false;
}

static void check_one(ti_t *t, const re_xrefset_t *xs, uint32_t rva, bool into) {
    const re_func_t *fn = ti_func(t, rva);
    const re_pe_t *pe = re_code_pe(&t->code);
    re_vec_t got;
    size_t want = 0;
    RE_CHECK(fn != NULL);
    if (!fn)
        return;
    for (size_t i = 0; i < N_WANT; i++)
        want += kWant[i].fn == rva && kWant[i].into == into;
    re_vec_init(&got, sizeof(uint32_t));
    for (unsigned max = 0; max < 3; max++) { // a limit shortens the list, not the count
        size_t n = into ? re_callers_of(xs, &t->scan, pe, &t->a, fn, max, &got)
                        : re_callees_of(xs, &t->scan, pe, &t->a, fn, max, &got);
        RE_CHECK_EQ_U(n, want);
        RE_CHECK_EQ_U(RE_VEC_LEN(&got), max && max < want ? max : want);
        for (size_t i = 0; !max && i < N_WANT; i++) {
            const want_t *w = &kWant[i];
            if (w->fn == rva && w->into == into)
                RE_CHECK(has(xs, &got, t->base + w->from, t->base + w->to, w->kind));
        }
    }
}

// 1600  test ecx, ecx;  inc ecx;  inc edx;  mov dword ptr [rax+53h], 20EC8348h
// 1608  push rbx;  sub rsp, 20h;  160D call 1700;  add rsp, 20h;  pop rbx;  ret
// The last instruction of the first line is junk that takes in the first two of the second,
// so that its walk goes on from the call, and nothing starts at 1608 any more. The exception
// table states a function there: it is one all the same, and the call is its call, met once.
static void check_run_across(bool deep) {
    static ti_t t;
    re_xrefset_t xs;
    re_vec_t got;
    ti_pe(&t, 0x8664, 0x140000000u, TI_TEXT);
    ti_hex(&t, TI_TEXT, "e8fb060000 e8f6050000 c3");
    ti_hex(&t, 0x1600, "85c9 ffc1 ffc2 c740 53 4883ec20 e8ee000000 4883c420 5b c3");
    ti_hex(&t, 0x1700, "b801000000 c3");
    ti_dir(&t, 3, TI_EXTRA, 2 * 12);
    ti_hex(&t, TI_EXTRA, "00100000 0B100000 00510000 08160000 18160000 00510000");
    ti_hex(&t, 0x5100, "01000000");
    RE_CHECK(ti_open(&t));
    if (deep) {
        RE_CHECK(re_code_from_image(&t.code, re_span(t.b, TI_SIZE), &t.im, re_disasm_find("x86-64"),
                                    &t.a));
        t.code.lim = re_limits_deep(RE_LIM_NONE);
        re_func_scan(&t.code, &t.a, &t.scan);
    }
    const re_func_t *f = ti_func(&t, 0x1608);
    const re_func_t *leaf = ti_func(&t, 0x1700);
    const re_func_t *junk = ti_func(&t, 0x1600);
    RE_CHECK(f && leaf && junk);
    if (f && leaf && junk) {
        RE_CHECK((f->flags & RE_FUNC_UNWIND) != 0);
        RE_CHECK_EQ_U(f->size, 0x10);
        RE_CHECK_EQ_U(f->n_insns, 6);
        RE_CHECK(re_func_at(&t.scan, (size_t)re_func_index_of(&t.scan, f->va + 5u)) == f);
        re_xref_build_image(&t.code, &t.scan, &t.im, &t.a, &xs);
        re_vec_init(&got, sizeof(uint32_t));
        const re_pe_t *pe = re_code_pe(&t.code);
        RE_CHECK_EQ_U(re_callers_of(&xs, &t.scan, pe, &t.a, leaf, 0, &got), 2);
        RE_CHECK(has(&xs, &got, t.base + 0x160D, leaf->va, RE_XR_CALL));
        RE_CHECK_EQ_U(re_callees_of(&xs, &t.scan, pe, &t.a, f, 0, &got), 1);
        RE_CHECK_EQ_U(re_callees_of(&xs, &t.scan, pe, &t.a, junk, 0, &got), 0);
    }
    ti_close(&t);
}

int main(void) {
    static ti_t t;
    re_xrefset_t xs;
    build(&t);
    RE_CHECK(ti_open(&t));
    re_xref_build_image(&t.code, &t.scan, &t.im, &t.a, &xs);
    for (size_t i = 0; i < 4; i++) {
        static const uint32_t kFn[4] = {F, G, H, COLD};
        check_one(&t, &xs, kFn[i], true);
        if (kFn[i] != COLD)
            check_one(&t, &xs, kFn[i], false);
    }
    const re_pe_t *pe = re_code_pe(&t.code);
    const re_func_t *home = re_func_at(&t.scan, (size_t)re_func_home(&t.scan, pe, t.base + 0x1505));
    const re_func_t *all = re_func_at(&t.scan, (size_t)re_func_whole(&t.scan, pe, t.base + 0x1505));
    RE_CHECK(home && home->va == t.base + COLD);
    RE_CHECK(all && all->va == t.base + F);
    RE_CHECK(re_func_whole(&t.scan, NULL, t.base + F + 1u) ==
             re_func_home(&t.scan, pe, t.base + F));
    ti_close(&t);
    check_run_across(false);
    check_run_across(true);
    return re_test_report("callers");
}
