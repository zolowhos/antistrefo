// test_jtable.c - several switches in one function, and an export table inside the code.
// Module: test (C11).
// Owns: the shapes of table that Visual C++ and GCC write, back to back in one function.
// Depends: re_img_fixture.h. The code is what an assembler made of the listing beside it.
#include "re_test.h"

#include "features/code/re_jtable.h"
#include "features/code/re_xref.h"
#include "features/dec/re_cfg.h"
#include "features/dec/re_decompile.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define FN 0x1100u
#define EXPORTS 0x1800u

// One switch a function must turn out to have. All addresses count from the image base.
typedef struct {
    uint32_t at;
    uint32_t table;
    uint32_t n;
    uint32_t to[4];
} want_t;

// 1100  push rbx;  lea rbx, [ImageBase]
// 1108  cmp ecx, 7;  ja 112E                the first: a table of bytes picks the case
// 110D  movsxd rax, ecx
// 1110  movzx eax, byte [rbx+rax+120C]
// 1118  mov edx, [rbx+rax*4+1200];  add rdx, rbx;  jmp rdx
// 1124  inc esi; jmp 112E;  1128  dec esi; jmp 112E;  112C  neg esi
// 112E  test r8d, r8d;  js 1146             the second: nothing says how many cases it has
// 1133  mov eax, [rbx+r8*4+1214];  add rax, rbx;  jmp rax
// 1140  inc edi; jmp 1146;  1144  dec edi
// 1146  test r9d, r9d;  jne 1154
// 114B  lea rbx, [1100];  jmp 116D          a value that 1154 never sees
// 1154  cmp r9d, 2;  ja 116D                the third
// 115A  mov eax, [rbx+r9*4+121C];  add rax, rbx;  jmp rax
// 1167  not edi; jmp 116D;  116B  neg edi
// 116D  cmp r10d, 2;  ja 1185               the fourth, as GCC writes one
// 1173  lea rdx, [2000]
// 117A  movsxd rax, [rdx+r10*4];  add rax, rdx;  jmp rax
// 1183  xor esi, esi;  1185  mov eax, esi; pop rbx; ret
static const char kCode64[] = "53 488d1df8eeffff 83f907 7721 4863c1 0fb684030c120000"
                              "8b948300120000 4801da ffe2 ffc6 eb06 ffce eb02 f7de"
                              "4585c0 7813 428b848314120000 4801d8 ffe0 ffc7 eb02 ffcf"
                              "4585c9 7509 488d1daeffffff eb19 4183f902 7713 428b848b1c120000"
                              "4801d8 ffe0 f7d7 eb02 f7df 4183fa02 7712 488d15860e0000"
                              "4a630492 4801d0 ffe0 31f6 89f0 5b c3";
static const want_t kWant64[] = {
    {0x1122, 0x1200, 3, {0x1124, 0x1128, 0x112C}},
    {0x113E, 0x1214, 2, {0x1140, 0x1144}},
    {0x1165, 0x121C, 3, {0x1167, 0x116B, 0x1167}},
    {0x1181, 0x2000, 3, {0x1183, 0x1185, 0x1183}},
};

// 1100  push ebp;  mov ebp, esp;  mov eax, [ebp+8]
// 1106  cmp eax, 3;  ja 111A;  jmp [eax*4+401200]
// 1112  inc ecx; jmp 111A;  1115  dec ecx; jmp 111A;  1118  neg ecx
// 111A  mov edx, [ebp+12];  jmp [edx*4+401210]
// 1124  inc ecx; jmp 1128;  1127  dec ecx
// 1128  mov eax, [ebp+16];  lea edx, [eax-5];  cmp edx, 6;  ja 1147
// 1133  movzx eax, byte [eax+40121B]        five in front of the table of bytes
// 113A  jmp [eax*4+401218]
// 1141  not ecx; jmp 1147;  1145  neg ecx
// 1147  mov eax, ecx;  pop ebp;  ret
static const char kCode32[] = "55 89e5 8b4508 83f803 770f ff248500124000 41 eb05 49 eb02 f7d9"
                              "8b550c ff249510124000 41 eb01 49 8b4510 8d50fb 83fa06 7714"
                              "0fb6801b124000 ff248518124000 f7d1 eb02 f7d9 89c8 5d c3";
static const want_t kWant32[] = {
    {0x110B, 0x1200, 4, {0x1112, 0x1115, 0x1118, 0x1112}},
    {0x111D, 0x1210, 2, {0x1124, 0x1127}},
    {0x113A, 0x1218, 2, {0x1141, 0x1145}},
};

static void put_tables(ti_t *t, const want_t *want, size_t n) {
    for (size_t i = 0; i < n; i++)
        for (uint32_t k = 0; k < want[i].n; k++) {
            uint64_t v = want[i].to[k]; // from the image base, or from the table itself
            if (!t->wide)
                v += t->base;
            else if (want[i].table >= TI_RDATA)
                v -= want[i].table;
            ti_put(t, want[i].table + k * 4u, v, 4);
        }
}

// The case edges that leave the block with the dispatch at rva, as a sum of their targets:
// a target is counted once, however many entries of the table name it.
static uint64_t case_sum(const re_cfg_t *g, uint64_t at, uint64_t base) {
    uint64_t sum = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&g->edges); i++) {
        const re_cfg_edge_t *e = RE_VEC_PTR(&g->edges, re_cfg_edge_t, i);
        const re_cfg_block_t *b = RE_VEC_PTR(&g->blocks, re_cfg_block_t, e->from);
        if (e->kind == RE_CFG_EDGE_CASE && e->to >= 0 && at >= b->va && at < b->va + b->size)
            sum += RE_VEC_PTR(&g->blocks, re_cfg_block_t, (size_t)e->to)->va - base;
    }
    return sum;
}

static uint64_t want_sum(const want_t *w) {
    uint64_t sum = 0;
    for (uint32_t k = 0; k < w->n; k++) {
        bool again = false;
        for (uint32_t i = 0; i < k; i++)
            again = again || w->to[i] == w->to[k];
        sum += again ? 0u : w->to[k];
    }
    return sum;
}

static void check_graph(ti_t *t, const re_vec_t *tables, const want_t *want, size_t n) {
    const re_func_t *f = ti_func(t, FN);
    re_decomp_t d;
    re_xrefset_t xs;
    re_cfg_t g;
    RE_CHECK(f != NULL);
    if (!f)
        return;
    memset(&d, 0, sizeof(d));
    re_xref_build_image(&t->code, &t->scan, &t->im, &t->a, &xs);
    d.code = &t->code;
    d.scan = &t->scan;
    d.arena = &t->a;
    d.xrefs = &xs;
    d.jtables = tables;
    RE_CHECK(re_cfg_build(&d, f, &g));
    for (size_t i = 0; i < n; i++)
        RE_CHECK_EQ_HEX(case_sum(&g, t->base + want[i].at, t->base), want_sum(&want[i]));
}

// Protected images hold junk whose jumps lead across nearly everything, so that the extent
// of one record takes in the real functions behind it. Such a one lies in front of FN when
// across is set, with an indirect jump of its own and no table, and the switches must still
// belong to FN:
// 1010  test ecx, ecx;  je 1700;  jmp eax     1700  xor eax, eax;  ret
static void check_switches(uint16_t machine, const char *code, const want_t *want, size_t n,
                           bool across) {
    static ti_t t;
    re_vec_t tables;
    ti_pe(&t, machine, machine == 0x14Cu ? 0x400000u : 0x140000000u, TI_TEXT);
    ti_hex(&t, TI_TEXT, across ? "e80b000000 e8f6000000 c3" : "e8fb000000 c3");
    if (across) {
        ti_hex(&t, 0x1010, "85c9 0f84e8060000 ffe0");
        ti_hex(&t, 0x1700, "31c0 c3");
    }
    ti_hex(&t, FN, code);
    put_tables(&t, want, n);
    ti_hex(&t, machine == 0x14Cu ? 0x1220 : 0x120C, "00010100 01000100");
    RE_CHECK(ti_open(&t));
    if (across && t.wide) { // 32-bit code: such a jump is taken for a tail call
        const re_func_t *f = ti_func(&t, 0x1010);
        RE_CHECK(f && f->va + f->size > t.base + 0x1700u && f->out_edges == 2u);
    }
    re_vec_init(&tables, sizeof(re_jtable_t));
    RE_CHECK_EQ_U(re_jtable_scan(&t.code, &t.scan, &t.a, &tables), n);
    for (size_t i = 0; i < n; i++) {
        const re_jtable_t *j = re_jtable_for(&tables, t.base + want[i].at);
        RE_CHECK(j != NULL);
        if (!j)
            continue;
        RE_CHECK_EQ_HEX(j->table_va, t.base + want[i].table);
        RE_CHECK_EQ_HEX(j->func_va, t.base + FN);
        RE_CHECK_EQ_U(j->count, want[i].n);
        for (uint32_t k = 0; k < want[i].n; k++)
            RE_CHECK_EQ_HEX(re_jtable_target(&t.code, j, k), t.base + want[i].to[k]);
    }
    check_graph(&t, &tables, want, n);
    ti_close(&t);
}

// An export table in .text: one function, and three names of functions in other files, the
// last of which only a number stands for. The directory claims more bytes than it uses, and
// the function in the rest of them is one all the same.
static void check_exports(uint16_t machine) {
    static ti_t t;
    size_t inside = 0;
    ti_pe(&t, machine, machine == 0x14Cu ? 0x400000u : 0x140000000u, TI_TEXT);
    ti_hex(&t, TI_TEXT, "e8fb0a0000 c3");
    ti_hex(&t, 0x1300, "b801000000 c3");
    ti_hex(&t, 0x1B00, "b802000000 c3");
    ti_dir(&t, 0, EXPORTS, 0x400);
    ti_put(&t, EXPORTS + 12, 0x1880, 4);
    ti_put(&t, EXPORTS + 16, 1, 4);
    ti_put(&t, EXPORTS + 20, 4, 4);
    ti_put(&t, EXPORTS + 24, 3, 4);
    ti_put(&t, EXPORTS + 28, 0x1828, 4);
    ti_put(&t, EXPORTS + 32, 0x1838, 4);
    ti_put(&t, EXPORTS + 36, 0x1844, 4);
    ti_hex(&t, 0x1828, "a0180000 c0180000 00130000 e0180000");
    ti_hex(&t, 0x1838, "10190000 20190000 30190000 0000 0100 0200");
    ti_text(&t, 0x1880, "k.dll");
    ti_text(&t, 0x18A0, "NTDLL.NtdllDialogWndProc_A");
    ti_text(&t, 0x18C0, "NTDLL.RtlAllocateHeap");
    ti_text(&t, 0x18E0, "USERENV.GetUserProfileDirectoryW");
    ti_text(&t, 0x1910, "DefDlgProcA");
    ti_text(&t, 0x1920, "HeapAlloc");
    ti_text(&t, 0x1930, "Real");
    RE_CHECK(ti_open(&t));
    for (size_t i = 0; i < RE_VEC_LEN(&t.scan.funcs); i++) {
        uint64_t va = RE_VEC_PTR(&t.scan.funcs, re_func_t, i)->va - t.base;
        inside += va >= EXPORTS && va < 0x1940 ? 1u : 0u;
    }
    RE_CHECK_EQ_U(inside, 0);
    RE_CHECK_EQ_STR(ti_name(&t, 0x1300), "Real");
    RE_CHECK(ti_func(&t, 0x1B00) != NULL);
    ti_close(&t);
}

// A function inside the extent of another is found by its own start, however many others the
// file has: the count used to decide which of the two a search came upon first.
static void check_lookup(void) {
    for (uint32_t n = 0; n < 12; n++) {
        re_arena_t a;
        re_fscan_t s;
        re_arena_init(&a, 0);
        re_fscan_init(&s);
        for (uint32_t i = 0; i < n + 3u; i++) {
            re_func_t f;
            memset(&f, 0, sizeof(f));
            f.va = 0x1000u + i * 0x100u;
            f.size = i == 0 ? 0x280u : 0x10u; // the first one reaches over the next two
            RE_VEC_PUSH(&s.funcs, &a, f);
        }
        for (uint32_t i = 0; i < n + 3u; i++)
            RE_CHECK_EQ_U(re_func_index_of(&s, 0x1000u + i * 0x100u), i);
        RE_CHECK_EQ_U(re_func_index_of(&s, 0x1001), 0);
        RE_CHECK(re_func_index_of(&s, 0xFFF) == -1);
        RE_CHECK(re_func_index_of(&s, 0x1000u + (n + 3u) * 0x100u) == -1);
        re_arena_free(&a);
    }
}

// The answer re_func.h describes, found the slow way.
static long index_slow(const re_fscan_t *s, uint64_t va) {
    long near = -1, stated = -1;
    for (size_t i = 0; i < RE_VEC_LEN(&s->funcs); i++) {
        const re_func_t *f = RE_VEC_PTR(&s->funcs, re_func_t, i);
        if (f->va == va)
            return (long)i;
        if (f->va > va)
            break;
        if (f->flags & RE_FUNC_UNWIND)
            stated = va < f->va + f->size ? (long)i : -1;
        if (va < f->va + f->size)
            near = (long)i;
    }
    return stated >= 0 ? stated : near;
}

// Functions that lie around, inside and across each other, some placed by the unwind table:
// the lookup must give the same function with the links as without, and it must be the right
// one for every address.
static void check_overlaps(void) {
    uint32_t seed = 12345;
    for (uint32_t round = 0; round < 60; round++) {
        re_arena_t a;
        re_fscan_t s;
        uint32_t at = 0x1000, bad = 0;
        re_arena_init(&a, 0);
        re_fscan_init(&s);
        for (uint32_t i = 0; i < 40; i++) {
            re_func_t f;
            memset(&f, 0, sizeof(f));
            seed = seed * 1103515245u + 12345u;
            at += 1u + (seed >> 16) % 24u;
            f.va = at;
            f.size = (seed >> 8) % 11u ? (seed >> 20) % 40u : (seed >> 12) % 900u;
            f.flags = (seed >> 24) % 4u ? 0u : RE_FUNC_UNWIND;
            RE_VEC_PUSH(&s.funcs, &a, f);
        }
        for (int linked = 0; linked < 2; linked++) {
            if (linked)
                re_func_link(&s);
            for (uint64_t va = 0xFF0; va < at + 1000u; va++)
                bad += re_func_index_of(&s, va) != index_slow(&s, va);
        }
        RE_CHECK_EQ_U(bad, 0);
        re_arena_free(&a);
    }
}

int main(void) {
    check_lookup();
    check_overlaps();
    for (int across = 0; across < 2; across++) {
        check_switches(0x8664, kCode64, kWant64, 4, across != 0);
        check_switches(0x14C, kCode32, kWant32, 3, across != 0);
    }
    check_exports(0x8664);
    check_exports(0x14C);
    printf("jtable: %d checks, %d failed\n", re_test_count, re_test_fail);
    return re_test_fail ? 1 : 0;
}
