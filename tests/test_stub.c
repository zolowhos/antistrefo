// test_stub.c - names for what a compiler or linker writes itself, on Windows and Linux.
// Module: test (C11).
// Owns: system calls, thunks, delay imports, PLT entries, EH pieces, unwind record bounds.
// Depends: re_img_fixture.h, tests/fixtures/eh_*.bin. Each shape has a near miss beside it.
#include "re_test.h"

#include <stdlib.h>

#include "features/code/re_xref.h"
#include "features/eh/re_eh_piece.h"
#include "features/stub/re_stub.h"
#include "utils/sys/re_path.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define BASE 0x140000000ull
#define FN(i) (0x1100u + (uint32_t)(i) * 0x40u)
#define METHOD "?go@Base@@UEAAXXZ"
#define LONG 0x1400u // a recorded function of 0x200 bytes

static ti_t t;

// An entry that calls n functions, so each is found where the test puts it.
static void call_all(uint32_t at, unsigned n) {
    at = ti_hex(&t, at, "4883ec28");
    for (unsigned i = 0; i < n; i++, at += 5) {
        t.b[at] = 0xE8;
        ti_put(&t, at + 1, FN(i) - (at + 5), 4);
    }
    ti_hex(&t, at, "4883c428 c3");
}

// A jump, call or address whose last four bytes are the distance to a target.
static uint32_t rel(uint32_t at, const char *hex, uint32_t to) {
    at = ti_hex(&t, at, hex);
    ti_put(&t, at, to - (at + 4), 4);
    return at + 4;
}

// One module with one function in the import directory and one in the delay directory.
static void put_imports(void) {
    ti_dir(&t, 1, 0x5000, 40);
    ti_put(&t, 0x5000, 0x5100, 4);
    ti_put(&t, 0x500C, 0x5140, 4);
    ti_put(&t, 0x5010, 0x4000, 4);
    ti_put(&t, 0x5100, 0x5160, 8);
    ti_put(&t, 0x4000, 0x5160, 8);
    ti_text(&t, 0x5140, "KERNEL32.dll");
    ti_text(&t, 0x5162, "Sleep");
    ti_dir(&t, 13, 0x5200, 64);
    ti_put(&t, 0x5200, 1, 4);
    ti_put(&t, 0x5204, 0x5340, 4);
    ti_put(&t, 0x520C, 0x4100, 4);
    ti_put(&t, 0x5210, 0x5300, 4);
    ti_put(&t, 0x5300, 0x5360, 8);
    ti_put(&t, 0x4100, BASE + FN(5), 8);
    ti_text(&t, 0x5340, "WINHTTP.dll");
    ti_text(&t, 0x5362, "WinHttpOpen");
}

static void check_windows(void) {
    ti_pe(&t, 0x8664, BASE, TI_TEXT);
    call_all(TI_TEXT, 12);
    put_imports();
    // What ntdll has for every call: the number, a test for the old way in, syscall.
    ti_hex(&t, FN(0), "4c8bd1 b855000000 f604250803fe7f01 7503 0f05 c3 cd2e c3");
    // Two numbers in one function: it makes system calls, it does not wrap one.
    ti_hex(&t, FN(1), "b801000000 0f05 b802000000 0f05 c3");
    // The number was overwritten by a load before the call, so nothing is known of it.
    ti_hex(&t, FN(2), "b801000000 8b0424 0f05 c3");
    rel(FN(3), "ff25", 0x4000);
    rel(FN(4), "e9", FN(1));
    rel(rel(FN(5), "488d05", 0x4100), "e9", FN(1)); // lea rax, [slot] / jmp to the loader
    rel(FN(6), "4883e910 e9", FN(8));               // sub rcx, 16 / jmp to a method
    rel(FN(7), "4883e910 e9", FN(1));               // the same in front of plain C
    ti_hex(&t, FN(8), "33c0 c3");
    rel(FN(9), "e9", FN(4)); // a thunk of a thunk, after it and in front of it
    rel(FN(10), "e9", FN(11));
    rel(FN(11), "e9", FN(1));
    RE_CHECK(ti_open(&t));
    ti_func(&t, FN(8))->name = re_str(METHOD);
    re_stub_name_all(&t.code, &t.scan, &t.a);
    RE_CHECK_EQ_STR(ti_name(&t, FN(0)), "syscall_0x55");
    RE_CHECK_EQ_STR(ti_name(&t, FN(1)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(2)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(3)), "j_Sleep");
    RE_CHECK_EQ_STR(ti_name(&t, FN(4)), "j_sub_140001140");
    RE_CHECK_EQ_STR(ti_name(&t, FN(5)), "__imp_load_WinHttpOpen");
    RE_CHECK_EQ_STR(ti_name(&t, FN(6)), METHOD "`adjustor{16}'");
    RE_CHECK_EQ_STR(ti_name(&t, FN(7)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(8)), METHOD);
    RE_CHECK_EQ_STR(ti_name(&t, FN(9)), "j_j_sub_140001140");
    RE_CHECK_EQ_STR(ti_name(&t, FN(10)), "j_j_sub_140001140");
}

static void check_delay(void) {
    const re_pe_imp_t *imp;
    const re_image_imp_t *slot;
    RE_CHECK_EQ_U(RE_VEC_LEN(&t.im.pe->imports), 2);
    imp = RE_VEC_PTR(&t.im.pe->imports, re_pe_imp_t, 0);
    RE_CHECK(!imp->delay && re_str_eq_cstr(imp->dll, "KERNEL32.dll"));
    imp = RE_VEC_PTR(&t.im.pe->imports, re_pe_imp_t, 1);
    RE_CHECK(imp->delay && re_str_eq_cstr(imp->dll, "WINHTTP.dll"));
    slot = re_image_import_slot(&t.im, BASE + 0x4100);
    RE_CHECK(slot && re_str_eq_cstr(slot->name, "WinHttpOpen"));
    ti_close(&t);
}

// The first instructions of a function are often printable, and are still no text.
static void check_code_is_no_text(void) {
    re_xrefset_t xs;
    const re_xref_t *r;
    ti_pe(&t, 0x8664, BASE, TI_TEXT);
    call_all(TI_TEXT, 2);
    ti_hex(&t, FN(0),
           "4157 4156 4155 4154 55 57 56 53 4883ec28 33c0 4883c428 5b 5e 5f 5d 415c "
           "415d 415e 415f c3");
    rel(rel(FN(1), "488d0d", FN(0)), "488d15", 0x2100);
    ti_hex(&t, FN(1) + 14, "33c0 c3");
    ti_text(&t, 0x2100, "a real message");
    ti_put(&t, 0x4000, BASE + FN(0), 8);
    RE_CHECK(ti_open(&t));
    RE_CHECK(!memcmp(t.b + FN(0), "AWAVAUATUWVS", 12));
    re_xref_build_image(&t.code, &t.scan, &t.im, &t.a, &xs);
    r = re_xref_from_at(&xs, BASE + FN(1), 0);
    RE_CHECK(r && r->to == BASE + FN(0) && !(r->flags & RE_XRF_STRING) && r->name.n == 0);
    r = re_xref_from_at(&xs, BASE + FN(1) + 7, 0);
    RE_CHECK(r && (r->flags & RE_XRF_STRING) && re_str_eq_cstr(r->name, "a real message"));
    ti_close(&t);
}

static void put_linux(void) {
    uint32_t at;
    ti_elf(&t, 62, TI_TEXT);
    ti_fde(&t, 0, TI_TEXT, 0x40);
    ti_fde(&t, 1, FN(0), 0x40);
    ti_fde(&t, 2, FN(1), 16);
    ti_fde(&t, 3, FN(2), 16);
    ti_fde(&t, 4, FN(3), 23);
    call_all(TI_TEXT, 2);
    // A jump over data to code nothing else reaches, all of it one recorded function. What
    // follows more data looks like a prologue and is still inside the record.
    ti_fde(&t, 5, LONG, 0x200);
    rel(FN(0), "90 e9", LONG);
    memset(t.b + LONG, 0x06, 0x200); // no instruction in 64-bit mode
    rel(LONG, "85ff 7401 90 e9", LONG + 0x100);
    ti_hex(&t, LONG + 0x100, "31c0 c3");
    ti_hex(&t, LONG + 0x180, "55 4889e5 5d c3");
    ti_hex(&t, FN(1), "b801000000 0f05 c3"); // write
    ti_hex(&t, FN(2), "31c0 0f05 c3");       // read
    // A plain number in a file that is moved when loaded, then a call of each PLT entry.
    at = ti_hex(&t, FN(3), "48c7c000001000");
    at = rel(rel(at, "e8", TI_PLT + 0x10), "e8", TI_PLT + 0x20);
    ti_hex(&t, rel(at, "e8", TI_PLT + 0x30), "c3");
    rel(TI_PLT, "ff35", TI_GOT + 0x80);
    rel(TI_PLT + 6, "ff25", TI_GOT + 0x88);
    rel(TI_PLT + 0x10, "ff25", ti_plt_import(&t, 0, "puts"));
    rel(TI_PLT + 0x20, "f30f1efa ff25", ti_plt_import(&t, 1, "malloc"));
    rel(TI_PLT + 0x30, "f30f1efa 6801000000 e9", TI_PLT);
}

static void check_linux(void) {
    re_xrefset_t xs;
    size_t inside = 0;
    put_linux();
    RE_CHECK(ti_open(&t));
    re_stub_name_all(&t.code, &t.scan, &t.a);
    RE_CHECK_EQ_STR(ti_name(&t, FN(1)), "sys_write");
    RE_CHECK_EQ_STR(ti_name(&t, FN(2)), "sys_read");
    RE_CHECK_EQ_STR(ti_name(&t, TI_PLT + 0x10), "puts@plt");
    RE_CHECK_EQ_STR(ti_name(&t, TI_PLT + 0x20), "malloc@plt");
    RE_CHECK_EQ_STR(ti_name(&t, TI_PLT + 0x30), "plt_bind_1");
    for (size_t i = 0; i < RE_VEC_LEN(&t.scan.funcs); i++) {
        uint64_t va = re_func_at(&t.scan, i)->va;
        inside += va > LONG && va < LONG + 0x200u;
    }
    RE_CHECK_EQ_U(inside, 0);
    // The record says where each ends, whatever the bytes there decode to.
    RE_CHECK_EQ_U(ti_func(&t, LONG) ? ti_func(&t, LONG)->size : 0, 0x200);
    RE_CHECK_EQ_U(ti_func(&t, FN(2)) ? ti_func(&t, FN(2))->size : 0, 16);
    RE_CHECK_EQ_U(ti_func(&t, FN(3)) ? ti_func(&t, FN(3))->size : 0, 23);
    re_xref_build_image(&t.code, &t.scan, &t.im, &t.a, &xs);
    RE_CHECK_EQ_U(re_xref_from_count(&xs, FN(3)), 0);
    RE_CHECK_EQ_U(re_xref_from_count(&xs, FN(3) + 7), 1);
    RE_CHECK_EQ_STR(re_disasm_for_machine(t.im.machine), "x86-64");
    ti_close(&t);
}

static const re_eh_piece_t *piece(const re_vec_t *v, uint64_t va) {
    for (size_t i = 0; i < RE_VEC_LEN(v); i++)
        if (RE_VEC_PTR(v, re_eh_piece_t, i)->va == va)
            return RE_VEC_PTR(v, re_eh_piece_t, i);
    return NULL;
}

static void is_piece(const re_vec_t *v, uint64_t va, uint64_t parent, unsigned kind, unsigned n) {
    const re_eh_piece_t *p = piece(v, va);
    RE_CHECK(p != NULL);
    RE_CHECK_EQ_HEX(p ? p->parent : 0, parent);
    RE_CHECK_EQ_U(p ? p->kind : 99, kind);
    RE_CHECK_EQ_U(p ? p->ordinal : 99, n);
}

// Real files from cl 14.51. The addresses are the ones test_eh.c pins.
static void check_pieces(const char *name, uint32_t at, uint32_t parent, unsigned kind,
                         const char *want) {
    const char *dir = getenv("RE_FIXTURES");
    re_file_t f;
    re_vec_t v;
    re_arena_init(&t.a, 0);
    RE_CHECK(dir && re_file_open(re_path_join(&t.a, dir, name), &t.a, &f) == RE_OK &&
             re_image_open(f.whole, &t.a, &t.im) == RE_OK &&
             re_code_from_image(&t.code, f.whole, &t.im, re_disasm_find("x86-64"), &t.a));
    if (!t.im.base)
        return;
    t.base = t.im.base;
    re_func_scan(&t.code, &t.a, &t.scan);
    RE_CHECK(re_eh_pieces(&t.code, &t.scan, &t.a, &v));
    is_piece(&v, t.base + at, t.base + parent, kind, 0);
    re_stub_name_all(&t.code, &t.scan, &t.a);
    RE_CHECK_EQ_STR(ti_name(&t, at), want);
    re_file_close(&f);
    ti_close(&t);
    memset(&t, 0, sizeof(t));
}

// The table of one function with one try and one unwind step, at 0x402100.
static void put_cxx32(void) {
    static const uint32_t kInfo[9] = {0x19930522, 2, 0x402140, 1, 0x402160, 0, 0, 0, 1};
    static const uint32_t kUnwind[4] = {0xFFFFFFFF, 0x4012C0, 0xFFFFFFFF, 0};
    static const uint32_t kTry[5] = {0, 0, 1, 1, 0x402180};
    static const uint32_t kCatch[4] = {0x40, 0, 0, 0x401280};
    for (unsigned i = 0; i < 9; i++)
        ti_put(&t, 0x2100 + i * 4, kInfo[i], 4);
    for (unsigned i = 0; i < 4; i++) {
        ti_put(&t, 0x2140 + i * 4, kUnwind[i], 4);
        ti_put(&t, 0x2180 + i * 4, kCatch[i], 4);
    }
    for (unsigned i = 0; i < 5; i++)
        ti_put(&t, 0x2160 + i * 4, kTry[i], 4);
}

// 32-bit images have no unwind directory: the tables are named by the prologue.
static void check_pieces32(void) {
    static const uint32_t kScopes[10] = {0xFFFFFFFE, 0,        0xFFFFFFCC, 0, 0xFFFFFFFE,
                                         0x401380,   0x401390, 0,          0, 0x4013A0};
    re_vec_t v;
    ti_pe(&t, 0x14C, 0x400000, TI_TEXT);
    rel(rel(TI_TEXT, "e8", 0x1200), "e8", 0x1300);
    ti_hex(&t, TI_TEXT + 10, "c3");
    ti_hex(&t, 0x1200, "55 8bec 6aff 68c0124000 64a100000000 50 5d c3");
    ti_put(&t, 0x1206, 0x401240, 4); // the stub the function installs
    rel(ti_hex(&t, 0x1240, "b800214000"), "e9", 0x1600);
    ti_hex(&t, 0x1280, "b800104000 c3");
    ti_hex(&t, 0x12C0, "33c0 c3");
    ti_hex(&t, 0x1300, "55 8bec 6afe 6800224000 6800164000 64a100000000 50 5d c3");
    ti_hex(&t, 0x1380, "b801000000 c3");
    ti_hex(&t, 0x1390, "8b65e8 c3");
    ti_hex(&t, 0x13A0, "33c0 c3");
    ti_hex(&t, 0x1600, "33c0 c3");
    put_cxx32();
    for (unsigned i = 0; i < 10; i++)
        ti_put(&t, 0x2200 + i * 4, kScopes[i], 4);
    RE_CHECK(ti_open(&t));
    RE_CHECK(re_eh_pieces(&t.code, &t.scan, &t.a, &v));
    is_piece(&v, 0x401240, 0x401200, RE_EHP_HANDLER, 0);
    is_piece(&v, 0x401280, 0x401200, RE_EHP_CATCH, 0);
    is_piece(&v, 0x4012C0, 0x401200, RE_EHP_DTOR, 0);
    is_piece(&v, 0x401380, 0x401300, RE_EHP_FILTER, 0);
    is_piece(&v, 0x401390, 0x401300, RE_EHP_EXCEPT, 0);
    is_piece(&v, 0x4013A0, 0x401300, RE_EHP_FINALLY, 0);
    RE_CHECK_EQ_U(RE_VEC_LEN(&v), 6);
    re_stub_name_all(&t.code, &t.scan, &t.a);
    RE_CHECK_EQ_STR(ti_name(&t, 0x1280), "sub_401200$catch$0");
    RE_CHECK_EQ_STR(ti_name(&t, 0x12C0), "sub_401200$dtor$0");
    RE_CHECK_EQ_STR(ti_name(&t, 0x13A0), "sub_401300$fin$0");
    ti_close(&t);
}

// Unwind data of a function of 0x20 bytes that uses the C++ table at 0x2100.
static void put_unwind(unsigned i, uint32_t va) {
    ti_put(&t, 0x5400 + i * 12, va, 4);
    ti_put(&t, 0x5404 + i * 12, va + 0x20, 4);
    ti_put(&t, 0x5408 + i * 12, 0x2200 + i * 16, 4);
    ti_hex(&t, 0x2200 + i * 16, "19000000 00130000 00210000");
}

// A catch body runs with its function's table, and may lie in front of that function. The
// unwind step after it opens with a call that never returns, and belongs to nobody.
static void check_shared_table(void) {
    static const uint32_t kInfo[10] = {0x19930522, 2, 0x2140, 1, 0x2160, 0, 0, 0, 0, 1};
    static const uint32_t kUnwind[4] = {0xFFFFFFFF, 0x1180, 0xFFFFFFFF, 0};
    static const uint32_t kTry[5] = {0, 0, 1, 1, 0x2180};
    re_vec_t v;
    ti_pe(&t, 0x8664, BASE, 0x1200);
    ti_dir(&t, 3, 0x5400, 36);
    put_unwind(0, 0x1100);
    put_unwind(1, 0x1180);
    put_unwind(2, 0x1200);
    for (unsigned i = 0; i < 10; i++)
        ti_put(&t, 0x2100 + i * 4, kInfo[i], 4);
    for (unsigned i = 0; i < 4; i++)
        ti_put(&t, 0x2140 + i * 4, kUnwind[i], 4);
    for (unsigned i = 0; i < 5; i++)
        ti_put(&t, 0x2160 + i * 4, kTry[i], 4);
    ti_put(&t, 0x2180, 0x40, 4);
    ti_put(&t, 0x218C, 0x1100, 4);
    ti_hex(&t, 0x1100, "33c0 c3");
    rel(0x1180, "4883ec28 e8", 0x1300);
    ti_hex(&t, 0x1189, "90 c3");
    rel(0x1200, "4883ec28 e8", 0x1300);
    ti_hex(&t, 0x1209, "4883c428 c3");
    ti_hex(&t, 0x1300, "33c0 c3");
    RE_CHECK(ti_open(&t));
    RE_CHECK(re_eh_pieces(&t.code, &t.scan, &t.a, &v));
    is_piece(&v, BASE + 0x1100, BASE + 0x1200, RE_EHP_CATCH, 0);
    re_stub_name_all(&t.code, &t.scan, &t.a);
    RE_CHECK_EQ_STR(ti_name(&t, 0x1100), "sub_140001200$catch$0");
    RE_CHECK_EQ_STR(ti_name(&t, 0x1180), "__std_terminate");
    ti_close(&t);
}

int main(void) {
    check_windows();
    check_delay();
    check_code_is_no_text();
    check_linux();
    check_pieces("eh_fh3.bin", 0xF0A0, 0x1000, RE_EHP_CATCH, "sub_140001000$catch$0");
    check_pieces("eh_fh4.bin", 0x11810, 0x1000, RE_EHP_CATCH, "sub_140001000$catch$0");
    check_pieces("eh_seh.bin", 0xF080, 0x1120, RE_EHP_FILTER, "sub_140001120$filt$0");
    check_pieces32();
    check_shared_table();
    return re_test_report("stub");
}
