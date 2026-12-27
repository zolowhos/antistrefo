// test_symname.c - functions named by an image's own symbols and by its PDB.
// Module: test (C11).
// Owns: which symbol may name a function, and the names that stay as they are.
// Depends: re_symname, re_seeds, re_img_fixture.h. No PDB file is read here.
#include "re_test.h"

#include "features/code/re_seeds.h"
#include "features/pdb/re_symname.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define BASE 0x140000000ull
#define FN(i) (0x1100u + (uint32_t)(i) * 0x40u)
#define SYMS 0x5000u
#define N_FN 8u

static ti_t t;

static void put_symbol(unsigned i, const char *name, uint32_t value, uint16_t type) {
    uint32_t at = SYMS + i * 18u;
    size_t n = strlen(name);
    memcpy(t.b + at, name, n < 8u ? n : 8u);
    ti_put(&t, at + 8, value, 4);
    ti_put(&t, at + 12, 1, 2);
    ti_put(&t, at + 14, type, 2);
    ti_put(&t, at + 16, 2, 1);
}

static bool open_calls(void) {
    uint32_t at;
    ti_pe(&t, 0x8664, BASE, TI_TEXT);
    at = ti_hex(&t, TI_TEXT, "4883ec28");
    for (unsigned i = 0; i < N_FN; i++, at += 5) {
        t.b[at] = 0xE8;
        ti_put(&t, at + 1, FN(i) - (at + 5), 4);
        ti_hex(&t, FN(i), "b801000000 c3");
    }
    ti_hex(&t, at, "4883c428 c3");
    ti_put(&t, 0x4C, SYMS, 4);
    ti_put(&t, 0x50, 4, 4);
    put_symbol(0, "first", FN(0) - TI_TEXT, 0x20);
    put_symbol(1, "inside", FN(1) + 5 - TI_TEXT, 0x20);
    put_symbol(2, "data", FN(2) - TI_TEXT, 0);
    put_symbol(3, "renamed", FN(3) - TI_TEXT, 0x20);
    ti_put(&t, SYMS + 4 * 18, 4, 4);
    return ti_open(&t);
}

static void add_public(re_pdb_t *p, uint32_t rva, const char *name) {
    re_pdb_pub_t s;
    memset(&s, 0, sizeof(s));
    s.va = rva ? BASE + rva : 0;
    s.name = re_str(name);
    RE_CHECK(RE_VEC_PUSH(&p->publics, &t.a, s));
}

static void check_own(void) {
    re_func_t *f = ti_func(&t, FN(3));
    RE_CHECK(f != NULL);
    if (!f)
        return;
    f->name = re_str("chosen");
    f->module = re_str("user");
    RE_CHECK_EQ_U(re_symname_image(&t.im, &t.scan, &t.a), 1);
    RE_CHECK_EQ_STR(ti_name(&t, FN(0)), "first");
    RE_CHECK_EQ_STR(ti_name(&t, FN(1)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(2)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(3)), "chosen");
}

static void check_pdb(void) {
    re_func_t *f = ti_func(&t, FN(5));
    re_pdb_t p;
    re_pdb_init(&p);
    add_public(&p, FN(0), "other");
    add_public(&p, FN(3), "other");
    add_public(&p, FN(4), "from_pdb");
    add_public(&p, FN(5), "real_name");
    add_public(&p, FN(6), "?Open@Hive@ns@@QEAAJPEAX@Z");
    add_public(&p, FN(7), "?run@?1??go@@YAXXZ@YAXXZ");
    add_public(&p, FN(1) + 2, "middle");
    add_public(&p, 0, "nowhere");
    RE_CHECK(f != NULL);
    if (!f)
        return;
    f->name = re_str("j_Sleep");
    f->module = re_str(RE_SEED_MODULE_IMPORT);
    p.status = RE_PDB_MISMATCH;
    RE_CHECK_EQ_U(re_symname_pdb(&p, &t.scan, &t.a), 0);
    RE_CHECK_EQ_STR(ti_name(&t, FN(4)), "(no name)");
    p.status = RE_PDB_OK;
    RE_CHECK_EQ_U(re_symname_pdb(&p, &t.scan, &t.a), 4);
    RE_CHECK_EQ_STR(ti_name(&t, FN(0)), "first");
    RE_CHECK_EQ_STR(ti_name(&t, FN(1)), "(no name)");
    RE_CHECK_EQ_STR(ti_name(&t, FN(3)), "chosen");
    RE_CHECK_EQ_STR(ti_name(&t, FN(4)), "from_pdb");
    RE_CHECK_EQ_STR(ti_name(&t, FN(5)), "real_name");
    RE_CHECK_EQ_STR(ti_name(&t, FN(6)), "ns::Hive::Open");
    RE_CHECK_EQ_STR(ti_name(&t, FN(7)), "?run@?1??go@@YAXXZ@YAXXZ");
    RE_CHECK(re_str_eq_cstr(f->module, RE_SYMNAME_MODULE_PDB));
}

int main(void) {
    RE_CHECK(open_calls());
    if (re_test_fail)
        return re_test_report("symname");
    check_own();
    check_pdb();
    ti_close(&t);
    return re_test_report("symname");
}
