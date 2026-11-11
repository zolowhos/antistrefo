// test_rust.c - v0 names, panic records, vtables, and the runtime text.
// Module: test (C11).
// Owns: the pins for a kept record and for each near-miss the scanner must drop.
// Depends: re_test.h, the rust readers, tests/fixtures/rust_blob.bin.
#include "re_test.h"

#include "features/eh/re_eh.h"
#include "features/rust/abi/re_rust_abi.h"
#include "features/rust/re_rust.h"
#include "features/rust/re_rust_wire.h"
#include "features/rust/rt/re_rust_rt.h"
#include "features/rust/shape/re_rust_vt.h"
#include "features/type/re_type.h"
#include "utils/sys/re_path.h"

#include <stdlib.h>
#include <string.h>

int re_test_count = 0;
int re_test_fail = 0;

#define BASE 0x140000000ull
#define CODE_OFF 0x2C0u
#define CODE_N 0x20u

static bool eq(re_str_t s, const char *c) {
    size_t n = strlen(c);
    return s.p && s.n == n && memcmp(s.p, c, n) == 0;
}

static bool load_blob(re_arena_t *a, re_file_t *f) {
    const char *dir = getenv("RE_FIXTURES");
    char *path;
    if (!dir)
        return false;
    path = re_path_join(a, dir, "rust_blob.bin");
    return path && re_file_open(path, a, f) == RE_OK;
}

static void open_blob(re_arena_t *a, re_file_t *f, re_rust_t *r) {
    re_rust_in_t in;
    re_rust_fn_t fn;
    memset(&in, 0, sizeof(in));
    in.img = f->whole;
    in.base = BASE;
    in.ro = f->whole;
    in.ro_va = BASE;
    in.code = re_span(f->whole.p + CODE_OFF, CODE_N);
    in.code_va = BASE + CODE_OFF;
    fn.va = BASE + CODE_OFF;
    fn.end = BASE + CODE_OFF + CODE_N;
    in.fns = &fn;
    in.n_fns = 1;
    RE_CHECK(re_rust_open(&in, a, r));
}

static void test_blob(void) {
    re_arena_t a;
    re_file_t f;
    re_rust_t r;
    const re_rust_loc_t *loc;
    const re_rust_vt_t *vt;
    size_t i;
    bool saw_serde = false;
    bool saw_str = false;
    bool saw_vec = false;
    bool saw_opt = false;
    bool saw_res = false;
    bool saw_dyn = false;
    re_arena_init(&a, 0);
    if (!load_blob(&a, &f)) {
        RE_FAIL("rust_blob.bin missing; RE_FIXTURES must point at tests/fixtures");
        re_arena_free(&a);
        return;
    }
    open_blob(&a, &f, &r);
    RE_CHECK(eq(r.version, "1.60.0"));
    RE_CHECK(eq(r.hash, "7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c"));
    RE_CHECK_EQ_U(r.flavor, RE_RUST_FLAVOR_GNU);
    RE_CHECK_EQ_U(RE_VEC_LEN(&r.locs), 1u);
    loc = RE_VEC_PTR(&r.locs, re_rust_loc_t, 0);
    RE_CHECK(loc && loc->line == 42 && loc->col == 0);
    RE_CHECK(loc &&
             eq(loc->note, "/rustc/7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c/library/core/src/"
                           "panic.rs:42:0"));
    RE_CHECK(loc && loc->fn_va == BASE + CODE_OFF);
    RE_CHECK_EQ_U(RE_VEC_LEN(&r.names), 0u);
    RE_CHECK(!re_rust_add_name(&r, &a, loc->file));
    RE_CHECK_EQ_U(RE_VEC_LEN(&r.names), 0u);
    RE_CHECK(re_rust_add_name(&r, &a, re_str("core::ptr::drop_in_place")));
    for (i = 0; i < RE_VEC_LEN(&r.crates); i++) {
        const re_rust_crate_t *c = RE_VEC_PTR(&r.crates, re_rust_crate_t, i);
        if (eq(c->name, "serde") && eq(c->version, "1.0.152"))
            saw_serde = true;
    }
    RE_CHECK(saw_serde);
    RE_CHECK_EQ_U(RE_VEC_LEN(&r.vts), 1u);
    vt = RE_VEC_PTR(&r.vts, re_rust_vt_t, 0);
    RE_CHECK(vt && vt->align == 8 && vt->size == 16 && vt->drop_va == BASE + CODE_OFF);
    for (i = 0; i < RE_VEC_LEN(&r.shapes); i++) {
        const re_rust_shape_t *s = RE_VEC_PTR(&r.shapes, re_rust_shape_t, i);
        if (s->kind == RE_RUST_STRING)
            saw_str = true;
        if (s->kind == RE_RUST_VEC)
            saw_vec = true;
        if (s->kind == RE_RUST_OPTION)
            saw_opt = true;
        if (s->kind == RE_RUST_RESULT)
            saw_res = true;
        if (s->kind == RE_RUST_DYN)
            saw_dyn = true;
    }
    RE_CHECK(saw_str && saw_vec && saw_opt && saw_res && saw_dyn);
    re_file_close(&f);
    re_arena_free(&a);
}

static void test_hash_and_flavor(void) {
    re_arena_t a;
    re_rust_in_t in;
    re_rust_t r;
    static const char kUnk[] =
        "/rustc/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/library/core/src/lib.rs";
    char both[64];
    re_arena_init(&a, 0);
    memset(&in, 0, sizeof(in));
    in.img = re_span(kUnk, sizeof(kUnk) - 1u);
    in.base = 0;
    in.ro = in.img;
    RE_CHECK(re_rust_open(&in, &a, &r));
    RE_CHECK(r.hash.n == 40 && r.version.n == 0);
    memset(both, 0, sizeof(both));
    memcpy(both, "rust_eh_personality", 19);
    memcpy(both + 20, "RSDS", 4);
    memcpy(both + 44, "path", 4);
    in.img = re_span(both, sizeof(both));
    in.ro = in.img;
    RE_CHECK(re_rust_open(&in, &a, &r));
    RE_CHECK_EQ_U(r.flavor, RE_RUST_FLAVOR_GNU);
    re_arena_free(&a);
}

static void test_abi(void) {
    re_rust_live_t cal;
    re_rust_live_t clr;
    re_rust_abi_t out;
    memset(&cal, 0, sizeof(cal));
    memset(&clr, 0, sizeof(clr));
    cal.n_arg = 2;
    cal.rax = true;
    cal.rdx = true;
    clr = cal;
    RE_CHECK(re_rust_abi_infer(RE_RUST_CC_SYSV, &cal, &clr, &out));
    RE_CHECK_EQ_U(out.ret, RE_RUST_RET_PAIR);
    RE_CHECK_EQ_U(out.n_arg, 2u);
    clr.rdx = false;
    RE_CHECK(!re_rust_abi_infer(RE_RUST_CC_WIN, &cal, &clr, &out));
    cal.sret = true;
    clr.sret = true;
    clr.rdx = true;
    RE_CHECK(re_rust_abi_infer(RE_RUST_CC_WIN, &cal, &clr, &out));
    RE_CHECK_EQ_U(out.ret, RE_RUST_RET_SRET);
    RE_CHECK(!re_rust_abi_infer(0, &cal, NULL, &out));
}

static void test_rt(void) {
    re_arena_t a;
    re_strbuf_t b;
    uint8_t k = 0;
    re_arena_init(&a, 0);
    RE_CHECK(re_rust_rt_kind(re_str("core::panicking::panic_bounds_check"), &k));
    RE_CHECK_EQ_U(k, RE_RUST_RT_BOUNDS);
    RE_CHECK(re_rust_rt_noreturn(k));
    re_strbuf_init(&b, &a);
    RE_CHECK(re_rust_rt_text(k, re_str(""), re_str("a.rs"), 3, 1, false, &b));
    RE_CHECK_EQ_U(b.len, 0u);
    RE_CHECK(re_rust_rt_text(k, re_str("idx"), re_str("a.rs"), 3, 1, true, &b));
    RE_CHECK(b.len > 0 && memcmp(b.p, "panic_bounds_check(", 19) == 0);
    RE_CHECK(re_rust_rt_kind(re_str("alloc::alloc::__rust_alloc"), &k));
    RE_CHECK_EQ_U(k, RE_RUST_RT_ALLOC);
    RE_CHECK(re_rust_rt_kind(re_str("std::sync::Arc::<u8>::clone"), &k));
    RE_CHECK_EQ_U(k, RE_RUST_RT_ARC);
    re_arena_free(&a);
}

static void test_fmt_sig(void) {
    re_arena_t a;
    re_strbuf_t b;
    uint8_t raw[64];
    re_vec_t sigs;
    re_rust_sig_t one;
    const char *text = "core::ptr::drop_in_place\t*mut u8\n# note\nbad line\n";
    re_arena_init(&a, 0);
    memset(raw, 0, sizeof(raw));
    memcpy(raw + 32, "hello", 5);
    memcpy(raw + 40, "world", 5);
    re_wr64(raw, 32);
    re_wr64(raw + 8, 5);
    re_wr64(raw + 16, 40);
    re_wr64(raw + 24, 5);
    re_strbuf_init(&b, &a);
    RE_CHECK(re_rust_fmt_args(re_span(raw, sizeof(raw)), 0, 0, 2, &a, &b));
    RE_CHECK(b.p && strcmp(b.p, "/* format_args!(\"hello{}world\") */") == 0);
    re_vec_init(&sigs, sizeof(re_rust_sig_t));
    RE_CHECK(!re_rust_sig_parse(re_span(text, strlen(text)), &a, &sigs));
    RE_CHECK_EQ_U(RE_VEC_LEN(&sigs), 0u);
    text = "core::ptr::drop_in_place\t*mut u8\n";
    RE_CHECK(re_rust_sig_parse(re_span(text, strlen(text)), &a, &sigs));
    RE_CHECK(re_rust_sig_find(&sigs, re_str("core::ptr::drop_in_place"), &one));
    RE_CHECK(eq(one.proto, "*mut u8"));
    re_arena_free(&a);
}

static void test_eh_and_types(void) {
    re_arena_t a;
    re_vec_t in;
    re_vec_t out;
    re_eh_try_t row;
    re_rust_t r;
    re_tys_t tys;
    re_tc_fact_t fact;
    const re_ty_field_t *f;
    re_strbuf_t b;
    re_arena_init(&a, 0);
    re_vec_init(&in, sizeof(re_eh_try_t));
    re_vec_init(&out, sizeof(re_eh_try_t));
    memset(&row, 0, sizeof(row));
    row.fmt = RE_EH_FMT_LSDA;
    row.kind = RE_EH_CLEANUP;
    RE_CHECK(RE_VEC_PUSH(&in, &a, row));
    row.kind = RE_EH_CATCH;
    RE_CHECK(RE_VEC_PUSH(&in, &a, row));
    row.fmt = RE_EH_FMT_FH3;
    row.kind = RE_EH_CATCH;
    RE_CHECK(RE_VEC_PUSH(&in, &a, row));
    RE_CHECK(re_rust_eh_filter(&in, RE_RUST_FLAVOR_GNU, false, &a, &out));
    RE_CHECK_EQ_U(RE_VEC_LEN(&out), 1u);
    RE_CHECK(RE_VEC_PTR(&out, re_eh_try_t, 0)->kind == RE_EH_CATCH);
    re_rust_init(&r);
    r.version = re_str("1.60.0");
    r.hash = re_str("7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c");
    RE_CHECK(re_rust_wire_fact(&r, &a, &fact));
    RE_CHECK(eq(fact.text, "rustc 1.60.0 7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c"));
    re_tys_init(&tys);
    RE_CHECK(re_ty_field(&tys, 0, 8, true, "keep", &a));
    {
        re_rust_shape_t s;
        s.kind = RE_RUST_STR;
        s.va = 0;
        s.aux = 4;
        s.size = 16;
        RE_CHECK(RE_VEC_PUSH(&r.shapes, &a, s));
    }
    RE_CHECK(re_rust_wire_types(&r, &tys, &a));
    f = re_ty_field_at(&tys, 0);
    RE_CHECK(f && f->auth && strcmp(f->name, "keep") == 0);
    re_strbuf_init(&b, &a);
    RE_CHECK(re_rust_vt_call(2, &b));
    RE_CHECK(b.p && strcmp(b.p, "obj.vtable->method_2(obj.data)") == 0);
    RE_CHECK(re_rust_wire_unwind(NULL, RE_RUST_FLAVOR_GNU, false, &a, &out));
    re_arena_free(&a);
}

static void test_sig_file(void) {
    const char *path = getenv("RE_RUST_SIG");
    re_arena_t a;
    re_file_t f;
    re_vec_t sigs;
    re_rust_sig_t one;
    re_rust_in_t in;
    re_rust_t r;
    static const char kVer[] =
        "/rustc/58cf8f9c35b355199727627d07ae34a4e2846d67/library/core/src/lib.rs";
    if (!path) {
        RE_FAIL("RE_RUST_SIG is unset");
        return;
    }
    re_arena_init(&a, 0);
    RE_CHECK(re_file_open(path, &a, &f) == RE_OK);
    re_vec_init(&sigs, sizeof(one));
    RE_CHECK(re_rust_sig_parse(f.whole, &a, &sigs));
    RE_CHECK(RE_VEC_LEN(&sigs) > 200u);
    RE_CHECK(re_rust_sig_find(&sigs, re_str("core::panicking::panic_nounwind_fmt"), &one));
    RE_CHECK(eq(one.proto, "-"));
    RE_CHECK(re_rust_sig_find(&sigs, re_str("<str>::from_utf8"), &one));
    memset(&in, 0, sizeof(in));
    in.img = re_span(kVer, sizeof(kVer) - 1u);
    in.base = 0;
    in.ro = in.img;
    RE_CHECK(re_rust_open(&in, &a, &r));
    RE_CHECK(eq(r.version, "1.99.1"));
    re_file_close(&f);
    re_arena_free(&a);
}

int main(void) {
    test_blob();
    test_hash_and_flavor();
    test_abi();
    test_rt();
    test_fmt_sig();
    test_sig_file();
    test_eh_and_types();
    return re_test_report("rust");
}
