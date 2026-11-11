// test_go.c - pclntab versions, refused tables, ABI, and the C-like Go text.
// Module: test (C11).
// Owns: the content pins for each layout and each corrupt blob.
// Depends: re_test.h, go_fix.h, the Go readers. A count alone is not a pass.
#include "re_test.h"

#include "go_fix.h"

#include "features/code/re_func.h"
#include "features/golang/abi/re_goabi.h"
#include "features/golang/abi/re_goname.h"
#include "features/golang/abi/re_gopat.h"
#include "features/golang/re_go.h"
#include "features/golang/re_go_wire.h"
#include "features/hl/re_hl.h"
#include "features/str/re_fatstr.h"

#include <string.h>

int re_test_count = 0;
int re_test_fail = 0;

static bool same(re_str_t s, const char *c) {
    size_t n = strlen(c);
    return s.n == n && (n == 0 || memcmp(s.p, c, n) == 0);
}

static const re_gofunc_t *fn_named(const re_go_t *g, const char *name) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&g->funcs); i++) {
        const re_gofunc_t *f = RE_VEC_PTR(&g->funcs, re_gofunc_t, i);
        if (same(f->name, name))
            return f;
    }
    return NULL;
}

static const re_gotype_t *ty_kind(const re_go_t *g, uint8_t kind) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&g->types); i++) {
        const re_gotype_t *t = RE_VEC_PTR(&g->types, re_gotype_t, i);
        if ((t->kind & 31u) == kind)
            return t;
    }
    return NULL;
}

static bool field_is(const re_go_t *g, const re_gotype_t *t, const char *name, int32_t off) {
    uint32_t i;
    if (!t)
        return false;
    for (i = 0; i < t->n_fields; i++) {
        const re_gofield_t *f = RE_VEC_PTR(&g->fields, re_gofield_t, t->field0 + i);
        if (f->offset == off && f->auth && same(f->name, name))
            return true;
    }
    return false;
}

static void pin_pc(const re_gofunc_t *f) {
    RE_CHECK(f != NULL);
    if (!f)
        return;
    RE_CHECK(f->has_sp && f->sp == 8);
    RE_CHECK(f->has_line && f->line == 10);
    RE_CHECK(f->has_file && same(f->file, "main.go"));
}

static void test_old(re_arena_t *a, const unsigned char *p, size_t n, uint32_t ver) {
    re_go_t g;
    const re_gofunc_t *main_fn;
    const re_gofunc_t *add;
    RE_CHECK(re_go_open(re_span(p, n), GO_FIX_TEXT_LO, GO_FIX_TEXT_HI, GO_FIX_ENTRY, NULL, a, &g));
    RE_CHECK_EQ_U(g.info.version, ver);
    RE_CHECK_EQ_U(g.info.n_funcs, 2);
    RE_CHECK_EQ_U(g.info.n_named, 2);
    RE_CHECK_EQ_U(g.info.ptr_size, 8);
    main_fn = fn_named(&g, "main.main");
    add = fn_named(&g, "main.add");
    pin_pc(main_fn);
    pin_pc(add);
    RE_CHECK(main_fn && main_fn->va == 0);
    RE_CHECK(add && add->va == 0x10);
    if (ver == 12) {
        RE_CHECK(g.info.types_unavailable);
        RE_CHECK(!g.info.found_module);
        RE_CHECK_EQ_U(main_fn->abi, RE_GO_ABI0);
    }
    if (ver == 16)
        RE_CHECK(main_fn && main_fn->abi == RE_GO_ABI0);
    if (ver == 18)
        RE_CHECK(main_fn && main_fn->abi == RE_GO_ABI_INT);
}

static void test_v20_names(const re_go_t *g) {
    const re_gofunc_t *add = fn_named(g, "main.add");
    const re_gosym_t *eq = NULL;
    const re_gosym_t *obf = NULL;
    size_t i;
    const re_goinl_t *inl;
    pin_pc(fn_named(g, "main.main"));
    pin_pc(add);
    RE_CHECK(add && add->args == 16 && add->n_inl == 1 && add->abi == RE_GO_ABI_INT);
    if (add && add->n_inl == 1) {
        inl = RE_VEC_PTR(&g->inls, re_goinl_t, add->inl0);
        RE_CHECK(same(inl->name, "main.inner"));
    }
    for (i = 0; i < RE_VEC_LEN(&g->syms); i++) {
        const re_gosym_t *s = RE_VEC_PTR(&g->syms, re_gosym_t, i);
        if (same(s->name, "type..eq.main.T"))
            eq = s;
        if (same(s->name, "HsoIu7ab"))
            obf = s;
    }
    RE_CHECK(eq && (eq->flags & RE_GO_NF_GENERATED) != 0 && same(eq->name, "type..eq.main.T"));
    RE_CHECK(obf && (obf->flags & RE_GO_NF_OBFUSCATED) != 0 && same(obf->name, "HsoIu7ab"));
}

static void test_v20_types(re_arena_t *a, const re_go_t *g) {
    const re_gotype_t *str = ty_kind(g, RE_GO_K_STRING);
    const re_gotype_t *st = ty_kind(g, RE_GO_K_STRUCT);
    const re_gotype_t *iface = ty_kind(g, RE_GO_K_INTERFACE);
    const re_gotype_t *map = ty_kind(g, RE_GO_K_MAP);
    const re_goitab_t *it;
    re_strbuf_t text;
    re_span_t lit;
    re_tys_t tys;
    const re_ty_field_t *f0;
    RE_CHECK(g->info.found_module && g->info.found_buildinfo);
    RE_CHECK(same(g->info.toolchain, "go1.20.0"));
    RE_CHECK_EQ_U(g->info.text_va, 0);
    RE_CHECK_EQ_U(g->info.etext_va, GO_FIX_TEXT_HI);
    RE_CHECK_EQ_U(g->info.typelinks_n, 5);
    RE_CHECK_EQ_U(g->info.itablinks_n, 1);
    RE_CHECK(field_is(g, str, "ptr", 0) && field_is(g, str, "len", 8));
    RE_CHECK(field_is(g, st, "X", 0));
    RE_CHECK(iface && iface->n_meth == 1 && same(iface->name, "iface"));
    RE_CHECK(map && !map->opaque && map->key != RE_GO_TY_NONE);
    RE_CHECK_EQ_U(RE_VEC_LEN(&g->itabs), 1);
    if (RE_VEC_LEN(&g->itabs) == 1) {
        it = RE_VEC_PTR(&g->itabs, re_goitab_t, 0);
        re_strbuf_init(&text, a);
        RE_CHECK(re_goitab_text(it, &text));
        RE_CHECK(text.p && strstr(text.p, "iface.Method()") && strstr(text.p, "Point"));
        RE_CHECK(strstr(text.p, "0x10"));
    }
    RE_CHECK(re_go_string(re_span(go_fix_v20, go_fix_v20_n), NULL, GO_FIX20_STR, 8, &lit));
    RE_CHECK(lit.n == 2 && lit.p[0] == 'h' && lit.p[1] == 'i');
    re_tys_init(&tys);
    RE_CHECK(re_go_wire_types(g, &tys, a));
    f0 = re_ty_field_at(&tys, 0);
    RE_CHECK(f0 && f0->auth);
}

static void test_v20(re_arena_t *a) {
    re_go_t g;
    re_vec_t syms;
    re_goinfo_t info;
    RE_CHECK(re_go_open(re_span(go_fix_v20, go_fix_v20_n), GO_FIX_TEXT_LO, GO_FIX_TEXT_HI,
                        GO_FIX_ENTRY, NULL, a, &g));
    RE_CHECK_EQ_U(g.info.version, 20);
    RE_CHECK_EQ_U(g.info.n_funcs, 4);
    RE_CHECK_EQ_U(g.info.magic, 0xfffffff1u);
    RE_CHECK_EQ_U(g.info.pcln_off, GO_FIX_PCLN);
    test_v20_names(&g);
    test_v20_types(a, &g);
    re_vec_init(&syms, sizeof(re_gosym_t));
    memset(&info, 0, sizeof(info));
    RE_CHECK(re_gopath_scan(re_span(go_fix_v20, go_fix_v20_n), 0, GO_FIX_TEXT_HI, GO_FIX_ENTRY, a,
                            &syms, &info));
    RE_CHECK_EQ_U(info.n_named, 4);
    RE_CHECK(same(RE_VEC_PTR(&syms, re_gosym_t, 0)->name, "main.main"));
}

static void test_refuse(re_arena_t *a, const unsigned char *p, size_t n, uint64_t entry) {
    re_vec_t syms;
    re_goinfo_t info;
    re_vec_init(&syms, sizeof(re_gosym_t));
    memset(&info, 0, sizeof(info));
    RE_CHECK(!re_gopath_scan(re_span(p, n), 0, GO_FIX_TEXT_HI, entry, a, &syms, &info));
    RE_CHECK_EQ_U(RE_VEC_LEN(&syms), 0);
}

static void test_future(re_arena_t *a) {
    re_go_t g;
    RE_CHECK(re_go_open(re_span(go_fix_future, go_fix_future_n), GO_FIX_TEXT_LO, GO_FIX_TEXT_HI,
                        GO_FIX_ENTRY, NULL, a, &g));
    RE_CHECK_EQ_U(g.info.version, 0);
    RE_CHECK(g.info.names_only && g.info.types_unavailable);
    RE_CHECK_EQ_U(g.info.magic, 0xfffffff2u);
    RE_CHECK_EQ_U(g.info.n_named, 2);
    RE_CHECK(fn_named(&g, "main.main") && fn_named(&g, "main.add"));
    RE_CHECK_EQ_U(RE_VEC_LEN(&g.types), 0);
}

static re_go_arg_t one_int(void) {
    re_go_arg_t a;
    a.size = 8;
    a.align = 8;
    a.n_int = 1;
    a.n_float = 0;
    return a;
}

static void test_abi(re_arena_t *a) {
    re_go_arg_t args[6];
    re_go_arg_t ret;
    re_vec_t slots;
    re_go_slot_t *s;
    uint32_t i;
    for (i = 0; i < 6; i++)
        args[i] = one_int();
    ret = one_int();
    re_vec_init(&slots, sizeof(re_go_slot_t));
    RE_CHECK(re_go_abi_assign(RE_GO_ABI_INT, 0, args, 2, &ret, 1, true, a, &slots));
    RE_CHECK_EQ_U(RE_VEC_LEN(&slots), 3);
    s = RE_VEC_PTR(&slots, re_go_slot_t, 0);
    RE_CHECK(s->cls == RE_GO_CLS_INT && s->reg == 0 && s->auth && !s->result);
    s = RE_VEC_PTR(&slots, re_go_slot_t, 1);
    RE_CHECK(s->cls == RE_GO_CLS_INT && s->reg == 1 && !s->result);
    s = RE_VEC_PTR(&slots, re_go_slot_t, 2);
    RE_CHECK(s->cls == RE_GO_CLS_INT && s->reg == 0 && s->result && s->auth);
    RE_CHECK(strcmp(re_go_reg_name(RE_GO_ABI_INT, 0, RE_GO_CLS_INT, 0), "rax") == 0);
    RE_CHECK(strcmp(re_go_reg_name(RE_GO_ABI_INT, 0, RE_GO_CLS_INT, 1), "rbx") == 0);
    RE_CHECK(strcmp(re_go_reg_name(RE_GO_ABI_C, RE_GO_C_WIN, RE_GO_CLS_INT, 0), "rcx") == 0);
    re_vec_init(&slots, sizeof(re_go_slot_t));
    RE_CHECK(re_go_abi_assign(RE_GO_ABI0, 0, args, 2, NULL, 0, true, a, &slots));
    RE_CHECK(RE_VEC_PTR(&slots, re_go_slot_t, 0)->off == 0);
    RE_CHECK(RE_VEC_PTR(&slots, re_go_slot_t, 1)->off == 8);
    RE_CHECK_EQ_U(re_go_abi_of(16, 0, 0, true), RE_GO_ABI0);
    RE_CHECK_EQ_U(re_go_abi_of(20, RE_GO_FUNCID_WRAPPER, 0, true), RE_GO_ABI0);
    RE_CHECK_EQ_U(re_go_abi_of(20, 0, RE_GO_FLAG_ASM, true), RE_GO_ABI0);
    RE_CHECK_EQ_U(re_go_abi_of(20, 0, 0, false), RE_GO_ABI_C);
    re_vec_init(&slots, sizeof(re_go_slot_t));
    RE_CHECK(!re_go_abi_infer(0, 0, a, &slots));
    RE_CHECK(re_go_abi_infer(0x1u, 0, a, &slots));
    s = RE_VEC_PTR(&slots, re_go_slot_t, 0);
    RE_CHECK(s->cls == RE_GO_CLS_INT && !s->auth);
    re_vec_init(&slots, sizeof(re_go_slot_t));
    RE_CHECK(re_go_abi_assign(RE_GO_ABI_C, RE_GO_C_WIN, args, 5, NULL, 0, true, a, &slots));
    RE_CHECK(RE_VEC_PTR(&slots, re_go_slot_t, 4)->cls == RE_GO_CLS_STACK);
}

static void test_emit(re_arena_t *a) {
    re_strbuf_t b;
    uint8_t tag = 0;
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit_multi(re_str("f"), re_str("a"), 2, &b, &tag));
    RE_CHECK_EQ_STR(b.p, "r0, r1 = f(a)\n");
    RE_CHECK_EQ_U(tag, RE_GO_TAG_RET_MULTI);
    RE_CHECK_EQ_U(re_go_wire_multi(false), RE_HL_RET_MULTI);
    RE_CHECK_EQ_U(re_go_wire_multi(true), RE_HL_SET_MULTI);
    RE_CHECK_EQ_U(re_go_wire_tag(RE_GO_PAT_GO), RE_HL_GO);
    re_strbuf_init(&b, a);
    tag = 9;
    RE_CHECK(re_go_emit(RE_GO_PAT_GO, re_str(""), re_str(""), false, &b, &tag));
    RE_CHECK_EQ_STR(b.p, "go f()\n");
    RE_CHECK_EQ_U(tag, RE_GO_TAG_GO);
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit(RE_GO_PAT_MORESTACK, re_str(""), re_str(""), false, &b, &tag));
    RE_CHECK(b.len == 0);
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit(RE_GO_PAT_CHECK, re_str(""), re_str(""), false, &b, &tag));
    RE_CHECK(b.len == 0);
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit(RE_GO_PAT_CHECK, re_str(""), re_str(""), true, &b, &tag));
    RE_CHECK_EQ_STR(b.p, "check()\n");
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit(RE_GO_PAT_DUFFZERO, re_str(""), re_str(""), false, &b, &tag));
    RE_CHECK_EQ_STR(b.p, "memset(p, 0, n)\n");
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_emit(RE_GO_PAT_DUFFCOPY, re_str(""), re_str(""), false, &b, &tag));
    RE_CHECK_EQ_STR(b.p, "memcpy(d, s, n)\n");
    re_strbuf_init(&b, a);
    RE_CHECK(re_go_polish(re_str("runtime.morestack()\nx = 1\n"), false, &b));
    RE_CHECK(b.p && strstr(b.p, "morestack") == NULL && strstr(b.p, "x = 1"));
}

static void test_names(void) {
    re_go_name_t n;
    re_go_name_split(re_str("main.(*T).M"), &n);
    RE_CHECK((n.flags & RE_GO_NF_METHOD) != 0);
    RE_CHECK(same(n.recv, "*T") && same(n.fn, "M") && same(n.pkg, "main"));
    re_go_name_split(re_str("go.shape.int"), &n);
    RE_CHECK((n.flags & RE_GO_NF_GENERIC) != 0);
    re_go_name_split(re_str("type..hash.main.T"), &n);
    RE_CHECK((n.flags & RE_GO_NF_GENERATED) != 0);
    RE_CHECK_EQ_U(re_go_pat_of(re_str("runtime.newproc")), RE_GO_PAT_GO);
    RE_CHECK_EQ_U(re_go_pat_of(re_str("runtime.gcWriteBarrier")), RE_GO_PAT_BARRIER);
}

static void test_fatstr(void) {
    unsigned char buf[4] = {'a', 'b', 'c', 'd'};
    re_span_t s;
    RE_CHECK(re_fatstr(re_span(buf, 4), 0, 0, 4, &s));
    RE_CHECK(s.n == 4 && memcmp(s.p, "abcd", 4) == 0);
    RE_CHECK(!re_fatstr(re_span(buf, 4), 0, 0, 5, &s));
    RE_CHECK(re_fatstr(re_span(buf, 4), 99, 0, 0, &s));
    RE_CHECK(s.n == 0);
}

static void test_seed(re_arena_t *a) {
    re_fscan_t scan;
    re_vec_t syms;
    re_gosym_t s0;
    re_gosym_t s1;
    re_func_t exist;
    re_fscan_init(&scan);
    memset(&exist, 0, sizeof(exist));
    exist.va = 0x1000;
    exist.size = 0x100;
    RE_CHECK(RE_VEC_PUSH(&scan.funcs, a, exist));
    re_vec_init(&syms, sizeof(re_gosym_t));
    memset(&s0, 0, sizeof(s0));
    memset(&s1, 0, sizeof(s1));
    s0.va = 0x1000;
    s0.name = re_str("main.main");
    s1.va = 0x1040;
    s1.name = re_str("main.add");
    RE_CHECK(RE_VEC_PUSH(&syms, a, s0));
    RE_CHECK(RE_VEC_PUSH(&syms, a, s1));
    RE_CHECK(re_go_seed(&scan, &syms, 0x1100, a));
    RE_CHECK_EQ_U(RE_VEC_LEN(&scan.funcs), 2);
    RE_CHECK_EQ_U(RE_VEC_PTR(&scan.funcs, re_func_t, 0)->size, 0x40);
    RE_CHECK_EQ_U(RE_VEC_PTR(&scan.funcs, re_func_t, 1)->va, 0x1040);
    RE_CHECK(same(RE_VEC_PTR(&scan.funcs, re_func_t, 1)->module, "go"));
}

static void test_map24(re_arena_t *a) {
    unsigned char b[96];
    re_gomod_t md;
    re_vec_t types;
    re_vec_t fields;
    re_vec_t methods;
    const re_gotype_t *t;
    memset(b, 0, sizeof(b));
    b[0] = 8;
    b[23] = RE_GO_K_MAP;
    b[40] = 64;
    b[64] = 1;
    b[65] = 1;
    b[66] = 'M';
    memset(&md, 0, sizeof(md));
    md.ok = true;
    md.ptr = 8;
    md.etypes = 80;
    md.typelinks = 80;
    md.typelinks_n = 1;
    re_vec_init(&types, sizeof(re_gotype_t));
    re_vec_init(&fields, sizeof(re_gofield_t));
    re_vec_init(&methods, sizeof(re_gometh_t));
    RE_CHECK(re_gotype_load(re_span(b, sizeof(b)), NULL, &md, 24, a, &types, &fields, &methods));
    RE_CHECK_EQ_U(RE_VEC_LEN(&types), 1);
    if (RE_VEC_LEN(&types) != 1)
        return;
    t = RE_VEC_PTR(&types, re_gotype_t, 0);
    RE_CHECK(t->opaque && t->key == RE_GO_TY_NONE);
    RE_CHECK(re_go_map_opaque(24, RE_GO_K_MAP));
    RE_CHECK(!re_go_map_opaque(20, RE_GO_K_MAP));
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 1u << 20);
    test_old(&a, go_fix_v12, go_fix_v12_n, 12);
    test_old(&a, go_fix_v16, go_fix_v16_n, 16);
    test_old(&a, go_fix_v18, go_fix_v18_n, 18);
    test_v20(&a);
    test_refuse(&a, go_fix_bad_echo, go_fix_bad_echo_n, GO_FIX_ENTRY);
    test_refuse(&a, go_fix_bad_order, go_fix_bad_order_n, GO_FIX_ORDER_ENTRY);
    test_refuse(&a, go_fix_trunc, go_fix_trunc_n, GO_FIX_ENTRY);
    test_refuse(&a, go_fix_magic, go_fix_magic_n, GO_FIX_ENTRY);
    test_future(&a);
    test_abi(&a);
    test_emit(&a);
    test_names();
    test_fatstr();
    test_seed(&a);
    test_map24(&a);
    re_arena_free(&a);
    return re_test_report("go");
}
