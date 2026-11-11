// test_user.c - a prototype survives a reload beside a rename at the same RVA.
// Module: test (C11).
// Owns: the kind-byte round trip. A same-RVA collapse fails the rename pin.
// Depends: re_alt, re_db_user, re_cdecl. No sidecar file is written.
#include "re_test.h"

#include <string.h>

#include "features/analysis/re_alt.h"
#include "features/db/re_db.h"
#include "features/type/re_cdecl.h"

int re_test_count = 0;
int re_test_fail = 0;

static void round_trip(void) {
    re_arena_t a;
    re_alt_t m;
    re_alt_t back;
    re_db_t db;
    re_strbuf_t sb;
    re_func_t fn;
    const re_alt_ent_t *e;
    uint8_t *buf;
    bool bad = true;
    re_arena_init(&a, 1u << 20);
    re_alt_init(&m, &a);
    RE_CHECK(re_cdecl_ok(re_str("int foo(int a)")));
    RE_CHECK(re_cdecl_ok(re_str("struct S { int x; }")));
    RE_CHECK(!re_cdecl_ok(re_str("!!!")));
    RE_CHECK(re_alt_set(&m, 0x1000u, re_str("keep_me")));
    RE_CHECK(re_user_set(&m, RE_USER_PROTO, 0x1000u, 0, re_str("int foo(int a)"), re_str("")));
    re_strbuf_init(&sb, &a);
    re_db_user_encode(&m, &sb);
    RE_CHECK(sb.p != NULL && sb.len > 16u);
    buf = (uint8_t *)re_arena_alloc(&a, sb.len + 16u);
    RE_CHECK(buf != NULL);
    if (!buf)
        return;
    memset(buf, 0, 16);
    memcpy(buf + 16, sb.p, sb.len);
    memset(&db, 0, sizeof(db));
    db.ok = true;
    db.user_off = 16;
    db.file.whole = re_span(buf, sb.len + 16u);
    re_alt_init(&back, &a);
    RE_CHECK(re_db_user_load(&db, &back, &bad));
    RE_CHECK(!bad);
    RE_CHECK_EQ_U(RE_VEC_LEN(&back.ents), 2u);
    e = re_alt_find(&back, 0x1000u);
    RE_CHECK(e && re_str_eq_cstr(e->name, "keep_me"));
    e = re_user_find(&back, RE_USER_PROTO, 0x1000u, 0);
    RE_CHECK(e && re_str_eq_cstr(e->name, "int foo(int a)"));
    memset(&fn, 0, sizeof(fn));
    fn.rva = 0x1000u;
    fn.va = 0x140001000ull;
    fn.size = 32;
    RE_CHECK(re_user_text_stale(&back, NULL, 0x140000000ull, &fn));
    fn.rva = 0x2000u;
    RE_CHECK(!re_user_text_stale(&back, NULL, 0x140000000ull, &fn));
    re_arena_free(&a);
}

int main(void) {
    round_trip();
    return re_test_report("user");
}
