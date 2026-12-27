// test_pdb.c - a GUID match keeps foo, bar, and Point.x; a torn page does not.
// Module: test (C11).
// Owns: the pinned public, procedure, field offset, and the refusals around them.
// Depends: re_pdb, tiny.msf. The field offset is 8, which a swapped read would miss.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/pdb/re_pdb.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/sys/re_config.h"
#include "utils/sys/re_path.h"

#if defined(_WIN32)
#    include <direct.h>
#    define make_dir(p) (void)_mkdir(p)
#    define drop_dir(p) (void)_rmdir(p)
#else
#    include <unistd.h>
#    include <sys/stat.h>
#    define make_dir(p) (void)mkdir(p, 0777)
#    define drop_dir(p) (void)rmdir(p)
#endif

int re_test_count = 0;
int re_test_fail = 0;

static void fill_guid(uint8_t g[16], int base) {
    int i;
    for (i = 0; i < 16; i++)
        g[i] = (uint8_t)(base + i);
}

static const re_pdb_pub_t *find_pub(const re_pdb_t *p, const char *name) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&p->publics); i++) {
        const re_pdb_pub_t *s = RE_VEC_PTR(&p->publics, re_pdb_pub_t, i);
        if (s->name.p && strcmp(s->name.p, name) == 0)
            return s;
    }
    return NULL;
}

static const re_pdb_type_t *find_type(const re_pdb_t *p, const char *name) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&p->types); i++) {
        const re_pdb_type_t *t = RE_VEC_PTR(&p->types, re_pdb_type_t, i);
        if (t->name.p && strcmp(t->name.p, name) == 0)
            return t;
    }
    return NULL;
}

static const re_pdb_field_t *find_field(const re_pdb_t *p, uint32_t owner, const char *name) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&p->fields); i++) {
        const re_pdb_field_t *f = RE_VEC_PTR(&p->fields, re_pdb_field_t, i);
        if (f->owner == owner && f->name.p && strcmp(f->name.p, name) == 0)
            return f;
    }
    return NULL;
}

static int guid_at(re_span_t s) {
    for (size_t i = 0; i + 16u <= s.n; i++) {
        unsigned n = 0;
        while (n < 16u && s.p[i + n] == n + 1u)
            n++;
        if (n == 16u)
            return (int)i;
    }
    return -1;
}

static bool open_fix(re_arena_t *a, re_file_t *f) {
    const char *dir = getenv("RE_FIXTURES");
    char *path;
    if (!dir)
        return false;
    path = re_path_join(a, dir, "tiny.msf");
    return path && re_file_open(path, a, f) == RE_OK && f->whole.n > 56u;
}

static void check_match(re_arena_t *a, re_span_t bytes) {
    uint8_t guid[16];
    re_pdb_t pdb;
    const re_pdb_pub_t *foo;
    const re_pdb_proc_t *bar;
    const re_pdb_local_t *loc;
    const re_pdb_type_t *point;
    const re_pdb_field_t *field;
    const re_pdb_pub_t *g;
    const re_pdb_mod_t *mod;
    const re_pdb_contrib_t *c;
    fill_guid(guid, 1);
    RE_CHECK(re_pdb_read(bytes, guid, 1u, true, false, NULL, a, &pdb) == RE_OK);
    RE_CHECK(pdb.status == RE_PDB_OK);
    RE_CHECK(pdb.guid[0] == 1 && pdb.guid[15] == 16);
    RE_CHECK_EQ_U(pdb.age, 3);
    RE_CHECK_EQ_U(pdb.dbi_age, 1);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 1);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.globals), 1);
    RE_CHECK_EQ_U(pdb.machine, 0x8664);
    foo = find_pub(&pdb, "foo");
    RE_CHECK(foo != NULL);
    RE_CHECK(foo && foo->section == 1 && foo->offset == 0x1000u);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.procs), 1);
    bar = RE_VEC_PTR(&pdb.procs, re_pdb_proc_t, 0);
    RE_CHECK(bar && bar->name.p && strcmp(bar->name.p, "bar") == 0);
    RE_CHECK(bar && bar->size == 0x20u && bar->frame == 0x28u);
    RE_CHECK(bar && bar->section == 1 && bar->offset == 0x1000u);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.locals), 1);
    loc = RE_VEC_PTR(&pdb.locals, re_pdb_local_t, 0);
    RE_CHECK(loc && loc->name.p && strcmp(loc->name.p, "local_x") == 0);
    RE_CHECK(loc && loc->offset == 16 && loc->reg == 335);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.types), 11);
    point = find_type(&pdb, "Point");
    RE_CHECK(point != NULL);
    RE_CHECK(point && point->leaf == 0x1505u && point->size == 16u && point->ref == 0x1000u);
    field = find_field(&pdb, 0x1000u, "x");
    RE_CHECK(field != NULL);
    RE_CHECK(field && field->offset == 8 && field->type_index == 0x74u);
    g = RE_VEC_PTR(&pdb.globals, re_pdb_pub_t, 0);
    RE_CHECK(g && g->name.p && strcmp(g->name.p, "g_counter") == 0);
    RE_CHECK(g && g->offset == 0x2000u && g->section == 1);
    mod = RE_VEC_PTR(&pdb.mods, re_pdb_mod_t, 0);
    RE_CHECK(mod && mod->name.p && strcmp(mod->name.p, "mod") == 0);
    c = RE_VEC_PTR(&pdb.contribs, re_pdb_contrib_t, 0);
    RE_CHECK(c && c->section == 1 && c->offset == 0x1000u && c->size == 0x20u);
}

static uint32_t last_stream_off(re_span_t s) {
    uint32_t page = 0;
    uint32_t map = 0;
    uint32_t n = 0;
    uint32_t dpage = 0;
    uint32_t at;
    uint32_t pg = 0;
    uint32_t i;
    if (!re_rd32(s, 32, &page) || page == 0 || !re_rd32(s, 52, &map))
        return 0;
    if (!re_rd32(s, (uint64_t)map * page, &dpage))
        return 0;
    if (!re_rd32(s, (uint64_t)dpage * page, &n) || n == 0 || n > 64u)
        return 0;
    at = 4u + n * 4u;
    for (i = 0; i < n; i++) {
        uint32_t sz = 0;
        uint32_t np;
        uint32_t k;
        uint64_t base = (uint64_t)dpage * page;
        if (!re_rd32(s, base + 4u + (uint64_t)i * 4u, &sz))
            return 0;
        np = (sz == 0u || sz == 0xFFFFFFFFu) ? 0u : (sz + page - 1u) / page;
        for (k = 0; k < np; k++) {
            if (!re_rd32(s, base + at, &pg))
                return 0;
            at += 4u;
        }
    }
    return pg * page;
}

static void check_torn(re_arena_t *a, re_file_t *f) {
    uint8_t guid[16];
    re_pdb_t pdb;
    re_span_t bytes = f->whole;
    uint32_t off = last_stream_off(bytes);
    uint32_t page = 0;
    uint32_t map = 0;
    uint32_t dpage = 0;
    uint8_t *copy;
    size_t i;
    fill_guid(guid, 1);
    RE_CHECK(re_pdb_read(re_span(bytes.p, 40), guid, 1u, true, false, NULL, a, &pdb) ==
             RE_E_MALFORMED);
    RE_CHECK(pdb.status == RE_PDB_BAD);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 0);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.fields), 0);
    RE_CHECK(off > 8u);
    RE_CHECK(re_pdb_read(re_span(bytes.p, off + 8u), guid, 1u, true, false, NULL, a, &pdb) ==
             RE_OK);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 0);
    RE_CHECK(find_type(&pdb, "Point") != NULL);
    copy = (uint8_t *)re_arena_alloc(a, bytes.n);
    RE_CHECK(copy != NULL);
    for (i = 0; copy && i < bytes.n; i++) {
        uint8_t b = 0;
        re_rd8(bytes, i, &b);
        copy[i] = b;
    }
    re_rd32(bytes, 32, &page);
    re_rd32(bytes, 52, &map);
    re_rd32(bytes, (uint64_t)map * page, &dpage);
    if (copy)
        re_wr32(copy + (uint64_t)dpage * page, 0x00FFFFFFu);
    RE_CHECK(re_pdb_read(re_span(copy, bytes.n), guid, 1u, false, false, NULL, a, &pdb) ==
             RE_E_MALFORMED);
    RE_CHECK(pdb.status == RE_PDB_BAD);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 0);
}

static void check_guid(re_arena_t *a, re_span_t bytes) {
    uint8_t good[16];
    uint8_t bad[16];
    re_pdb_t pdb;
    fill_guid(good, 1);
    fill_guid(bad, 0);
    RE_CHECK(re_pdb_read(bytes, bad, 1u, true, false, NULL, a, &pdb) == RE_E_MALFORMED);
    RE_CHECK(pdb.status == RE_PDB_MISMATCH);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 0);
    RE_CHECK(re_pdb_read(bytes, good, 99u, true, false, NULL, a, &pdb) == RE_E_MALFORMED);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.procs), 0);
    RE_CHECK(re_pdb_read(bytes, good, 3u, true, false, NULL, a, &pdb) == RE_OK);
    RE_CHECK(re_pdb_read(bytes, bad, 1u, true, true, NULL, a, &pdb) == RE_OK);
    RE_CHECK(find_pub(&pdb, "foo") != NULL);
}

static void check_find(re_arena_t *a) {
    re_pdb_where_t w;
    re_pdb_t pdb;
    re_config_t cfg;
    memset(&w, 0, sizeof(w));
    re_config_init(&cfg);
    w.explicit_path = "C:/no/such/antistrefo-tiny.msf";
    RE_CHECK(re_pdb_load(&w, NULL, a, &pdb) == RE_E_NOTFOUND);
    RE_CHECK(pdb.status == RE_PDB_NOT_FOUND);
    w.explicit_path = NULL;
    w.binary_path = "C:/no/such/foo.exe";
    w.cfg = &cfg;
    w.interactive = true;
    cfg.pdb_ask = true;
    RE_CHECK(re_pdb_load(&w, NULL, a, &pdb) == RE_E_NOTFOUND);
    RE_CHECK(pdb.status == RE_PDB_ASK);
    w.interactive = false;
    RE_CHECK(re_pdb_load(&w, NULL, a, &pdb) == RE_E_NOTFOUND);
    RE_CHECK(pdb.status == RE_PDB_NOT_FOUND);
}

static void check_names_only(re_arena_t *a, re_span_t bytes) {
    uint8_t guid[16];
    re_pdb_t pdb;
    fill_guid(guid, 1);
    RE_CHECK(re_pdb_read_names(bytes, guid, 1u, true, false, NULL, a, &pdb) == RE_OK);
    RE_CHECK(find_pub(&pdb, "foo") != NULL);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.procs), 1);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.globals), 0);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.locals), 0);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.types), 0);
}

static bool put_file(const char *path, re_span_t s, int flip) {
    FILE *f = fopen(path, "wb");
    size_t n = 0;
    if (!f)
        return false;
    for (; n < s.n; n++) {
        if (fputc(s.p[n] ^ ((int)n == flip ? 0xFF : 0), f) == EOF)
            break;
    }
    return fclose(f) == 0 && n == s.n;
}

static bool find_with(re_arena_t *a, re_config_t *cfg, const char *stated, const char *dir1,
                      const char *dir2, re_pdb_t *pdb) {
    re_pdb_where_t w;
    re_image_t im;
    re_str_t dirs[2] = {re_str(dir1), re_str(dir2 ? dir2 : dir1)};
    memset(&im, 0, sizeof(im));
    memset(&w, 0, sizeof(w));
    re_config_init(cfg);
    for (int i = 0; i < 2; i++)
        RE_CHECK(RE_VEC_PUSH(&cfg->search_paths, a, dirs[i]));
    fill_guid(im.pdb.guid, 1);
    im.pdb.age = 1;
    im.pdb.path = re_str(stated);
    im.pdb.present = true;
    w.binary_path = "C:/no/such/foo.exe";
    w.cfg = cfg;
    w.names_only = true;
    return re_pdb_load(&w, &im, a, pdb) == RE_OK;
}

static void check_folders(re_arena_t *a, re_span_t bytes) {
    static const char kId[] = "re_test_sym/tiny.msf/0403020106050807090A0B0C0D0E0F101";
    const char *dir = getenv("RE_FIXTURES");
    char *file = re_path_join(a, kId, "tiny.msf");
    re_config_t cfg;
    re_pdb_t pdb;
    make_dir("re_test_sym");
    make_dir("re_test_sym/tiny.msf");
    make_dir(kId);
    make_dir("re_test_old");
    RE_CHECK(file && put_file(file, bytes, -1));
    RE_CHECK(put_file("re_test_old/tiny.msf", bytes, guid_at(bytes)));
    RE_CHECK(find_with(a, &cfg, "X:/gone/tiny.msf", "re_test_sym", NULL, &pdb));
    RE_CHECK(find_pub(&pdb, "foo") != NULL);
    RE_CHECK(!find_with(a, &cfg, "X:/gone/tiny.msf", "re_test_old", NULL, &pdb));
    RE_CHECK(pdb.status == RE_PDB_MISMATCH);
    RE_CHECK_EQ_U(RE_VEC_LEN(&pdb.publics), 0);
    RE_CHECK(find_with(a, &cfg, "X:/gone/tiny.msf", "re_test_old", dir, &pdb));
    RE_CHECK(!find_with(a, &cfg, "X:/gone/..", "re_test_sym", NULL, &pdb));
    RE_CHECK(pdb.status == RE_PDB_NOT_FOUND);
    remove(file);
    remove("re_test_old/tiny.msf");
    drop_dir("re_test_old");
    drop_dir(kId);
    drop_dir("re_test_sym/tiny.msf");
    drop_dir("re_test_sym");
}

int main(void) {
    re_arena_t a;
    re_file_t f;
    re_arena_init(&a, 65536);
    if (!open_fix(&a, &f)) {
        RE_FAIL("tiny.msf missing; RE_FIXTURES must point at tests/fixtures");
    } else {
        check_match(&a, f.whole);
        check_torn(&a, &f);
        check_guid(&a, f.whole);
        check_names_only(&a, f.whole);
        check_folders(&a, f.whole);
        re_file_close(&f);
    }
    check_find(&a);
    re_arena_free(&a);
    return re_test_report("pdb");
}
