// test_config.c - known config fields round trip, and an unknown key stays.
// Module: test (C11).
// Owns: a temp config.json and the assertions on what save writes back.
// Depends: re_config. A missing key in the reload is a failure, not a count.
#include "re_test.h"

#include <stdio.h>

#include "utils/json/re_jr.h"
#include "utils/mem/re_arena.h"
#include "utils/sys/re_config.h"
#include "utils/text/re_str.h"

int re_test_count = 0;
int re_test_fail = 0;

static const char *kPath = "re_config_round.json";

static void write_raw(void) {
    FILE *f = fopen(kPath, "wb");
    const char *s =
        "{\"show_checks\":true,\"model\":{\"path\":\"x\"},"
        "\"pdb\":{\"ask\":true,\"search_paths\":[\"a\"],\"extra\":1}}";
    RE_CHECK(f != NULL);
    if (f) {
        fputs(s, f);
        fclose(f);
    }
}

static void check_round(void) {
    re_arena_t a;
    re_config_t c;
    const re_jr_t *model;
    const re_jr_t *extra;
    re_arena_init(&a, 65536);
    write_raw();
    RE_CHECK(re_config_load(&c, kPath, &a) == RE_OK);
    RE_CHECK(c.show_checks);
    RE_CHECK(c.pdb_ask);
    RE_CHECK_EQ_U(RE_VEC_LEN(&c.search_paths), 1);
    RE_CHECK(re_str_eq_cstr(RE_VEC_AT(&c.search_paths, re_str_t, 0), "a"));
    RE_CHECK(re_config_set(&c, &a, "show_checks", "false"));
    RE_CHECK(re_config_save(&c, kPath, &a) == RE_OK);
    re_arena_reset(&a);
    RE_CHECK(re_config_load(&c, kPath, &a) == RE_OK);
    RE_CHECK(!c.show_checks);
    RE_CHECK(c.pdb_ask);
    RE_CHECK(re_str_eq_cstr(RE_VEC_AT(&c.search_paths, re_str_t, 0), "a"));
    {
        const re_jr_t *mobj = c.doc ? re_jr_get(c.doc, "model") : NULL;
        const re_jr_t *pdb = c.doc ? re_jr_get(c.doc, "pdb") : NULL;
        model = mobj ? re_jr_get(mobj, "path") : NULL;
        extra = pdb ? re_jr_get(pdb, "extra") : NULL;
    }
    RE_CHECK(model && re_str_eq_cstr(model->str, "x"));
    RE_CHECK(extra && re_jr_i64(extra, 0) == 1);
    RE_CHECK(re_config_load(&c, "re_config_missing.json", &a) == RE_OK);
    RE_CHECK(!c.show_checks);
    RE_CHECK(!c.pdb_ask);
    {
        FILE *bad = fopen("re_config_bad.json", "wb");
        RE_CHECK(bad != NULL);
        if (bad) {
            fputs("{", bad);
            fclose(bad);
        }
        RE_CHECK(re_config_load(&c, "re_config_bad.json", &a) == RE_E_MALFORMED);
        remove("re_config_bad.json");
    }
    remove(kPath);
    re_arena_free(&a);
}

int main(void) {
    check_round();
    return re_test_report("config");
}
