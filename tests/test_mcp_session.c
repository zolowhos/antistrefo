// test_mcp_session.c - the analyses MCP calls share, and the .asdb written behind them.
// Module: test (C11).
// Owns: reuse, staleness, renames, eviction, the deep pass, and exclusive leases.
// Depends: re_mcp_session, re_db, re_thread, the shared PE fixture. Writes to its cwd.
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#    define _POSIX_C_SOURCE 200809L // setenv, nanosleep
#endif
#include "re_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "features/analysis/re_deep.h"
#include "features/db/re_db.h"
#include "utils/sys/re_thread.h"
#include "mcp/session/re_mcp_session.h"
#include "re_pe_fixture.h"

#if defined(_WIN32)
#    include <direct.h>
#    include <windows.h>
#    define set_env(k, v) _putenv_s(k, v)
#    define make_dir(p) _mkdir(p)
#    define drop_dir(p) _rmdir(p)
#    define nap() Sleep(5)
#else
#    include <time.h>
#    include <unistd.h>
#    include <sys/stat.h>
#    define set_env(k, v) setenv(k, v, 1)
#    define make_dir(p) mkdir(p, 0777)
#    define drop_dir(p) rmdir(p)
static void nap(void) {
    struct timespec t = {0, 5000000};
    nanosleep(&t, NULL);
}
#endif

int re_test_count = 0;
int re_test_fail = 0;

static const char kBin[] = "re_test_ses.sys";
static const char kAlt[] = "re_test_ses.sys.alt";
static const char kDb[] = "re_test_ses.sys.asdb";

static bool put(const char *path, const void *p, size_t n) {
    FILE *f = fopen(path, "wb"); // truncates in place, as MSVC's linker does
    bool ok = f && fwrite(p, 1, n, f) == n;
    if (f)
        fclose(f);
    return ok;
}

static bool present(const char *path) {
    FILE *f = fopen(path, "rb");
    if (f)
        fclose(f);
    return f != NULL;
}

static re_analysis_t *take(re_mcp_lease_t *l, const char *path) {
    memset(l, 0, sizeof(*l));
    return re_mcp_lend(l, path);
}

// The name of the function at rva, as a caller would print it.
static re_str_t name_at(const re_analysis_t *an, uint32_t rva) {
    long i = an ? re_func_index_of(&an->scan, IMAGE_BASE + rva) : -1;
    return i >= 0 ? re_func_at(&an->scan, (size_t)i)->name : re_str("<none>");
}

static void wait_deep(void) {
    for (int i = 0; i < 4000 && re_mcp_session_busy(); i++)
        nap();
    RE_CHECK(!re_mcp_session_busy());
}

static void check_reuse(const uint8_t *img) {
    re_mcp_lease_t one;
    re_mcp_lease_t two;
    re_analysis_t *an;
    const void *funcs;
    uint32_t insns;
    uint8_t next[IMG_BYTES];
    RE_CHECK(put(kBin, img, IMG_BYTES));
    an = take(&one, kBin);
    RE_CHECK(an != NULL);
    if (!an)
        return;
    RE_CHECK(an->db == NULL);
    RE_CHECK_EQ_U(RE_VEC_LEN(&an->scan.funcs), 2u);
    RE_CHECK(re_analysis_pass(an, RE_PASS_SCORE) != NULL);
    RE_CHECK(re_mcp_lend(&one, "other.sys") == NULL); // one lease, one file
    funcs = an->scan.funcs.base;
    insns = re_func_at(&an->scan, 0)->n_insns;
    re_mcp_return(&one);
    RE_CHECK(take(&two, kBin) == an);
    RE_CHECK(an->scan.funcs.base == funcs); // the same table, not an equal one
    re_mcp_return(&two);
    re_mcp_return(&two); // returning nothing is allowed
    // The file is not held between calls, and what it holds now is what is answered.
    memcpy(next, img, sizeof(next));
    next[HDRS] = 0xc3; // the first function now starts with a ret
    RE_CHECK(put(kBin, next, IMG_BYTES));
    an = take(&two, kBin);
    RE_CHECK(an != NULL);
    if (an) {
        RE_CHECK_EQ_U(an->file.whole.p[HDRS], 0xc3);
        RE_CHECK(re_func_at(&an->scan, 0)->n_insns != insns);
    }
    re_mcp_return(&two);
}

static void check_names(const uint8_t *img) {
    static const char kFirst[] = "0x1000=first_name\n";
    static const char kSecond[] = "0x1000=second_name\n";
    re_mcp_lease_t l;
    re_analysis_t *an;
    const void *funcs;
    char was[64];
    RE_CHECK(put(kBin, img, IMG_BYTES));
    an = take(&l, kBin);
    funcs = an ? an->scan.funcs.base : NULL;
    snprintf(was, sizeof(was), "%.*s", (int)name_at(an, TEXT_RVA).n, name_at(an, TEXT_RVA).p);
    re_mcp_return(&l);
    RE_CHECK(put(kAlt, kFirst, sizeof(kFirst) - 1));
    an = take(&l, kBin);
    RE_CHECK(re_str_eq_cstr(name_at(an, TEXT_RVA), "first_name"));
    RE_CHECK(an && an->scan.funcs.base == funcs); // a rename does not cost a new scan
    re_mcp_return(&l);
    RE_CHECK(put(kAlt, kSecond, sizeof(kSecond) - 1));
    an = take(&l, kBin);
    RE_CHECK(re_str_eq_cstr(name_at(an, TEXT_RVA), "second_name"));
    re_mcp_return(&l);
    remove(kAlt);
    an = take(&l, kBin);
    RE_CHECK(re_str_eq_cstr(name_at(an, TEXT_RVA), was));
    re_mcp_return(&l);
}

static void check_refusals(void) {
    static const char kText[] = "not a binary at all\n";
    re_mcp_lease_t l;
    RE_CHECK(take(&l, "re_test_ses_missing.sys") == NULL);
    re_mcp_return(&l);
    RE_CHECK(put("re_test_ses.txt", kText, sizeof(kText) - 1));
    RE_CHECK(take(&l, "re_test_ses.txt") == NULL);
    re_mcp_return(&l);
    RE_CHECK(take(&l, "") == NULL);
    RE_CHECK(re_mcp_lend(NULL, kBin) == NULL);
    remove("re_test_ses.txt");
}

// More files than slots, all held at once: the last is refused rather than taking a slot
// someone is reading, and a slot given back is the one that gets reused.
static void check_eviction(const uint8_t *img) {
    re_mcp_lease_t l[8];
    char path[8][32];
    size_t got = 0;
    for (int i = 0; i < 8; i++) {
        snprintf(path[i], sizeof(path[i]), "re_test_ses_%d.sys", i);
        RE_CHECK(put(path[i], img, IMG_BYTES));
        got += take(&l[i], path[i]) ? 1u : 0u;
    }
    RE_CHECK_EQ_U(got, 4u);
    re_mcp_return(&l[1]);
    {
        re_analysis_t *an = take(&l[7], path[7]);
        RE_CHECK(an && re_str_eq_cstr(an->path, path[7]));
    }
    for (int i = 0; i < 8; i++) {
        re_mcp_return(&l[i]);
        remove(path[i]);
    }
}

static void check_deep(const uint8_t *img) {
    static const char kJunk[] = "not a database";
    static const char kName[] = "0x1000=after_db\n";
    re_mcp_lease_t l;
    re_analysis_t *an;
    char was[64];
    RE_CHECK(put(kBin, img, IMG_BYTES));
    re_mcp_session_drop(kBin);
    remove(kDb);
    set_env("RE_MCP_DEEP", "1");
    an = take(&l, kBin);
    RE_CHECK(an && an->db == NULL); // the first answer does not wait for the deep pass
    re_mcp_return(&l);
    wait_deep();
    RE_CHECK(present(kDb));
    an = take(&l, kBin);
    RE_CHECK(an && an->db != NULL && an->deep); // the next one reads what it wrote
    RE_CHECK_EQ_U(an ? RE_VEC_LEN(&an->scan.funcs) : 0u, 2u);
    snprintf(was, sizeof(was), "%.*s", (int)name_at(an, TEXT_RVA).n, name_at(an, TEXT_RVA).p);
    re_mcp_return(&l);
    // A rename made after the database was written still shows, and still goes away.
    RE_CHECK(put(kAlt, kName, sizeof(kName) - 1));
    an = take(&l, kBin);
    RE_CHECK(an && an->db && re_str_eq_cstr(name_at(an, TEXT_RVA), "after_db"));
    re_mcp_return(&l);
    remove(kAlt);
    an = take(&l, kBin);
    RE_CHECK(re_str_eq_cstr(name_at(an, TEXT_RVA), was));
    re_mcp_return(&l);
    // A damaged database is not worth giving up a good analysis for, and is replaced.
    re_mcp_session_drop(kBin);
    RE_CHECK(put(kDb, kJunk, sizeof(kJunk) - 1));
    an = take(&l, kBin);
    RE_CHECK(an && an->db == NULL && RE_VEC_LEN(&an->scan.funcs) == 2u);
    re_mcp_return(&l);
    wait_deep();
    an = take(&l, kBin);
    RE_CHECK(an && an->db != NULL);
    re_mcp_return(&l);
}

static void check_deep_edges(const uint8_t *img) {
    static const char kWarm[] = "re_test_ses_warm.sys";
    static const char kWarmDb[] = "re_test_ses_warm.sys.asdb";
    static const char kShut[] = "re_test_ses_shut.sys";
    static const char kShutTmp[] = "re_test_ses_shut.sys.asdb.tmp";
    re_mcp_lease_t l;
    re_analysis_t *an;
    RE_CHECK(put(kWarm, img, IMG_BYTES));
    re_mcp_session_warm(kWarm); // open_database alone gets the database started
    wait_deep();
    RE_CHECK(present(kWarmDb));
    // A folder with no room for the database: the answer is the same, without one.
    RE_CHECK(put(kShut, img, IMG_BYTES));
    make_dir(kShutTmp);
    an = take(&l, kShut);
    RE_CHECK(an && RE_VEC_LEN(&an->scan.funcs) == 2u);
    re_mcp_return(&l);
    wait_deep();
    RE_CHECK(!present("re_test_ses_shut.sys.asdb"));
    drop_dir(kShutTmp);
    // After the server says stop, nothing new starts.
    remove(kWarmDb);
    re_mcp_session_stop();
    re_mcp_session_warm(kWarm);
    RE_CHECK(!re_mcp_session_busy());
    RE_CHECK(!present(kWarmDb));
    remove(kWarm);
    remove(kShut);
}

typedef struct {
    re_atomic_t inside[3]; // commands reading each file right now
    re_atomic_t bad;
    re_atomic_t served;
} race_t;

static void race_main(void *arg) {
    static const char *const kFiles[3] = {"re_test_ses_r0.sys", "re_test_ses_r1.sys",
                                          "re_test_ses_r2.sys"};
    race_t *r = (race_t *)arg;
    for (int i = 0; i < 300; i++) {
        int k = i % 3;
        re_mcp_lease_t l;
        re_analysis_t *an = take(&l, kFiles[k]);
        if (!an) {
            re_atomic_add(&r->bad, 1);
            continue;
        }
        if (re_atomic_add(&r->inside[k], 1) != 1 || !re_str_eq_cstr(an->path, kFiles[k]) ||
            RE_VEC_LEN(&an->scan.funcs) != 2u)
            re_atomic_add(&r->bad, 1);
        re_atomic_add(&r->served, 1);
        re_atomic_add(&r->inside[k], -1);
        re_mcp_return(&l);
        if (i % 40 == 0)
            re_mcp_session_drop(kFiles[(k + 1) % 3]);
    }
}

// The view serves each MCP client on its own thread, so calls about one file overlap.
static void check_threads(const uint8_t *img) {
    re_thread_t t[4];
    race_t r;
    memset(&r, 0, sizeof(r));
    RE_CHECK(put("re_test_ses_r0.sys", img, IMG_BYTES));
    RE_CHECK(put("re_test_ses_r1.sys", img, IMG_BYTES));
    RE_CHECK(put("re_test_ses_r2.sys", img, IMG_BYTES));
    for (int i = 0; i < 4; i++)
        RE_CHECK(re_thread_start(&t[i], race_main, &r));
    for (int i = 0; i < 4; i++)
        re_thread_join(&t[i]);
    RE_CHECK_EQ_U(re_atomic_get(&r.bad), 0u);
    RE_CHECK_EQ_U(re_atomic_get(&r.served), 1200u);
    remove("re_test_ses_r0.sys");
    remove("re_test_ses_r1.sys");
    remove("re_test_ses_r2.sys");
}

int main(void) {
    uint8_t img[IMG_BYTES];
    build_pe(img);
    remove(kAlt);
    remove(kDb);
    set_env("RE_MCP_DEEP", "0");
    check_reuse(img);
    check_names(img);
    check_refusals();
    check_eviction(img);
    check_threads(img);
    RE_CHECK(!present(kDb)); // RE_MCP_DEEP=0 means no database at all
    check_deep(img);
    check_deep_edges(img);
    remove(kBin);
    remove(kDb);
    if (re_test_fail)
        printf("%d of %d checks failed\n", re_test_fail, re_test_count);
    return re_test_fail ? 1 : 0;
}
