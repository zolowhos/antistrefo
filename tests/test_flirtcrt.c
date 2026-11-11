// test_flirtcrt.c - one MinGW pattern hashed out of libgcc, and a miss.
// Module: test (C11).
// Owns: the ___chkstk_ms bytes and the glibc skip line.
// Depends: scripts/flirt/crt.sig. A prologue that is not those bytes stays unnamed.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/code/re_func.h"
#include "features/lib/re_flirt.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/sys/re_path.h"

int re_test_count = 0;
int re_test_fail = 0;

#define FC_BASE 0x180000000ull
#define FC_RVA 0x1000u
#define FC_HDR 0x200u
#define FC_CODE 0x40u
#define FC_BYTES (FC_HDR + FC_CODE)

/* First 24 bytes of ___chkstk_ms in the installed MinGW libgcc.a. */
static const char kChk[] = "5150483d00100000488d4c241872194881e9001000004883";

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

static int hex_byte(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static size_t plant(uint8_t *dst, size_t cap, const char *hex) {
    size_t n = 0;
    size_t i = 0;
    while (hex[i] && hex[i + 1] && n < cap) {
        int hi = hex_byte(hex[i]);
        int lo = hex_byte(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        dst[n++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    if (n < cap)
        dst[n] = 0xC3;
    return n;
}

static void build(uint8_t *img, const char *hex) {
    uint8_t *coff = img + 0x44;
    uint8_t *opt;
    uint8_t *sec;
    memset(img, 0, FC_BYTES);
    put16(img, 0x5A4D);
    put32(img + 0x3C, 0x40);
    put32(img + 0x40, 0x00004550u);
    put16(coff, 0x8664);
    put16(coff + 2, 1);
    put16(coff + 16, 0xF0);
    put16(coff + 18, 0x0022);
    opt = coff + 20;
    put16(opt, 0x20B);
    put32(opt + 16, FC_RVA);
    put64(opt + 24, FC_BASE);
    put32(opt + 56, 0x2000);
    put16(opt + 68, 3);
    put32(opt + 108, 16);
    sec = img + 0x148;
    memcpy(sec, ".text", 5);
    put32(sec + 8, FC_CODE);
    put32(sec + 12, FC_RVA);
    put32(sec + 16, FC_CODE);
    put32(sec + 20, FC_HDR);
    put32(sec + 36, 0x60000020u);
    plant(img + FC_HDR, FC_CODE, hex);
}

static bool named(re_arena_t *a, const re_vec_t *sigs, const char *hex, re_str_t *name,
                  re_str_t *module) {
    uint8_t img[FC_BYTES];
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_sigdb_t db;
    re_span_t span;
    const re_func_t *f;
    long idx;
    build(img, hex);
    span.p = img;
    span.n = sizeof(img);
    if (re_pe_parse(span, a, &pe) != RE_OK || !pe.valid)
        return false;
    if (!re_code_init(&code, span, &pe, re_disasm_find("x86-64"), a))
        return false;
    re_fscan_init(&scan);
    re_func_scan(&code, a, &scan);
    re_sigdb_build(a, sigs, &db);
    idx = re_func_index_of(&scan, FC_BASE + FC_RVA);
    if (idx < 0)
        return false;
    f = RE_VEC_PTR(&scan.funcs, re_func_t, (size_t)idx);
    return re_sigdb_name(&db, &code, f, name, module);
}

static void check_file(re_arena_t *a, re_vec_t *sigs) {
    const char *path = getenv("RE_FLIRT");
    re_file_t f;
    char *text;
    RE_CHECK(path != NULL);
    RE_CHECK(re_flirt_load(a, path, sigs) == 5u);
    RE_CHECK(re_file_open(path, a, &f) == RE_OK);
    text = re_arena_strndup(a, (const char *)f.whole.p, f.whole.n);
    RE_CHECK(text && strstr(text, "skip glibc: not installed") != NULL);
    RE_CHECK(text && strstr(text, "___chkstk_ms : mingw : ") != NULL);
    RE_CHECK(text && strstr(text, kChk) != NULL);
    re_file_close(&f);
}

static void check_match(re_arena_t *a, const re_vec_t *sigs) {
    re_str_t name;
    re_str_t module;
    memset(&name, 0, sizeof(name));
    memset(&module, 0, sizeof(module));
    RE_CHECK(named(a, sigs, kChk, &name, &module));
    RE_CHECK_EQ_STR(name.p, "___chkstk_ms");
    RE_CHECK_EQ_STR(module.p, "mingw");
    RE_CHECK(!named(a, sigs, "4883f801", &name, &module));
}

int main(void) {
    re_arena_t a;
    re_vec_t sigs;
    re_arena_init(&a, 1 << 20);
    re_vec_init(&sigs, sizeof(re_sig_t));
    check_file(&a, &sigs);
    check_match(&a, &sigs);
    re_arena_free(&a);
    return re_test_report("flirtcrt");
}
