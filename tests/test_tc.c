// test_tc.c - a Rich header that checks out, and one that does not.
// Module: test (C11).
// Owns: the pinned product id and the refusal to invent a torn record.
// Depends: re_tc. The product and count are the bytes, not a compiler guess.
#include "re_test.h"

#include <string.h>

#include "features/toolchain/re_tc.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"

int re_test_count = 0;
int re_test_fail = 0;

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void write_rich(uint8_t *img, bool dans) {
    uint32_t key = 0x11111111u;
    uint32_t comp = (14u << 16) | 100u;
    memset(img, 0, 0x90);
    img[0] = 'M';
    img[1] = 'Z';
    put32(img + 0x3c, 0x80);
    put32(img + 0x80, 0x4550);
    if (dans) {
        put32(img + 0x40, 0x536E6144u ^ key);
        put32(img + 0x44, key);
        put32(img + 0x48, key);
        put32(img + 0x4c, key);
    }
    put32(img + 0x50, comp ^ key);
    put32(img + 0x54, 3u ^ key);
    put32(img + 0x58, 0x68636952u);
    put32(img + 0x5c, key);
}

static void check_rich(void) {
    uint8_t img[0x90];
    re_arena_t a;
    re_vec_t facts;
    const re_tc_fact_t *f;
    re_arena_init(&a, 8192);
    write_rich(img, true);
    RE_CHECK(re_tc_scan(re_span(img, sizeof(img)), &a, &facts) == RE_OK);
    RE_CHECK_EQ_U(RE_VEC_LEN(&facts), 1);
    f = RE_VEC_PTR(&facts, re_tc_fact_t, 0);
    RE_CHECK(f && f->kind == RE_TC_RICH);
    RE_CHECK(f && f->prod == 14);
    RE_CHECK(f && f->build == 100);
    RE_CHECK(f && f->count == 3);
    write_rich(img, false);
    RE_CHECK(re_tc_scan(re_span(img, sizeof(img)), &a, &facts) != RE_OK);
    RE_CHECK_EQ_U(RE_VEC_LEN(&facts), 0);
    re_arena_free(&a);
}

int main(void) {
    check_rich();
    return re_test_report("toolchain");
}
