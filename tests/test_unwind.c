// test_unwind.c - pinned frame size from UNWIND_INFO, and an FDE that has no CFA.
// Module: test (C11).
// Owns: the saved register, the 40-byte frame, and the elf_syms range.
// Depends: re_unwind, tiny.msf's sibling elf_syms.bin. A short code list adds nothing.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/image/re_image.h"
#include "features/unwind/re_unwind.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/sys/re_path.h"

int re_test_count = 0;
int re_test_fail = 0;

static void check_info(void) {
    static const uint8_t kOk[] = {0x01, 0x08, 0x02, 0x00, 0x04, 0x30, 0x01, 0x32};
    static const uint8_t kShort[] = {0x01, 0x08, 0x08, 0x00, 0x04, 0x30};
    re_uw_t u;
    RE_CHECK(re_uw_info(re_span(kOk, sizeof(kOk)), 0, &u));
    RE_CHECK(u.has_frame);
    RE_CHECK_EQ_U(u.frame, 40);
    RE_CHECK_EQ_U(u.nsaved, 1);
    RE_CHECK_EQ_U(u.saved[0], 3);
    RE_CHECK(!u.chained);
    RE_CHECK(!re_uw_info(re_span(kShort, sizeof(kShort)), 0, &u));
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void check_eh_bytes(re_arena_t *a) {
    uint8_t sec[64];
    re_vec_t v;
    const re_uw_t *u;
    uint32_t cie_len;
    memset(sec, 0, sizeof(sec));
    sec[8] = 1;
    sec[9] = 'z';
    sec[10] = 'R';
    sec[12] = 1;
    sec[13] = 1;
    sec[14] = 16;
    sec[15] = 1;
    sec[16] = 3;
    sec[17] = 0x0c;
    sec[18] = 7;
    sec[19] = 8;
    cie_len = 16;
    put32(sec, cie_len);
    put32(sec + 4u + cie_len, 12u);
    put32(sec + 8u + cie_len, 20u);
    put32(sec + 12u + cie_len, 0x1000u);
    put32(sec + 16u + cie_len, 16u);
    re_uw_init(&v);
    RE_CHECK(re_uw_eh_span(re_span(sec, 4u + cie_len + 4u + 12u), 0, a, &v));
    RE_CHECK_EQ_U(RE_VEC_LEN(&v), 1);
    u = RE_VEC_PTR(&v, re_uw_t, 0);
    RE_CHECK(u && u->va == 0x1000u && u->end == 0x1010u);
    RE_CHECK(u && u->has_frame && u->frame == 8u && u->frame_reg == 7u);
}

static void check_elf(re_arena_t *a) {
    const char *dir = getenv("RE_FIXTURES");
    re_file_t f;
    re_image_t im;
    re_vec_t v;
    const re_uw_t *u;
    char *path;
    size_t i;
    if (!dir) {
        RE_FAIL("RE_FIXTURES is unset");
        return;
    }
    path = re_path_join(a, dir, "elf_syms.bin");
    RE_CHECK(path && re_file_open(path, a, &f) == RE_OK);
    RE_CHECK(re_image_open(f.whole, a, &im) == RE_OK);
    re_uw_init(&v);
    RE_CHECK(re_uw_collect(&im, a, &v));
    u = NULL;
    for (i = 0; i < RE_VEC_LEN(&v); i++) {
        const re_uw_t *c = RE_VEC_PTR(&v, re_uw_t, i);
        if (c->va == 0x401000ull)
            u = c;
    }
    RE_CHECK(u != NULL);
    RE_CHECK(u && u->end == 0x401010ull);
    RE_CHECK(u && !u->has_frame);
    re_file_close(&f);
}

static uint64_t symbol_va(const re_image_t *im, const char *name) {
    for (size_t i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (re_str_eq_cstr(s->name, name))
            return s->va;
    }
    return 0;
}

static void check_corpus(re_arena_t *a) {
    const char *path = getenv("RE_UW_CORPUS");
    re_file_t f;
    re_image_t im;
    re_vec_t v;
    const re_uw_t *u = NULL;
    uint64_t add;
    size_t i;
    if (!path || re_file_open(path, a, &f) != RE_OK) {
        printf("unwind corpus skipped: %s\n", path ? path : "unset");
        return;
    }
    if (re_image_open(f.whole, a, &im) != RE_OK) {
        re_file_close(&f);
        RE_FAIL("corpus image");
        return;
    }
    add = symbol_va(&im, "add");
    RE_CHECK(add != 0);
    re_uw_init(&v);
    RE_CHECK(re_uw_collect(&im, a, &v));
    for (i = 0; i < RE_VEC_LEN(&v); i++) {
        const re_uw_t *c = RE_VEC_PTR(&v, re_uw_t, i);
        if (c->va == add)
            u = c;
    }
    RE_CHECK(u != NULL);
    RE_CHECK(u && u->end > add && u->end <= symbol_va(&im, "main"));
    RE_CHECK(u && u->has_frame && u->frame == 8u && u->frame_reg == 5u);
    RE_CHECK(u && u->nsaved == 1u && u->saved[0] == 5u);
    re_file_close(&f);
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 65536);
    check_info();
    check_eh_bytes(&a);
    check_elf(&a);
    check_corpus(&a);
    re_arena_free(&a);
    return re_test_report("unwind");
}
