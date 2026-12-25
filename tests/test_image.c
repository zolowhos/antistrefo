// test_image.c - PE and ELF64 share one image, and a torn header is refused.
// Module: test (C11).
// Owns: pinned ELF entry, a COFF symbol name, and a truncation that invents nothing.
// Depends: re_image, re_pe fixture. Counts are not enough; the names are pinned.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/image/re_image.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_str.h"

#include "re_pe_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

static void elf_min(uint8_t *img) {
    memset(img, 0, 0x84);
    img[0] = 0x7f;
    memcpy(img + 1, "ELF", 3);
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    put16(img + 16, 2);
    put16(img + 18, 62);
    put32(img + 20, 1);
    put64(img + 24, 0x400080);
    put64(img + 32, 64);
    put16(img + 52, 64);
    put16(img + 54, 56);
    put16(img + 56, 1);
    put32(img + 64, 1);
    put32(img + 68, 5);
    put64(img + 80, 0x400000);
    put64(img + 88, 0x400000);
    put64(img + 96, 0x84);
    put64(img + 104, 0x84);
    put64(img + 112, 0x1000);
    img[0x80] = 0x48;
    img[0x81] = 0x31;
    img[0x82] = 0xC0;
    img[0x83] = 0xC3;
}

static void check_min_elf(void) {
    uint8_t img[0x84];
    re_arena_t a;
    re_image_t im;
    uint64_t off = 0;
    uint64_t va = 0;
    uint64_t n = 0;
    re_arena_init(&a, 8192);
    elf_min(img);
    RE_CHECK(re_image_open(re_span(img, sizeof(img)), &a, &im) == RE_OK);
    RE_CHECK(im.kind == RE_IMAGE_ELF64);
    RE_CHECK(re_image_pe(&im) == NULL);
    RE_CHECK_EQ_U(im.machine, 0x8664);
    RE_CHECK_EQ_U(im.base, 0x400000);
    RE_CHECK_EQ_U(im.entry_va, 0x400080);
    RE_CHECK(re_image_exec_range(&im, 0, &va, &n));
    RE_CHECK(va <= 0x400080 && 0x400080 - va < n);
    RE_CHECK(re_image_va2off(&im, 0x400080, &off));
    RE_CHECK_EQ_U(off, 0x80);
    RE_CHECK(re_image_open(re_span(img, 20), &a, &im) != RE_OK);
    RE_CHECK(im.kind == RE_IMAGE_NONE);
    RE_CHECK_EQ_U(re_image_n_sec(&im), 0);
    re_arena_free(&a);
}

static void shdr(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags, uint64_t addr,
                 uint64_t off, uint64_t size, uint32_t link, uint64_t entsize) {
    put32(p, name);
    put32(p + 4, type);
    put64(p + 8, flags);
    put64(p + 16, addr);
    put64(p + 24, off);
    put64(p + 32, size);
    put32(p + 40, link);
    put64(p + 56, entsize);
}

static void elf_sym(uint8_t *img) {
    elf_min(img);
    memset(img + 0x84, 0, 0x340 - 0x84);
    put64(img + 24, 0x400100);
    put64(img + 40, 0x200);
    put16(img + 58, 64);
    put16(img + 60, 5);
    put16(img + 62, 4);
    put64(img + 96, 0x340);
    put64(img + 104, 0x340);
    img[0x100] = 0xC3;
    memcpy(img + 0x121, ".text", 5);
    memcpy(img + 0x127, ".strtab", 7);
    memcpy(img + 0x12f, ".symtab", 7);
    memcpy(img + 0x137, ".shstrtab", 9);
    img[0x151] = 'f';
    img[0x152] = 'o';
    img[0x153] = 'o';
    put32(img + 0x178, 1);
    img[0x17c] = 2;
    put16(img + 0x17e, 1);
    put64(img + 0x180, 0x400100);
    put64(img + 0x188, 1);
    shdr(img + 0x240, 1, 1, 6, 0x400100, 0x100, 1, 0, 0);
    shdr(img + 0x280, 7, 3, 0, 0, 0x150, 5, 0, 0);
    shdr(img + 0x2c0, 15, 2, 0, 0, 0x160, 48, 2, 24);
    shdr(img + 0x300, 23, 3, 0, 0, 0x120, 33, 0, 0);
}

static void check_sym_elf(void) {
    uint8_t img[0x340];
    re_arena_t a;
    re_image_t im;
    const re_image_sym_t *s;
    re_image_bound_t b;
    re_span_t text;
    re_arena_init(&a, 16384);
    elf_sym(img);
    RE_CHECK(re_image_open(re_span(img, sizeof(img)), &a, &im) == RE_OK);
    s = re_image_symbol_at(&im, 0x400100);
    RE_CHECK(s && re_str_eq_cstr(s->name, "foo"));
    RE_CHECK(s && s->kind == 1);
    RE_CHECK(re_image_bound_covering(&im, 0x400100, &b));
    RE_CHECK_EQ_U(b.end, 0x400101);
    RE_CHECK(re_image_sec_bytes(&im, ".text", &text));
    RE_CHECK(text.n == 1 && text.p && text.p[0] == 0xC3);
    re_arena_free(&a);
}

// Records nest and repeat: a function, two shorter ones inside it, and a second record
// for the first part of the outer one. Three numbers a row: where to ask, and the record
// that has to come back, or zeros for none.
static void check_nested(void) {
    static const uint64_t kAt[8] = {0x130, 0x140, 0x100, 0x200, 0x110, 0x120, 0x100, 0x180};
    static const uint64_t kAsk[24] = {
        0x0FF, 0,     0,     0x100, 0x100, 0x180, 0x115, 0x110, 0x120, 0x120, 0x100, 0x180,
        0x13F, 0x130, 0x140, 0x150, 0x100, 0x180, 0x1FF, 0x100, 0x200, 0x200, 0,     0,
    };
    re_arena_t a;
    re_image_t im;
    memset(&im, 0, sizeof(im));
    re_arena_init(&a, 4096);
    re_vec_init(&im.bounds, sizeof(re_image_bound_t));
    for (int i = 0; i < 8; i += 2) {
        re_image_bound_t b = {kAt[i], kAt[i + 1], 0};
        RE_CHECK(RE_VEC_PUSH(&im.bounds, &a, b));
    }
    re_image_index_bounds(&im);
    for (int i = 0; i < 24; i += 3) {
        re_image_bound_t b = {0, 0, 0};
        RE_CHECK(re_image_bound_covering(&im, kAsk[i], &b) == (kAsk[i + 2] != 0));
        RE_CHECK_EQ_HEX(b.va, kAsk[i + 1]);
        RE_CHECK_EQ_HEX(b.end, kAsk[i + 2]);
    }
    re_arena_free(&a);
}

static void check_coff(void) {
    uint8_t img[IMG_BYTES + 32];
    re_arena_t a;
    re_image_t im;
    const re_image_sym_t *s;
    re_arena_init(&a, 65536);
    memset(img, 0, sizeof(img));
    build_pe(img);
    put32(img + 0x4c, IMG_BYTES);
    put32(img + 0x50, 1);
    memcpy(img + IMG_BYTES, "Foo", 3);
    put16(img + IMG_BYTES + 12, 1);
    put16(img + IMG_BYTES + 14, 0x20);
    img[IMG_BYTES + 16] = 2;
    put32(img + IMG_BYTES + 18, 4);
    RE_CHECK(re_image_open(re_span(img, sizeof(img)), &a, &im) == RE_OK);
    RE_CHECK(im.kind == RE_IMAGE_PE);
    s = re_image_symbol_at(&im, IMAGE_BASE + TEXT_RVA);
    RE_CHECK(s && re_str_eq_cstr(s->name, "Foo"));
    RE_CHECK(s && s->kind == 1);
    RE_CHECK(!im.pdb.present);
    re_arena_free(&a);
}

static bool fixture_path(char *dst, size_t n) {
    const char *dir = getenv("RE_FIXTURES");
    const char *leaf = "elf_syms.bin";
    size_t nd;
    size_t nl = 12;
    if (!dir || !dir[0])
        dir = "tests/fixtures";
    nd = re_str(dir).n;
    if (nd + 1 + nl + 1 > n)
        return false;
    memcpy(dst, dir, nd);
    dst[nd] = '/';
    memcpy(dst + nd + 1, leaf, nl);
    dst[nd + 1 + nl] = '\0';
    return true;
}

static void check_fixture(void) {
    char path[512];
    re_arena_t a;
    re_file_t f;
    re_image_t im;
    const re_image_sym_t *s;
    const re_image_imp_t *slot;
    re_arena_init(&a, 65536);
    RE_CHECK(fixture_path(path, sizeof(path)));
    if (re_file_open(path, &a, &f) != RE_OK) {
        RE_FAIL("elf_syms.bin missing");
        re_arena_free(&a);
        return;
    }
    RE_CHECK(re_image_open(f.whole, &a, &im) == RE_OK);
    s = re_image_symbol_at(&im, 0x401000);
    RE_CHECK(s && re_str_eq_cstr(s->name, "foo"));
    RE_CHECK_EQ_U(RE_VEC_LEN(&im.bounds), 2);
    if (RE_VEC_LEN(&im.bounds) == 2) {
        RE_CHECK_EQ_U(RE_VEC_AT(&im.bounds, re_image_bound_t, 0).end, 0x401004);
        RE_CHECK_EQ_U(RE_VEC_AT(&im.bounds, re_image_bound_t, 1).end, 0x401010);
    }
    slot = re_image_import_slot(&im, 0x403000);
    RE_CHECK(slot && re_str_eq_cstr(slot->name, "puts"));
    re_file_close(&f);
    re_arena_free(&a);
}

int main(void) {
    check_min_elf();
    check_sym_elf();
    check_nested();
    check_coff();
    check_fixture();
    return re_test_report("image");
}
