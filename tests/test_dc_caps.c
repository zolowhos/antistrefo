// test_dc_caps.c - a body past the old 64-block return queue still decompiles.
// Module: test (C11).
// Owns: an 80-block forward jmp chain ending in one return.
// Depends: re_decompile. A silent truncate at 64 blocks fails the check.
#include "re_test.h"

#include <string.h>

#include "features/code/re_func.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "re_pe_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define NCHAIN 80u
#define TEXT_SZ 0x400u
#define CAP_IMG (HDRS + TEXT_SZ + EDATA_SIZE)

// Each step is jmp +0 to the next instruction; last is mov eax,1; ret.
static void fill_chain(uint8_t *text) {
    memset(text, 0x90, TEXT_SZ);
    for (uint32_t i = 0; i < NCHAIN; i++) {
        text[i * 2] = 0xEB;
        text[i * 2 + 1] = 0x00;
    }
    text[NCHAIN * 2] = 0xB8;
    text[NCHAIN * 2 + 1] = 0x01;
    text[NCHAIN * 2 + 2] = 0x00;
    text[NCHAIN * 2 + 3] = 0x00;
    text[NCHAIN * 2 + 4] = 0x00;
    text[NCHAIN * 2 + 5] = 0xC3;
}

static void build_wide_pe(uint8_t *img) {
    memset(img, 0, CAP_IMG);
    put16(img, 0x5A4D);
    put32(img + 0x3C, 0x40);
    put32(img + 0x40, 0x00004550u);
    uint8_t *coff = img + 0x44;
    put16(coff + 0, 0x8664);
    put16(coff + 2, 1);
    put16(coff + 16, OPT_SIZE);
    put16(coff + 18, 0x0022);
    uint8_t *opt = coff + 20;
    put16(opt, 0x20B);
    put32(opt + 16, TEXT_RVA);
    put64(opt + 24, IMAGE_BASE);
    put32(opt + 56, TEXT_RVA + TEXT_SZ + 0x1000);
    put16(opt + 68, 1);
    put32(opt + 108, 16);
    uint8_t *sec = img + 0x148;
    memcpy(sec, ".text", 5);
    put32(sec + 8, TEXT_SZ);
    put32(sec + 12, TEXT_RVA);
    put32(sec + 16, TEXT_SZ);
    put32(sec + 20, HDRS);
    put32(sec + 36, 0x60000020u);
    fill_chain(img + HDRS);
}

static void check_chain(void) {
    uint8_t img[CAP_IMG];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    build_wide_pe(img);
    re_arena_init(&a, 1u << 22);
    re_span_t span = {img, CAP_IMG};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = NCHAIN * 2u + 6u;
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    RE_CHECK(src[0] != 0);
    RE_CHECK(strstr(src, "return") != NULL);
    re_arena_free(&a);
}

int main(void) {
    check_chain();
    return re_test_report("dc_caps");
}
