// test_dc_epilogue.c - a shared pure epilogue prints one return per predecessor.
// Module: test (C11).
// Owns: the O0-style mov/jmp/epilogue fixture and the two-return shape.
// Depends: re_decompile, re_pe_fixture. A single join return fails the check.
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

// cmp edi,0; je A; mov eax,1; jmp E; A: mov eax,2; E: pop rbp; ret
static const uint8_t kEpi[] = {
    0x83, 0xFF, 0x00,             // cmp edi, 0
    0x74, 0x07,                   // je +7 -> A
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xEB, 0x05,                   // jmp +5 -> E
    0xB8, 0x02, 0x00, 0x00, 0x00, // A: mov eax, 2
    0x5D,                         // E: pop rbp
    0xC3,                         // ret
};

static void check_two_returns(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    const char *p;
    unsigned nret = 0;
    build_pe(img);
    memcpy(img + HDRS, kEpi, sizeof(kEpi));
    re_arena_init(&a, 1u << 20);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)sizeof(kEpi);
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    for (p = src; (p = strstr(p, "return")) != NULL; p++)
        nret++;
    RE_CHECK(nret >= 2);
    re_arena_free(&a);
}

int main(void) {
    check_two_returns();
    return re_test_report("dc_epilogue");
}
