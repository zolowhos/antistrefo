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

static const char *run(re_arena_t *a, const uint8_t *bytes, size_t n) {
    uint8_t img[IMG_BYTES];
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    build_pe(img);
    memcpy(img + HDRS, bytes, n);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)n;
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = a;
    re_strbuf_init(&out, a);
    re_decompile_func(&d, &f, NULL, &out);
    return out.p ? out.p : "";
}

static void check_two_returns(void) {
    re_arena_t a;
    re_arena_init(&a, 4096);
    const char *src = run(&a, kEpi, sizeof(kEpi));
    const char *first = strstr(src, "return ");
    RE_CHECK(first && strstr(first + 1, "return "));
    RE_CHECK(strstr(src, "goto") == NULL);
    RE_CHECK(strstr(src, "= 1;") && strstr(src, "= 2;"));
    re_arena_free(&a);
}

static void check_shared_store(void) {
    // Both arms choose a return value; the cross-jumped tail stores it first.
    static const uint8_t bytes[] = {
        0x85, 0xD2, 0x74, 0x07,                // test edx, edx; je other
        0xB8, 1,    0,    0,    0, 0xEB, 0x05, // mov eax, 1; jmp shared
        0xB8, 2,    0,    0,    0,             // other: mov eax, 2
        0x89, 0x01, 0xC3,                      // shared: mov [rcx], eax; ret
    };
    re_arena_t a;
    re_arena_init(&a, 4096);
    const char *src = run(&a, bytes, sizeof(bytes));
    const char *store = strstr(src, "*(uint32_t *)a1 = ");
    RE_CHECK(store && strstr(store, "return "));
    RE_CHECK(store && !strstr(store + 1, "*(uint32_t *)a1 = "));
    re_arena_free(&a);
}

int main(void) {
    check_two_returns();
    check_shared_store();
    return re_test_report("dc_epilogue");
}
