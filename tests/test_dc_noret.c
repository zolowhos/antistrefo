// test_dc_noret.c - a noreturn arm prints as a one-armed if that joins its sibling.
// Module: test (C11).
// Owns: the int3-after-call fixture and the printed shape.
// Depends: re_decompile, re_pe_fixture. An if/else dead-end fails the join check.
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

// test rdi,rdi; jne L; call +0; int3; L: mov eax,1; ret
// The int3 after the call marks it noreturn without needing an import name.
static const uint8_t kNoret[] = {
    0x48, 0x85, 0xFF,             // test rdi, rdi
    0x75, 0x06,                   // jne +6 -> L
    0xE8, 0x00, 0x00, 0x00, 0x00, // call +0 (lands on int3)
    0xCC,                         // int3
    0xB8, 0x01, 0x00, 0x00, 0x00, // L: mov eax, 1
    0xC3,                         // ret
};

static void check_noret_join(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    build_pe(img);
    memcpy(img + HDRS, kNoret, sizeof(kNoret));
    re_arena_init(&a, 1u << 20);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)sizeof(kNoret);
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    {
        const char *iff = strstr(src, "if (");
        const char *ret = iff ? strstr(iff, "return") : NULL;
        size_t parens = 0;
        RE_CHECK(iff != NULL && ret != NULL);
        // One-armed if that falls into the return, not if/else with a dead else.
        RE_CHECK(strstr(src, "else") == NULL);
        // The noreturn call still prints inside the arm (an empty if is a merge bug).
        for (const char *p = iff; p < ret; p++)
            if (*p == '(')
                parens++;
        RE_CHECK(parens >= 2);
    }
    re_arena_free(&a);
}

int main(void) {
    check_noret_join();
    return re_test_report("dc_noret");
}
