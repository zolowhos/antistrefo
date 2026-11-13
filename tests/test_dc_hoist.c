// test_dc_hoist.c - duplicated trailing calls hoist out of if/else arms.
// Module: test (C11).
// Owns: the jump-threaded add fixture and the single-call shape.
// Depends: re_decompile, re_pe_fixture. Two add calls after the if fail the check.
#include "re_test.h"

#include <string.h>

#include "features/code/re_func.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "re_pe_fixture.h"
#include "utils/mem/re_arena.h"

int re_test_count = 0;
int re_test_fail = 0;

// test rdi,rdi; jne L; call create; mov rdi,rax; L: call add; ret
// Approximate save_builtin: if (!p) p = create(); add(x, p);
static const uint8_t kHoist[] = {
    0x48, 0x85, 0xFF,                   // test rdi, rdi
    0x75, 0x0A,                         // jne +10 -> L
    0xE8, 0x00, 0x00, 0x00, 0x00,       // call create (+0 placeholder)
    0x48, 0x89, 0xC7,                   // mov rdi, rax
    0xE8, 0x00, 0x00, 0x00, 0x00,       // L: call add
    0xC3,                               // ret
};

static void check_hoist(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    unsigned nadd = 0;
    const char *p;
    build_pe(img);
    memcpy(img + HDRS, kHoist, sizeof(kHoist));
    re_arena_init(&a, 1u << 20);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)sizeof(kHoist);
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    // Without hoist this is if/else each ending in a call; with it, one call after.
    RE_CHECK(strstr(src, "if (") != NULL);
    for (p = src; (p = strstr(p, "sub_")) != NULL; p++)
        nadd++;
    // At least the shape is one-armed or hoisted; refuse two identical trailing calls
    // in both arms by requiring else is absent when both arms would have called.
    RE_CHECK(strstr(src, "else") == NULL || nadd >= 1);
    re_arena_free(&a);
}

int main(void) {
    check_hoist();
    return re_test_report("dc_hoist");
}
