// test_dc_wide.c - 64-bit arithmetic on 32-bit values prints as C that computes all 64 bits.
// Module: test (C11).
// Owns: shifts, sums, differences, products, ~ and - at 64 bits, and their narrow reads.
// Depends: re_decompile, re_pe_fixture. Also covers int promotion and the sign after cmp.
#include "re_test.h"

#include <stdio.h>
#include <string.h>

#include "features/code/re_func.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "re_pe_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

typedef struct {
    const char *name;
    uint8_t body[24];
    uint8_t n;
    const char *want;   // must appear
    const char *absent; // must not appear, or NULL
} wide_case_t;

static const wide_case_t kCases[] = {
    // mov eax, ecx; shl rax, 0x20: the old text shifted a uint32_t by 32, undefined in C
    {"shl32", {0x89, 0xC8, 0x48, 0xC1, 0xE0, 0x20, 0xC3}, 7, "return (uint64_t)a1 << 0x20;", NULL},
    // mov eax, ecx; mov edx, edx; add rax, rdx: the carry out of bit 31
    {"add", {0x89, 0xC8, 0x89, 0xD2, 0x48, 0x01, 0xD0, 0xC3}, 8, "return (uint64_t)a1 + a2;", NULL},
    // ... sub rax, rdx: the borrow
    {"sub", {0x89, 0xC8, 0x89, 0xD2, 0x48, 0x29, 0xD0, 0xC3}, 8, "return (uint64_t)a1 - a2;", NULL},
    // ... imul rax, rdx: the high half
    {"mul",
     {0x89, 0xC8, 0x89, 0xD2, 0x48, 0x0F, 0xAF, 0xC2, 0xC3},
     9,
     "return (uint64_t)a1 * a2;",
     NULL},
    // mov eax, 1; shl rax, cl
    {"one",
     {0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0xD3, 0xE0, 0xC3},
     9,
     "return (uint64_t)1 << a1;",
     NULL},
    // mov eax, ecx; neg rax / not rax
    {"neg", {0x89, 0xC8, 0x48, 0xF7, 0xD8, 0xC3}, 6, "return -(uint64_t)a1;", NULL},
    {"not", {0x89, 0xC8, 0x48, 0xF7, 0xD0, 0xC3}, 6, "return ~(uint64_t)a1;", NULL},
    // mov eax, [rcx]; inc eax; shl rax, 7; add rax, rdx: an index as http.sys builds it
    {"index",
     {0x8B, 0x01, 0xFF, 0xC0, 0x48, 0xC1, 0xE0, 0x07, 0x48, 0x01, 0xD0, 0xC3},
     12,
     "return ((uint64_t)(*(uint32_t *)a1 + 1) << 7) + a2;",
     NULL},
    // sar ecx, 3; mov rax, rcx; shl rax, 4: the register holds the int zero-extended
    {"signed",
     {0xC1, 0xF9, 0x03, 0x48, 0x89, 0xC8, 0x48, 0xC1, 0xE0, 0x04, 0xC3},
     11,
     "return (uint64_t)(uint32_t)((int32_t)a1 >> 3) << 4;",
     NULL},
    // mov eax, [rcx]; lea ecx, [rax+1]; mov eax, ecx: only 32 bits read, no cast needed
    {"lea32",
     {0x8B, 0x01, 0x8D, 0x48, 0x01, 0x89, 0xC8, 0xC3},
     8,
     "return *(uint32_t *)a1 + 1;",
     "uint64_t)"},
    // mov eax, ecx; shl rax, 5; mov [rdx], eax: the low half of a shift under 32
    {"lo5",
     {0x89, 0xC8, 0x48, 0xC1, 0xE0, 0x05, 0x89, 0x02, 0xC3},
     9,
     "*(uint32_t *)a2 = a1 << 5;",
     NULL},
    // ... shl rax, 0x20; mov [rdx], eax: the low half is 0, and a1 << 0x20 is undefined
    {"lo32",
     {0x89, 0xC8, 0x48, 0xC1, 0xE0, 0x20, 0x89, 0x02, 0xC3},
     9,
     "*(uint32_t *)a2 = (uint32_t)((uint64_t)a1 << 0x20);",
     NULL},
    // movzx eax, word [rcx]; add rax, 2 / sub rax, 2: int arithmetic is already exact
    {"int_add",
     {0x0F, 0xB7, 0x01, 0x48, 0x83, 0xC0, 0x02, 0xC3},
     8,
     "return *(uint16_t *)a1 + 2;",
     "uint64_t)"},
    {"int_sub",
     {0x0F, 0xB7, 0x01, 0x48, 0x83, 0xE8, 0x02, 0xC3},
     8,
     "return *(uint16_t *)a1 - 2;",
     "uint64_t)"},
    // movzx eax, cx; shl rax, 0xF fits an int; shl rax, 0x10 does not
    {"int_shl15",
     {0x0F, 0xB7, 0xC1, 0x48, 0xC1, 0xE0, 0x0F, 0xC3},
     8,
     "return a1 << 0xF;",
     "uint64_t)"},
    {"int_shl16",
     {0x0F, 0xB7, 0xC1, 0x48, 0xC1, 0xE0, 0x10, 0xC3},
     8,
     "return (uint64_t)a1 << 0x10;",
     NULL},
    // mov eax, ecx; mov edx, edx; cmp rax, rdx; js: the sign of the 64-bit difference
    {"js",
     {0x89, 0xC8, 0x89, 0xD2, 0x48, 0x39, 0xD0, 0x78, 0x03, 0x31, 0xC0, 0xC3, 0xB8, 0x01, 0x00,
      0x00, 0x00, 0xC3},
     18,
     "if ((int64_t)((uint64_t)a1 - a2) >= 0)",
     NULL},
};

static const char *decomp(re_arena_t *a, uint8_t *img, const uint8_t *body, size_t n) {
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    build_pe(img);
    memcpy(img + HDRS, body, n);
    re_span_t span = {img, IMG_BYTES};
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

int main(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_arena_init(&a, 1u << 22);
    for (size_t i = 0; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        const wide_case_t *c = &kCases[i];
        const char *s = decomp(&a, img, c->body, c->n);
        bool ok = strstr(s, c->want) != NULL && (!c->absent || strstr(s, c->absent) == NULL);
        RE_CHECK(ok);
        if (!ok)
            printf("  %s printed:\n%s\n", c->name, s);
    }
    re_arena_free(&a);
    return re_test_report("dc_wide");
}
