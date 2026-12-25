// test_dc_repeat.c - an expression read twice is repeated while short and named once long.
// Module: test (C11).
// Owns: the bound on text that every round of a hash would otherwise double.
// Depends: re_decompile, re_pe_fixture. ntdll's hash once took all memory here.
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

#define ROUNDS_MAX 18u
#define BODY_MAX 256u

// mov eax, ecx; then per round: rol eax, 5; mov edx, eax; ror edx, 3; xor eax, edx
static size_t hash_body(uint8_t *out, unsigned rounds) {
    static const uint8_t kRound[] = {0xC1, 0xC0, 0x05, 0x89, 0xC2, 0xC1, 0xCA, 0x03, 0x31, 0xD0};
    size_t n = 0;
    out[n++] = 0x89, out[n++] = 0xC8;
    for (unsigned i = 0; i < rounds; i++, n += sizeof(kRound))
        memcpy(out + n, kRound, sizeof(kRound));
    out[n++] = 0xC3;
    return n;
}

static const char *decomp(re_arena_t *a, unsigned rounds) {
    static uint8_t img[IMG_BYTES + BODY_MAX];
    re_pe_t pe;
    re_code_t code;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    size_t n;
    build_pe(img);
    // The body outgrows the fixture's code section, so the section moves to the end.
    n = hash_body(img + IMG_BYTES, rounds);
    put32(img + 0x148 + 8, BODY_MAX);
    put32(img + 0x148 + 16, BODY_MAX);
    put32(img + 0x148 + 20, (uint32_t)IMG_BYTES);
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

int main(void) {
    re_arena_t a;
    const char *s;
    re_arena_init(&a, 1u << 22);
    // One round reads as one line: a short call is repeated, not given a name.
    s = decomp(&a, 1);
    RE_CHECK(strstr(s, "return _rotl(a1, 5) ^ _rotr(_rotl(a1, 5), 3);") != NULL);
    // Eighteen rounds doubled each time would be several megabytes.
    s = decomp(&a, ROUNDS_MAX);
    RE_CHECK(strlen(s) > 200 && strlen(s) < 16384);
    RE_CHECK(strstr(s, "v1 = ") != NULL);
    RE_CHECK(strstr(s, "return ") != NULL);
    if (re_test_fail)
        printf("%.1500s\n", s);
    re_arena_free(&a);
    return re_test_report("dc_repeat");
}
