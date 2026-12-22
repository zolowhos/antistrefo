// test_dc_intrin.c - fences, cpuid, xgetbv, streaming stores and absolute movs print as C.
// Module: test (C11).
// Owns: a body for each, the order cpuid results are read in, and bt with an immediate.
// Depends: re_decompile, re_pe_fixture. An __asm block or a stale value fails a check.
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

static const uint8_t kCpuid1[] = {
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0x31, 0xC9,                   // xor ecx, ecx
    0x0F, 0xA2,                   // cpuid
    0x89, 0xC8,                   // mov eax, ecx
    0xC3,                         // ret
};

// The first leaf's eax is used after the second cpuid has refilled cpu_info.
static const uint8_t kCpuid2[] = {
    0x31, 0xC0,                   // xor eax, eax
    0x31, 0xC9,                   // xor ecx, ecx
    0x0F, 0xA2,                   // cpuid
    0x41, 0x89, 0xC0,             // mov r8d, eax
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0x0F, 0xA2,                   // cpuid
    0x44, 0x01, 0xC0,             // add eax, r8d
    0xC3,                         // ret
};

static const uint8_t kXgetbv[] = {
    0x31, 0xC9,             // xor ecx, ecx
    0x0F, 0x01, 0xD0,       // xgetbv
    0x48, 0xC1, 0xE2, 0x20, // shl rdx, 0x20
    0x48, 0x09, 0xD0,       // or rax, rdx
    0xC3,                   // ret
};

// rax after rdtsc holds only the low half: a store of all of it must not be the whole.
static const uint8_t kRdtsc[] = {
    0x0F, 0x31,             // rdtsc
    0x48, 0x89, 0x01,       // mov [rcx], rax
    0x48, 0x89, 0x51, 0x08, // mov [rcx+8], rdx
    0xC3,                   // ret
};

static const uint8_t kStream[] = {
    0x0F, 0x2B, 0x01,       // movntps [rcx], xmm0
    0x0F, 0xC3, 0x51, 0x10, // movnti [rcx+0x10], edx
    0x0F, 0xAE, 0xF8,       // sfence
    0xC3,                   // ret
};

static const uint8_t kMoffs[] = {
    0x48, 0xA1, 0x08, 0x00, 0x00, 0x00, 0x80, 0xF7, 0xFF, 0xFF, // mov rax, [0xFFFFF78000000008]
    0xC3,                                                       // ret
};

// The word has to be read out before xmm1 is cleared.
static const uint8_t kPextrw[] = {
    0x66, 0x0F, 0xC5, 0xC1, 0x05, // pextrw eax, xmm1, 5
    0x0F, 0x57, 0xC9,             // xorps xmm1, xmm1
    0x0F, 0x11, 0x09,             // movups [rcx], xmm1
    0xC3,                         // ret
};

static const uint8_t kFence[] = {
    0x0F, 0xAE, 0xE8, // lfence
    0xCC,             // int3
    0xC3,             // ret
};

// bt with an immediate tests a bit and leaves the register alone.
static const uint8_t kBt[] = {
    0x0F, 0xBA, 0xE1, 0x14, // bt ecx, 0x14
    0x0F, 0x92, 0xC0,       // setb al
    0x0F, 0xB6, 0xC0,       // movzx eax, al
    0x01, 0xC8,             // add eax, ecx
    0xC3,                   // ret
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
    RE_CHECK(out.p && strstr(out.p, "__asm") == NULL);
    return out.p ? out.p : "";
}

// Whether first occurs in s, and before second.
static bool before(const char *s, const char *first, const char *second) {
    const char *a = strstr(s, first), *b = strstr(s, second);
    return a && b && a < b;
}

static void check_cpuid(re_arena_t *a, uint8_t *img) {
    const char *s = decomp(a, img, kCpuid1, sizeof(kCpuid1));
    RE_CHECK(strstr(s, "    int32_t cpu_info[4];\n") != NULL);
    RE_CHECK(strstr(s, "__cpuidex(cpu_info, 1, 0);") != NULL);
    RE_CHECK(strstr(s, "return cpu_info[2];") != NULL);
    s = decomp(a, img, kCpuid2, sizeof(kCpuid2));
    RE_CHECK(before(s, "__cpuidex(cpu_info, 0, 0);", "v1 = cpu_info[0];"));
    RE_CHECK(before(s, "v1 = cpu_info[0];", "__cpuidex(cpu_info, 1,"));
    RE_CHECK(strstr(s, "return cpu_info[0] + v1;") != NULL);
    s = decomp(a, img, kXgetbv, sizeof(kXgetbv));
    RE_CHECK(strstr(s, "v1 = _xgetbv(0);") != NULL);
    s = decomp(a, img, kRdtsc, sizeof(kRdtsc));
    RE_CHECK(strstr(s, "v1 = __rdtsc();") != NULL && strstr(s, "v2 = (uint32_t)v1;") != NULL);
    RE_CHECK(strstr(s, "*(uint64_t *)a1 = v2;") != NULL);
    RE_CHECK(strstr(s, "*(uint64_t *)(a1 + 8) = (uint32_t)(v1 >> 0x20);") != NULL);
}

static void check_rest(re_arena_t *a, uint8_t *img) {
    const char *s = decomp(a, img, kStream, sizeof(kStream));
    RE_CHECK(strstr(s, "_mm_stream_si128((__m128i *)a1, xmm0);") != NULL);
    RE_CHECK(before(s, "_mm_stream_si32((int *)(a1 + 0x10), a2);", "_mm_sfence();"));
    s = decomp(a, img, kMoffs, sizeof(kMoffs));
    RE_CHECK(strstr(s, "return qword_FFFFF78000000008;") != NULL);
    s = decomp(a, img, kPextrw, sizeof(kPextrw));
    RE_CHECK(before(s, "v1 = _mm_extract_epi16(xmm1, 5);", "xmm1 = 0;"));
    RE_CHECK(strstr(s, "return v1;") != NULL);
    s = decomp(a, img, kFence, sizeof(kFence));
    RE_CHECK(before(s, "_mm_lfence();", "__debugbreak();"));
    s = decomp(a, img, kBt, sizeof(kBt));
    RE_CHECK(strstr(s, "(a1 >> 0x14) & 1") != NULL && strstr(s, "+ a1;") != NULL);
    RE_CHECK(strstr(s, "0xFFEFFFFF") == NULL);
}

int main(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_arena_init(&a, 1u << 22);
    check_cpuid(&a, img);
    check_rest(&a, img);
    re_arena_free(&a);
    return re_test_report("dc_intrin");
}
