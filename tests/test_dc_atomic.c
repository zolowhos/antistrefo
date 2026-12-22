// test_dc_atomic.c - lock xadd, lock cmpxchg and xorps zeroing print as C, not __asm.
// Module: test (C11).
// Owns: interlocked adds and compare exchanges, a retry loop, and a register clear.
// Depends: re_decompile, re_pe_fixture. An __asm block or a dropped add fails the check.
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

// InterlockedIncrement(a1) + 1 style use of the old value, then a 16 byte clear of *a2.
static const uint8_t kInc[] = {
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xF0, 0x0F, 0xC1, 0x01,       // lock xadd [rcx], eax
    0xFF, 0xC0,                   // inc eax
    0x0F, 0x57, 0xC0,             // xorps xmm0, xmm0
    0x0F, 0x11, 0x02,             // movups [rdx], xmm0
    0xC3,                         // ret
};

// A reference drop whose result nobody reads: the add must still print.
static const uint8_t kDrop[] = {
    0xB8, 0xFF, 0xFF, 0xFF, 0xFF, // mov eax, -1
    0xF0, 0x0F, 0xC1, 0x01,       // lock xadd [rcx], eax
    0x31, 0xC0,                   // xor eax, eax
    0xC3,                         // ret
};

// A 64 bit counter in the image. The xadd is 9 bytes at 0x1005, so rip is 0x100E and
// 0x100E + 0x10F2 is the qword at 0x2100.
static const uint8_t kGlobal[] = {
    0xB8, 0x01, 0x00, 0x00, 0x00,                         // mov eax, 1
    0xF0, 0x48, 0x0F, 0xC1, 0x05, 0xF2, 0x10, 0x00, 0x00, // lock xadd [rip+0x10F2], rax
    0xC3,                                                 // ret
};

// An add on a local whose value is known: the read after it must not fold to the 5.
static const uint8_t kSlot[] = {
    0xC7, 0x44, 0x24, 0x08, 0x05, 0x00, 0x00, 0x00, // mov dword [rsp+8], 5
    0xB8, 0x01, 0x00, 0x00, 0x00,                   // mov eax, 1
    0xF0, 0x0F, 0xC1, 0x44, 0x24, 0x08,             // lock xadd [rsp+8], eax
    0x8B, 0x44, 0x24, 0x08,                         // mov eax, [rsp+8]
    0xC3,                                           // ret
};

// InterlockedCompareExchange(a1, a2, a3), returned.
static const uint8_t kCas[] = {
    0x44, 0x89, 0xC0,       // mov eax, r8d
    0xF0, 0x0F, 0xB1, 0x11, // lock cmpxchg [rcx], edx
    0xC3,                   // ret
};

// The compare and swap retry loop. The compare after the swap must read the value the
// loop loaded, not memory again, which the swap may just have changed.
static const uint8_t kLoop[] = {
    0x8B, 0x01,             // 0: mov eax, [rcx]
    0x8D, 0x50, 0x01,       // 2: lea edx, [rax+1]
    0xF0, 0x0F, 0xB1, 0x11, // 5: lock cmpxchg [rcx], edx
    0x75, 0xF5,             // 9: jne 0
    0xC3,                   // b: ret
};

static int count_str(const char *s, const char *what) {
    int n = 0;
    for (const char *p = strstr(s, what); p; p = strstr(p + 1, what))
        n++;
    return n;
}

// Decompile one body placed at the start of .text. The text lives in a.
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

static void check_atomic(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    const char *src;
    re_arena_init(&a, 1u << 22);
    src = decomp(&a, img, kInc, sizeof(kInc));
    RE_CHECK(strstr(src, "__asm") == NULL);
    RE_CHECK(strstr(src, "_InterlockedExchangeAdd((volatile int32_t *)a1, 1) + 1;") != NULL);
    RE_CHECK(strstr(src, "xmm0 = 0;") != NULL);
    RE_CHECK(strstr(src, "*(__m128i *)a2 = xmm0;") != NULL);
    RE_CHECK(strstr(src, "^") == NULL);
    src = decomp(&a, img, kDrop, sizeof(kDrop));
    RE_CHECK(strstr(src, "__asm") == NULL);
    RE_CHECK(strstr(src, "    _InterlockedExchangeAdd((volatile int32_t *)a1, -1);") != NULL);
    RE_CHECK(strstr(src, "return 0;") != NULL);
    src = decomp(&a, img, kGlobal, sizeof(kGlobal));
    RE_CHECK(strstr(src, "__asm") == NULL);
    RE_CHECK(strstr(src, "return _InterlockedExchangeAdd64(&qword_180002100, 1);") != NULL);
    src = decomp(&a, img, kSlot, sizeof(kSlot));
    RE_CHECK(strstr(src, "_InterlockedExchangeAdd((volatile int32_t *)&home_a1, 1);") != NULL);
    RE_CHECK(strstr(src, "return home_a1;") != NULL && strstr(src, "return 5;") == NULL);
    src = decomp(&a, img, kCas, sizeof(kCas));
    RE_CHECK(strstr(src, "return _InterlockedCompareExchange((volatile int32_t *)a1, a2, a3);"));
    src = decomp(&a, img, kLoop, sizeof(kLoop));
    RE_CHECK(strstr(src, "__asm") == NULL);
    RE_CHECK(strstr(src, "while (v1 != _InterlockedCompareExchange((volatile int32_t *)a1, "
                         "v1 + 1, v1));") != NULL);
    RE_CHECK(count_str(src, "*(uint32_t *)a1") == 1);
    re_arena_free(&a);
}

int main(void) {
    check_atomic();
    return re_test_report("dc_atomic");
}
