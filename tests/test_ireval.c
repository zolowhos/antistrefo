// test_ireval.c - the lifter checked against the CPU for flags, carry, and stores.
// Module: test (C11).
// Owns: one ELF snippet per check, and the native run on x86-64 hosts.
// Depends: re_test.h, re_ireval. A missing carry fails the eax pin. No malloc.
#include "re_test.h"

#include "features/flow/re_ireval.h"
#include "features/image/re_image.h"

#include <string.h>

int re_test_count = 0;
int re_test_fail = 0;

#if defined(_M_X64) || defined(__x86_64__)
#    ifdef _WIN32
#        include <windows.h>
#        define RE_HAVE_NATIVE 1
#    endif
#endif

static void w16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void w32(uint8_t *p, uint32_t v) {
    w16(p, (uint16_t)v);
    w16(p + 2, (uint16_t)(v >> 16));
}

static void w64(uint8_t *p, uint64_t v) {
    w32(p, (uint32_t)v);
    w32(p + 4, (uint32_t)(v >> 32));
}

static void elf_hdr(uint8_t *b, uint64_t n, uint64_t entry) {
    memset(b, 0, n);
    b[0] = 0x7f;
    b[1] = 'E';
    b[2] = 'L';
    b[3] = 'F';
    b[4] = 2;
    b[5] = 1;
    b[6] = 1;
    w16(b + 16, 2);
    w16(b + 18, 62);
    w32(b + 20, 1);
    w64(b + 24, entry);
    w64(b + 32, 64);
    w16(b + 52, 64);
    w16(b + 54, 56);
    w16(b + 56, 1);
    w32(b + 64, 1);
    w32(b + 68, 5);
    w64(b + 80, 0x400000);
    w64(b + 96, n);
    w64(b + 104, n);
    w64(b + 112, 0x1000);
}

static bool run_at(re_arena_t *a, const uint8_t *img, size_t n, uint64_t va, re_ireval_t *ev) {
    re_image_t im;
    re_code_t code;
    re_func_t fn;
    memset(&im, 0, sizeof(im));
    memset(&fn, 0, sizeof(fn));
    if (re_image_open(re_span(img, n), a, &im) != RE_OK)
        return false;
    if (!re_code_from_image(&code, re_span(img, n), &im, re_disasm_find("x86-64"), a))
        return false;
    fn.va = va;
    fn.size = 64; // every body here ends in a ret before this
    return re_ireval_run(&code, &fn, a, ev);
}

#if defined(RE_HAVE_NATIVE)
static uint8_t *exec_copy(const uint8_t *code, size_t n) {
    uint8_t *p =
        (uint8_t *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!p)
        return NULL;
    memcpy(p, code, n);
    return p;
}

static uint64_t native_rax(const uint8_t *code, size_t n, uint64_t *flags) {
    uint8_t *p = exec_copy(code, n);
    uint64_t rax = 0;
    uint64_t fl = 0;
    if (!p)
        return 0;
    __asm__ __volatile__("call *%2\n\tpushfq\n\tpop %1\n\t"
                         : "=a"(rax), "=r"(fl)
                         : "r"(p)
                         : "rcx", "rdx", "memory", "cc");
    if (flags)
        *flags = fl;
    VirtualFree(p, 0, MEM_RELEASE);
    return rax;
}

static uint32_t native_xmm0(const uint8_t *code, size_t n) {
    uint8_t *p = exec_copy(code, n);
    uint32_t v = 0;
    if (!p)
        return 0;
    __asm__ __volatile__("call *%1\n\tmovd %%xmm0, %0\n\t"
                         : "=r"(v)
                         : "r"(p)
                         : "xmm0", "rax", "memory", "cc");
    VirtualFree(p, 0, MEM_RELEASE);
    return v;
}
#endif

static void check_carry(re_arena_t *a) {
    uint8_t img[256];
    static const uint8_t k[] = {0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0x83,
                                0xC0, 0x01, 0x83, 0xD0, 0x00, 0xC3};
    re_ireval_t ev;
    elf_hdr(img, sizeof(img), 0x400080);
    memcpy(img + 128, k, sizeof(k));
    RE_CHECK(run_at(a, img, sizeof(img), 0x400080, &ev));
    RE_CHECK_EQ_U(ev.regs[0], 1u);
    RE_CHECK(ev.flag_known[RE_FLAG_CF] && ev.flags[RE_FLAG_CF] == 0u);
#if defined(RE_HAVE_NATIVE)
    {
        uint64_t fl = 0;
        uint64_t rax = native_rax(k, sizeof(k), &fl);
        RE_CHECK_EQ_U(rax, ev.regs[0]);
        RE_CHECK_EQ_U((fl >> 0) & 1u, ev.flags[RE_FLAG_CF]);
    }
#endif
}

static void check_store(re_arena_t *a) {
    uint8_t img[256];
    uint8_t slot[8];
    uint8_t k[17];
    re_ireval_t ev;
    memset(slot, 0, sizeof(slot));
    k[0] = 0x48;
    k[1] = 0xB8;
    w64(k + 2, (uint64_t)slot);
    k[10] = 0xC7;
    k[11] = 0x00;
    w32(k + 12, 0x11223344u);
    k[16] = 0xC3;
    elf_hdr(img, sizeof(img), 0x400080);
    memcpy(img + 128, k, sizeof(k));
    RE_CHECK(run_at(a, img, sizeof(img), 0x400080, &ev));
    RE_CHECK(ev.n_writes == 1u && ev.wsize[0] == 4u);
    RE_CHECK_EQ_U(ev.waddr[0], (uint64_t)slot);
    RE_CHECK_EQ_U(ev.wval[0], 0x11223344u);
#if defined(RE_HAVE_NATIVE)
    {
        uint32_t got = 0;
        native_rax(k, sizeof(k), NULL);
        memcpy(&got, slot, 4);
        RE_CHECK_EQ_U(got, ev.wval[0]);
    }
#endif
}

// lock xadd and lock cmpxchg write memory. *slot = 5, xadd 3 makes it 8 and eax 5, a
// cmpxchg expecting 8 swaps in 9, and one expecting 7 fails, leaving 9 and loading it
// into eax with ZF clear. An op the evaluator skipped leaves a different end state.
static void check_atomic(re_arena_t *a) {
    static const uint8_t kTail[] = {
        0xC7, 0x01, 0x05, 0x00, 0x00, 0x00, // mov dword [rcx], 5
        0xB8, 0x03, 0x00, 0x00, 0x00,       // mov eax, 3
        0xF0, 0x0F, 0xC1, 0x01,             // lock xadd [rcx], eax
        0xBA, 0x09, 0x00, 0x00, 0x00,       // mov edx, 9
        0xB8, 0x08, 0x00, 0x00, 0x00,       // mov eax, 8
        0xF0, 0x0F, 0xB1, 0x11,             // lock cmpxchg [rcx], edx
        0xB8, 0x07, 0x00, 0x00, 0x00,       // mov eax, 7
        0xBA, 0x0B, 0x00, 0x00, 0x00,       // mov edx, 11
        0xF0, 0x0F, 0xB1, 0x11,             // lock cmpxchg [rcx], edx
        0xC3,                               // ret
    };
    uint8_t img[256];
    uint8_t slot[8];
    uint8_t k[10 + sizeof(kTail)];
    re_ireval_t ev;
    memset(slot, 0, sizeof(slot));
    k[0] = 0x48; // mov rcx, slot
    k[1] = 0xB9;
    w64(k + 2, (uint64_t)slot);
    memcpy(k + 10, kTail, sizeof(kTail));
    elf_hdr(img, sizeof(img), 0x400080);
    memcpy(img + 128, k, sizeof(k));
    RE_CHECK(run_at(a, img, sizeof(img), 0x400080, &ev));
    RE_CHECK(ev.n_writes == 1u && ev.wsize[0] == 4u);
    RE_CHECK_EQ_U(ev.wval[0], 9u);
    RE_CHECK_EQ_U(ev.regs[0], 9u); // the ret clears known[0], as in the other checks
    RE_CHECK(ev.flag_known[RE_FLAG_ZF] && ev.flags[RE_FLAG_ZF] == 0u);
#if defined(RE_HAVE_NATIVE)
    {
        uint32_t got = 0;
        uint64_t fl = 0;
        uint64_t rax = native_rax(k, sizeof(k), &fl);
        memcpy(&got, slot, 4);
        RE_CHECK_EQ_U(got, ev.wval[0]);
        RE_CHECK_EQ_U(rax, ev.regs[0]);
        RE_CHECK_EQ_U((fl >> 6) & 1u, ev.flags[RE_FLAG_ZF]);
    }
#endif
}

static void check_xmm(re_arena_t *a) {
    uint8_t img[256];
    static const uint8_t k[] = {0xB8, 0x42, 0x00, 0x00, 0x00, 0x66, 0x0F, 0x6E, 0xC0, 0xC3};
    re_ireval_t ev;
    elf_hdr(img, sizeof(img), 0x400080);
    memcpy(img + 128, k, sizeof(k));
    RE_CHECK(run_at(a, img, sizeof(img), 0x400080, &ev));
    RE_CHECK(ev.xmm_known[0]);
    RE_CHECK_EQ_U(ev.xmm[0][0], 0x42u);
#if defined(RE_HAVE_NATIVE)
    RE_CHECK_EQ_U(native_xmm0(k, sizeof(k)), (uint32_t)ev.xmm[0][0]);
#endif
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 1u << 20);
    check_carry(&a);
    check_store(&a);
    check_xmm(&a);
    check_atomic(&a);
    re_arena_free(&a);
    return re_test_report("ireval");
}
