// test_dc_types.c - real parameters and pointer evidence in the printed signature.
// Module: test (C11).
// Owns: byte-deref, address+offset, spill-to-var, and pass-through-only bodies.
// Depends: re_decompile, re_pe_fixture. A forged second parameter fails the check.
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

// movzx eax, byte [rcx]; ret  -- a1 is a char*, read as bytes.
static const uint8_t kPtr[] = {
    0x0F,
    0xB6,
    0x01, // movzx eax, byte [rcx]
    0xC3, // ret
};

// movzx eax, byte [rcx+1]; ret -- a1+1 still marks a1 as char*.
static const uint8_t kPtrOff[] = {
    0x0F,
    0xB6,
    0x41,
    0x01, // movzx eax, byte [rcx+1]
    0xC3, // ret
};

// sub rsp,28h; mov [rsp+20h],rcx; mov rax,[rsp+20h]; movzx eax,byte [rax]; add rsp,28h; ret
static const uint8_t kSpill[] = {
    0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28
    0x48, 0x89, 0x4C, 0x24, 0x20,       // mov [rsp+0x20], rcx
    0x48, 0x8B, 0x44, 0x24, 0x20,       // mov rax, [rsp+0x20]
    0x0F, 0xB6, 0x00,                   // movzx eax, byte [rax]
    0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28
    0xC3,                               // ret
};

// mov eax, [rcx]; ret -- wider load: void*, not char*.
static const uint8_t kVoid[] = {
    0x8B,
    0x01, // mov eax, [rcx]
    0xC3, // ret
};

// call +0x200; ret -- rcx rides into an unknown call only.
static const uint8_t kPass[] = {
    0xE8, 0xFB, 0x01, 0x00, 0x00, // call base+0x200
    0xC3,                         // ret
};

static const char *run(re_arena_t *a, const uint8_t *code, size_t n, re_strbuf_t *out) {
    uint8_t img[IMG_BYTES];
    re_pe_t pe;
    re_code_t codev;
    re_func_t f;
    re_decomp_t d;
    build_pe(img);
    memcpy(img + HDRS, code, n);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&codev, span, &pe, re_disasm_find("x86-64"), a));
    memset(&f, 0, sizeof(f));
    f.va = IMAGE_BASE + TEXT_RVA;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)n;
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &codev;
    d.arena = a;
    re_strbuf_init(out, a);
    re_decompile_func(&d, &f, NULL, out);
    return out->p ? out->p : "";
}

static void check_ptr_param(void) {
    re_arena_t a;
    re_strbuf_t out;
    const char *src;
    re_arena_init(&a, 1u << 20);
    src = run(&a, kPtr, sizeof(kPtr), &out);
    RE_CHECK(strstr(src, "a1") != NULL);
    RE_CHECK(strstr(src, "char *") != NULL);
    RE_CHECK(strstr(src, "a2") == NULL);
    re_arena_free(&a);
}

static void check_ptr_offset(void) {
    re_arena_t a;
    re_strbuf_t out;
    const char *src;
    re_arena_init(&a, 1u << 20);
    src = run(&a, kPtrOff, sizeof(kPtrOff), &out);
    RE_CHECK(strstr(src, "char *") != NULL);
    RE_CHECK(strstr(src, "a1") != NULL);
    re_arena_free(&a);
}

static void check_spill_var(void) {
    re_arena_t a;
    re_strbuf_t out;
    const char *src;
    re_arena_init(&a, 1u << 20);
    src = run(&a, kSpill, sizeof(kSpill), &out);
    RE_CHECK(strstr(src, "char *") != NULL);
    RE_CHECK(strstr(src, "a1") != NULL);
    RE_CHECK(strstr(src, "var_") != NULL);
    re_arena_free(&a);
}

static void check_void_ptr(void) {
    re_arena_t a;
    re_strbuf_t out;
    const char *src;
    re_arena_init(&a, 1u << 20);
    src = run(&a, kVoid, sizeof(kVoid), &out);
    RE_CHECK(strstr(src, "void *") != NULL || strstr(src, "uint8_t *") != NULL);
    RE_CHECK(strstr(src, "char *") == NULL);
    re_arena_free(&a);
}

static void check_passthrough(void) {
    re_arena_t a;
    re_strbuf_t out;
    const char *src;
    re_arena_init(&a, 1u << 20);
    src = run(&a, kPass, sizeof(kPass), &out);
    RE_CHECK(strstr(src, "a1") == NULL);
    re_arena_free(&a);
}

static void check_scaled_index_is_integer(void) {
    // GCC -O2: an unsigned selector bounds an indexed load from a value table.
    static const uint8_t bytes[] = {
        0x83, 0xEF, 0x01,                   // sub edi, 1
        0xB8, 0x06, 0,    0,    0,          // mov eax, 6 (default)
        0x83, 0xFF, 0x06, 0x77, 0x0A,       // cmp edi, 6; ja done
        0x48, 0x8D, 0x05, 0xEC, 0x0F, 0, 0, // lea rax, [rip + 0xFEC]
        0x8B, 0x04, 0xB8, 0xC3,             // mov eax, [rax + rdi * 4]; done: ret
    };
    re_arena_t a;
    re_image_t im = {.kind = RE_IMAGE_ELF64, .machine = 0x8664, .base = 0x1000};
    re_image_sec_t text = {.va = 0x1000,
                           .virt_n = sizeof(bytes),
                           .raw_n = sizeof(bytes),
                           .flags = RE_IMAGE_EXEC | RE_IMAGE_CODE | RE_IMAGE_READ};
    re_code_t code;
    re_strbuf_t out;
    re_arena_init(&a, 4096);
    im.bytes = (re_span_t){bytes, sizeof(bytes)};
    re_vec_init(&im.sections, sizeof(text));
    RE_VEC_PUSH(&im.sections, &a, text);
    RE_CHECK(re_code_from_image(&code, im.bytes, &im, re_disasm_find("x86-64"), &a));
    re_func_t fn = {.va = 0x1000, .size = sizeof(bytes), .flags = RE_FUNC_ENTRY | RE_FUNC_RET};
    re_decomp_t d = {.code = &code, .arena = &a};
    re_stack_t stack = {.cc = RE_CC_SYSV};
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &fn, &stack, &out);
    RE_CHECK(out.p && strstr(out.p, "(uint32_t a1)\n"));
    RE_CHECK(out.p && strstr(out.p, "return"));
    RE_CHECK(out.p && strstr(out.p, "(uint64_t)a1 * 4 + 0x2000"));
    re_arena_free(&a);
}

static void check_pointer_and_index(void) {
    // mov eax, [rcx + rdx*4]; ret: the same scale must not hide a real pointer base.
    static const uint8_t bytes[] = {0x8B, 0x04, 0x91, 0xC3};
    re_arena_t a;
    re_strbuf_t out;
    re_arena_init(&a, 4096);
    const char *src = run(&a, bytes, sizeof(bytes), &out);
    RE_CHECK(strstr(src, "(void * a1, uint64_t a2)\n"));
    RE_CHECK(strstr(src, "*(uint32_t *)((uintptr_t)a1 + (uint64_t)a2 * 4)"));
    re_arena_free(&a);
}

int main(void) {
    check_ptr_param();
    check_ptr_offset();
    check_spill_var();
    check_void_ptr();
    check_passthrough();
    check_scaled_index_is_integer();
    check_pointer_and_index();
    return re_test_report("dc_types");
}
