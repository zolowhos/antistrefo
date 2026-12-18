// test_dc_abi.c - every PE32+ is Microsoft x64, and a save is not a parameter.
// Module: test (C11).
// Owns: the PE force, shadow-slot rule and incoming SysV register definitions.
// Depends: re_stack, re_decompile and a mapped x64 code fixture.
#include "re_test.h"

#include <string.h>

#include "features/code/re_func.h"
#include "features/code/re_stack.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_str.h"
#include "re_pe_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

static re_pe_t image(re_arena_t *a, const char *dll) {
    re_pe_t pe;
    re_pe_imp_t im;
    memset(&pe, 0, sizeof(pe));
    pe.valid = true;
    pe.pe32plus = true;
    re_vec_init(&pe.imports, sizeof(re_pe_imp_t));
    memset(&im, 0, sizeof(im));
    im.dll = re_str(dll);
    RE_VEC_PUSH(&pe.imports, a, im);
    return pe;
}

static re_stack_t saved_rbx(void) {
    re_stack_t s;
    memset(&s, 0, sizeof(s));
    s.cc = RE_CC_SYSV;
    s.n_params = 2;
    s.arg_regs[0] = 0; // rdi, callee-saved on Windows
    s.arg_regs[1] = 2; // rdx
    s.n_slots = 3;
    s.slots[0] = 8;
    s.slots[1] = 0x20;
    s.slots[2] = -16;
    s.n_locals = 3;
    return s;
}

static void check_fltmgr(void) {
    re_arena_t a;
    re_pe_t pe;
    re_arena_init(&a, 4096);
    pe = image(&a, "FLTMGR.SYS");
    re_stack_t s = saved_rbx();
    uint32_t i;
    RE_CHECK(re_stack_image_ms64(&pe));
    re_stack_apply_image(&s, &pe);
    RE_CHECK_EQ_U(s.cc, RE_CC_MS64);
    RE_CHECK(re_str_eq_cstr(re_str(re_cc_name(s.cc)), "ms64"));
    RE_CHECK(s.homed);
    RE_CHECK_EQ_U(s.n_slots, 1);
    RE_CHECK_EQ_U((uint32_t)s.slots[0], (uint32_t)-16);
    for (i = 0; i < s.n_params; i++) {
        const char *n = re_cc_arg_reg_name(s.cc, s.arg_regs[i]);
        RE_CHECK(!re_str_eq_cstr(re_str(n), "rbx"));
        RE_CHECK(!re_str_eq_cstr(re_str(n), "rdi"));
    }
    RE_CHECK_EQ_U(s.n_params, 1);
    RE_CHECK(re_str_eq_cstr(re_str(re_cc_arg_reg_name(s.cc, s.arg_regs[0])), "rdx"));
    re_arena_free(&a);
}

static void check_user_pe_ms64(void) {
    re_arena_t a;
    re_pe_t pe;
    re_arena_init(&a, 4096);
    pe = image(&a, "KERNEL32.dll");
    pe.subsystem = 3;
    re_stack_t s = saved_rbx();
    RE_CHECK(re_stack_image_ms64(&pe));
    re_stack_apply_image(&s, &pe);
    RE_CHECK_EQ_U(s.cc, RE_CC_MS64);
    // Subsystem 0 is still a PE32+: the Microsoft ABI applies.
    pe.subsystem = 0;
    s = saved_rbx();
    RE_CHECK(re_stack_image_ms64(&pe));
    re_stack_apply_image(&s, &pe);
    RE_CHECK_EQ_U(s.cc, RE_CC_MS64);
    re_arena_free(&a);
}

static void check_return(void) {
    re_stack_t s;
    memset(&s, 0, sizeof(s));
    RE_CHECK(re_str_eq_cstr(re_str(re_cc_ret_type(&s)), "uint64_t "));
    s.ret_xmm = true;
    RE_CHECK(re_str_eq_cstr(re_str(re_cc_ret_type(&s)), "double "));
}

static void check_sysv(const uint8_t *bytes, size_t n, const char *signature) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_strbuf_t out;
    re_arena_init(&a, 4096);
    build_pe(img);
    memcpy(img + HDRS, bytes, n);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    re_func_t fn = {.va = IMAGE_BASE + TEXT_RVA,
                    .rva = TEXT_RVA,
                    .size = (uint32_t)n,
                    .flags = RE_FUNC_ENTRY | RE_FUNC_RET};
    re_decomp_t d = {.code = &code, .arena = &a};
    re_stack_t stack = {.cc = RE_CC_SYSV};
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &fn, &stack, &out);
    RE_CHECK(out.p && strstr(out.p, signature));
    re_arena_free(&a);
}

static void check_incoming_register(void) {
    // GCC -O2: unsigned sum(const unsigned *p, unsigned n).
    static const uint8_t loop[] = {
        0x85, 0xF6,                   // test esi, esi
        0x74, 0x14,                   // je empty
        0x89, 0xF6, 0x31, 0xC0,       // mov esi, esi; xor eax, eax
        0x48, 0x8D, 0x14, 0xB7,       // lea rdx, [rdi + rsi*4]
        0x03, 0x07,                   // again: add eax, [rdi]
        0x48, 0x83, 0xC7, 0x04,       // add rdi, 4
        0x48, 0x39, 0xD7, 0x75, 0xF5, // cmp rdi, rdx; jne again
        0xC3,                         // ret
        0x31, 0xC0, 0xC3,             // empty: xor eax, eax; ret
    };
    // Incoming edx is consumed by only one path; the other defines it first.
    static const uint8_t choice[] = {
        0x85, 0xFF, 0x75, 0x02, // test edi, edi; jne use
        0x31, 0xD2,             // xor edx, edx
        0x89, 0xD0, 0xC3,       // use: mov eax, edx; ret
    };
    check_sysv(loop, sizeof(loop), " a1, uint32_t a2)\n");
    check_sysv(choice, sizeof(choice), "uint32_t a3)\n");
}

int main(void) {
    check_fltmgr();
    check_user_pe_ms64();
    check_return();
    check_incoming_register();
    RE_CHECK_EQ_U(re_stack_abi_of(NULL), RE_CC_UNKNOWN);
    return re_test_report("dc_abi");
}
