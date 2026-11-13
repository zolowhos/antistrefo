// test_dc_stream.c - an inlined putc_unlocked diamond becomes one call.
// Module: test (C11).
// Owns: the FILE* +0x28/+0x30 fixture named __overflow on the cold call.
// Depends: re_decompile, re_xref, re_pe_fixture. An if over the fields fails the check.
#include "re_test.h"

#include <string.h>

#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "features/dec/re_decompile.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "re_pe_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

// Cold path calls __overflow then joins; fast path stores then joins.
static const uint8_t kPutc[] = {
    0x48, 0x8B, 0x47, 0x28,       // 0:  mov rax, [rdi+0x28]
    0x48, 0x3B, 0x47, 0x30,       // 4:  cmp rax, [rdi+0x30]
    0x72, 0x07,                   // 8:  jb +7 -> FAST (0x11)
    0xE8, 0xEB, 0x01, 0x00, 0x00, // 10: call base+0x200
    0xEB, 0x0D,                   // 15: jmp +13 -> JOIN (0x1E)
    0x48, 0x8D, 0x48, 0x01,       // 17: FAST lea rcx, [rax+1]
    0x48, 0x89, 0x4F, 0x28,       // 21: mov [rdi+0x28], rcx
    0x40, 0x88, 0x30,             // 25: mov [rax], sil
    0xEB, 0x00,                   // 28: jmp +0 -> JOIN (0x1E)
    0xC3,                         // 30: JOIN ret
};

static void seed_overflow(re_arena_t *a, re_xrefset_t *xs, uint64_t call_from, uint64_t to) {
    re_xref_t xr;
    uint32_t idx = 0;
    memset(xs, 0, sizeof(*xs));
    re_vec_init(&xs->fwd, sizeof(re_xref_t));
    re_vec_init(&xs->rev, sizeof(uint32_t));
    memset(&xr, 0, sizeof(xr));
    xr.from = call_from;
    xr.to = to;
    xr.kind = RE_XR_CALL;
    xr.flags = RE_XRF_IMPORT;
    xr.name = re_str("__overflow");
    RE_VEC_PUSH(&xs->fwd, a, xr);
    RE_VEC_PUSH(&xs->rev, a, idx);
}

static void check_putc(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_xrefset_t xs;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    uint64_t base = IMAGE_BASE + TEXT_RVA;
    uint64_t call_from = base + 10;
    uint64_t to = base + 0x200;
    build_pe(img);
    memcpy(img + HDRS, kPutc, sizeof(kPutc));
    re_arena_init(&a, 1u << 20);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    seed_overflow(&a, &xs, call_from, to);
    memset(&f, 0, sizeof(f));
    f.va = base;
    f.rva = TEXT_RVA;
    f.size = (uint32_t)sizeof(kPutc);
    f.flags = RE_FUNC_ENTRY | RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    d.xrefs = &xs;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    RE_CHECK(strstr(src, "putc_unlocked") != NULL || strstr(src, "putchar_unlocked") != NULL);
    RE_CHECK(strstr(src, "0x28") == NULL);
    RE_CHECK(strstr(src, "if (") == NULL);
    re_arena_free(&a);
}

int main(void) {
    check_putc();
    return re_test_report("dc_stream");
}
