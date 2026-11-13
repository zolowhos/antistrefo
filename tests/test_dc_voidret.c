// test_dc_voidret.c - callers that ignore rax make an own-rax body print void.
// Module: test (C11).
// Owns: a callee with a loop-header style rax load and a caller that kills rax.
// Depends: re_decompile, re_xref, re_pe_fixture. A trailing return fails the check.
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

#define CALLEE_LEN 9u

// Callee at +0: movzx eax, byte [rcx]; test al,al; je +1; nop; ret
// Caller at +9: mov ecx,0; call callee; mov eax,1; ret
static const uint8_t kBody[] = {
    0x0F, 0xB6, 0x01,             // movzx eax, byte [rcx]
    0x84, 0xC0,                   // test al, al
    0x74, 0x01,                   // je +1
    0x90,                         // nop
    0xC3,                         // ret
    0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx, 0
    0xE8, 0xED, 0xFF, 0xFF, 0xFF, // call -19 -> callee
    0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xC3,                         // ret
};

static void seed_call(re_arena_t *a, re_fscan_t *scan, re_xrefset_t *xs, uint64_t callee,
                      uint64_t call_from) {
    re_func_t cal, clr;
    re_xref_t xr;
    uint32_t idx;
    memset(&cal, 0, sizeof(cal));
    cal.va = callee;
    cal.rva = (uint32_t)(callee - IMAGE_BASE);
    cal.size = CALLEE_LEN;
    cal.flags = RE_FUNC_RET;
    memset(&clr, 0, sizeof(clr));
    clr.va = callee + CALLEE_LEN;
    clr.rva = (uint32_t)(clr.va - IMAGE_BASE);
    clr.size = (uint32_t)sizeof(kBody) - CALLEE_LEN;
    clr.flags = RE_FUNC_RET | RE_FUNC_ENTRY;
    re_vec_init(&scan->funcs, sizeof(re_func_t));
    re_vec_init(&scan->edges, sizeof(re_edge_t));
    RE_VEC_PUSH(&scan->funcs, a, cal);
    RE_VEC_PUSH(&scan->funcs, a, clr);
    memset(xs, 0, sizeof(*xs));
    re_vec_init(&xs->fwd, sizeof(re_xref_t));
    re_vec_init(&xs->rev, sizeof(uint32_t));
    memset(&xr, 0, sizeof(xr));
    xr.from = call_from;
    xr.to = callee;
    xr.kind = RE_XR_CALL;
    xr.flags = RE_XRF_CODE;
    RE_VEC_PUSH(&xs->fwd, a, xr);
    idx = 0;
    RE_VEC_PUSH(&xs->rev, a, idx);
}

static void check_void_ret(void) {
    uint8_t img[IMG_BYTES];
    re_arena_t a;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_xrefset_t xs;
    re_func_t f;
    re_decomp_t d;
    re_strbuf_t out;
    const char *src;
    uint64_t callee = IMAGE_BASE + TEXT_RVA;
    uint64_t call_from = callee + CALLEE_LEN + 5; // E8 after mov ecx,imm32
    build_pe(img);
    memcpy(img + HDRS, kBody, sizeof(kBody));
    re_arena_init(&a, 1u << 20);
    re_span_t span = {img, sizeof(img)};
    RE_CHECK(re_pe_parse(span, &a, &pe) == RE_OK && pe.valid);
    RE_CHECK(re_code_init(&code, span, &pe, re_disasm_find("x86-64"), &a));
    memset(&scan, 0, sizeof(scan));
    seed_call(&a, &scan, &xs, callee, call_from);
    memset(&f, 0, sizeof(f));
    f.va = callee;
    f.rva = TEXT_RVA;
    f.size = CALLEE_LEN;
    f.flags = RE_FUNC_RET;
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.arena = &a;
    d.scan = &scan;
    d.xrefs = &xs;
    re_strbuf_init(&out, &a);
    re_decompile_func(&d, &f, NULL, &out);
    src = out.p ? out.p : "";
    RE_CHECK(strstr(src, "void ") != NULL);
    RE_CHECK(strstr(src, "return") == NULL);
    re_arena_free(&a);
}

int main(void) {
    check_void_ret();
    return re_test_report("dc_voidret");
}
