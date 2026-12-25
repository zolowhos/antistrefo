// test_x86.c - 32-bit code: how it decodes, where its functions are, how they are called.
// Module: test (C11).
// Owns: the encodings that mean something else in 64-bit mode, and what follows from them.
// Depends: re_img_fixture.h. The expected text is what an independent decoder says.
#include "re_test.h"

#include "features/code/re_jtable.h"
#include "features/code/re_stack.h"
#include "features/code/x86/re_conv32.h"
#include "utils/text/re_strbuf.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

typedef struct {
    const char *hex;
    const char *text;
} dec_t;

// Every one of these is another instruction, another length or another address in 64-bit
// mode: inc and dec there are prefixes, an address without a base counts from the next
// instruction, and an address size prefix gives 32 bits rather than 16.
static const dec_t kDec[] = {
    {"40", "inc eax"},
    {"4f", "dec edi"},
    {"60", "pushad"},
    {"27", "daa"},
    {"d40a", "aam 0xa"},
    {"6207", "bound eax, [edi]"},
    {"c507", "lds eax, fword ptr [edi]"},
    {"06", "push es"},
    {"1f", "pop ds"},
    {"82c005", "add al, 0x5"},
    {"63c8", "arpl ax, cx"},
    {"cd2e", "int 0x2e"},
    {"0f34", "sysenter"},
    {"8b0d78563412", "mov ecx, [0x12345678]"},
    {"a178563412", "mov eax, [0x12345678]"},
    {"a278563412", "mov [0x12345678], al"},
    {"678b4710", "mov eax, [bx + 0x10]"},
    {"67e302", "jcxz 0x401005"},
    {"ff2578563412", "jmp dword ptr [0x12345678]"},
    {"ff248578563412", "jmp dword ptr [eax*4 + 0x12345678]"},
    {"64a118000000", "mov eax, fs:[0x18]"},
    {"c5f877", "vzeroupper"},
    {"c4e27918c0", "vbroadcastss xmm0, xmm0"},
    {"c20800", "ret 0x8"},
    {"e8fbffffff", "call 0x401000"},
    {"8d44240c", "lea eax, [esp + 0xc]"},
    {"dd442408", "fld qword ptr [esp + 0x8]"},
    {"c70578563412efbeadde", "mov dword ptr [0x12345678], 0xdeadbeef"},
};

// Spaces and the case of a hex digit are a matter of style. So is naming a size the other
// operand already gives, which is why the table leaves it out where this printer does.
static void squeeze(char *out, size_t cap, const char *s, size_t n) {
    size_t k = 0;
    for (size_t i = 0; i < n && k + 1 < cap; i++)
        if (s[i] != ' ')
            out[k++] = re_char_lower(s[i]);
    out[k] = '\0';
}

static void check_decoding(void) {
    const re_disasm_t *d = re_disasm_find("x86");
    RE_CHECK(d && d->mode == 32u);
    for (size_t i = 0; d && i < sizeof(kDec) / sizeof(kDec[0]); i++) {
        uint8_t raw[24] = {0};
        size_t n = strlen(kDec[i].hex) / 2;
        char got[96], want[96];
        re_insn_t in;
        re_arena_t a;
        re_strbuf_t sb;
        re_arena_init(&a, 0);
        re_strbuf_init(&sb, &a);
        for (size_t k = 0; k < n; k++)
            raw[k] = (uint8_t)((re_hex_val(kDec[i].hex[2 * k]) << 4) |
                               re_hex_val(kDec[i].hex[2 * k + 1]));
        RE_CHECK(d->decode(d->ctx, 0x401000, re_span(raw, sizeof(raw)), &in));
        RE_CHECK_EQ_U(in.size, n);
        d->render(d->ctx, &in, &a, &sb);
        squeeze(got, sizeof(got), sb.p, sb.len);
        squeeze(want, sizeof(want), kDec[i].text, strlen(kDec[i].text));
        RE_CHECK_EQ_STR(got, want);
        // A bare number is an address, except behind fs, where it is a place in the
        // thread's own block.
        RE_CHECK_EQ_HEX(in.has_mem ? in.mem : 0, strstr(want, "[0x12345678]") ? 0x12345678 : 0);
        re_arena_free(&a);
    }
}

// One function per convention, each called from the entry so that all are found.
#define F_CDECL 0x1100u
#define F_STDCALL 0x1140u
#define F_FASTCALL 0x1180u
#define F_THISCALL 0x11C0u
#define F_POINTER 0x1200u // only a table points here
#define F_SWITCH 0x1240u
#define CASES 0x2100u

static void put_call(ti_t *t, uint32_t *at, uint32_t to) {
    t->b[*at] = 0xE8;
    ti_put(t, *at + 1, to - (*at + 5), 4);
    *at += 5;
}

static void build_functions(ti_t *t) {
    uint32_t at = TI_TEXT;
    ti_pe(t, 0x14C, 0x400000, TI_TEXT);
    at = ti_hex(t, at, "55 8bec");
    put_call(t, &at, F_CDECL);
    put_call(t, &at, F_STDCALL);
    put_call(t, &at, F_FASTCALL);
    put_call(t, &at, F_THISCALL);
    put_call(t, &at, F_SWITCH);
    ti_hex(t, at, "5d c3");
    ti_hex(t, F_CDECL, "8b442404 03442408 c3");                // two arguments, plain ret
    ti_hex(t, F_STDCALL, "8b442404 0b442408 0b44240c c20c00"); // three, removed by ret 12
    ti_hex(t, F_FASTCALL, "8d0411 03442404 c20400");           // ecx, edx and one more
    ti_hex(t, F_THISCALL, "8b01 03442404 c20400");             // ecx points at the object
    ti_hex(t, F_POINTER, "ff742404 58 c20400"); // opens like nothing a sweep would take
    // cmp ecx, 3 / ja default / jmp [ecx*4 + table], and four cases of two instructions.
    ti_hex(t, F_SWITCH, "83f903 7707 ff248d");
    ti_put(t, F_SWITCH + 8, 0x400000 + CASES, 4);
    ti_hex(t, F_SWITCH + 12, "33c0 c3");
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t c = F_SWITCH + 0x10 + i * 8;
        ti_hex(t, c, "b800000000 c3");
        t->b[c + 1] = (uint8_t)(i + 1);
        ti_put(t, CASES + i * 4, 0x400000 + c, 4);
    }
    // A table of two function pointers and the relocations that say they are addresses.
    ti_put(t, TI_RDATA, 0x400000 + F_POINTER, 4);
    ti_put(t, TI_RDATA + 4, 0x400000 + F_CDECL, 4);
    ti_put(t, TI_EXTRA, TI_RDATA, 4);
    ti_put(t, TI_EXTRA + 4, 12, 4);
    ti_put(t, TI_EXTRA + 8, 0x3000, 2);
    ti_put(t, TI_EXTRA + 10, 0x3004, 2);
    ti_dir(t, 5, TI_EXTRA, 12);
}

static void check_conv(ti_t *t, uint32_t rva, unsigned cc, uint32_t params) {
    const re_func_t *f = ti_func(t, rva);
    re_stack_t st;
    RE_CHECK(f != NULL);
    if (!f)
        return;
    re_stack_analyze_abi(&t->code, f, &t->a, re_stack_abi_of(&t->im), &st);
    RE_CHECK_EQ_STR(re_cc_name(st.cc), re_cc_name((uint8_t)cc));
    RE_CHECK_EQ_U(st.n_params, params);
}

static void check_functions(void) {
    static ti_t t;
    re_vec_t tables;
    build_functions(&t);
    RE_CHECK(ti_open(&t));
    RE_CHECK(re_conv32_applies(&t.code));
    check_conv(&t, F_CDECL, RE_CC_CDECL, 2);
    check_conv(&t, F_STDCALL, RE_CC_STDCALL, 3);
    check_conv(&t, F_FASTCALL, RE_CC_FASTCALL, 3);
    check_conv(&t, F_THISCALL, RE_CC_THISCALL, 2);
    // Nothing calls it, but the loader relocates a pointer to it.
    check_conv(&t, F_POINTER, RE_CC_STDCALL, 1);
    RE_CHECK_EQ_U(RE_VEC_LEN(&t.scan.funcs), 7);
    // The cases belong to the function with the switch and are not functions themselves.
    RE_CHECK(ti_func(&t, F_SWITCH) && ti_func(&t, F_SWITCH)->size >= 0x2E);
    RE_CHECK(ti_func(&t, F_SWITCH + 0x10) == NULL);
    re_vec_init(&tables, sizeof(re_jtable_t));
    RE_CHECK_EQ_U(re_jtable_scan(&t.code, &t.scan, &t.a, &tables), 1);
    if (RE_VEC_LEN(&tables) == 1) {
        const re_jtable_t *j = RE_VEC_PTR(&tables, re_jtable_t, 0);
        RE_CHECK_EQ_HEX(j->table_va, 0x400000 + CASES);
        RE_CHECK_EQ_U(j->count, 4);
        RE_CHECK_EQ_U(j->width, 4);
        RE_CHECK_EQ_HEX(re_jtable_target(&t.code, j, 2), 0x400000 + F_SWITCH + 0x20);
    }
    ti_close(&t);
}

int main(void) {
    check_decoding();
    check_functions();
    printf("x86: %d checks, %d failed\n", re_test_count, re_test_fail);
    return re_test_fail ? 1 : 0;
}
