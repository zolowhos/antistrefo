// test_dc_byte.c - instructions that work on one byte print as C that does the same.
// Module: test (C11).
// Owns: byte compares, setcc, ah to bh, byte arithmetic, and old values across a store.
// Depends: re_img_fixture.h, re_decompile. The bytes are the assembled listing above each.
#include "re_test.h"

#include "features/dec/re_decompile.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

typedef struct {
    const char *name;
    const char *code;
    const char *want;   // must appear
    const char *absent; // must not appear, or NULL
} byte_case_t;

static const byte_case_t kCases64[] = {
    // cmp byte ptr [rcx+0xc8],0; sete al; ret: it used to say uint32_t
    {"cmp_mem", "80b9c800000000 0f94c0 c3", "return (uint8_t)(*(uint8_t *)(a1 + 0xC8) == 0);",
     "uint32_t *"},
    // cmp cl,0xff; je 1f; mov eax,1; ret; 1: mov eax,2; ret: a uint8_t never equals -1
    {"cmp_ff", "80f9ff 7406 b801000000 c3 b802000000 c3", "if (a1 != 0xFF)", "-1"},
    // cmp byte ptr [rcx],dl; setl al; ret
    {"signed", "3811 0f9cc0 c3", "return (uint8_t)((int8_t)*(uint8_t *)a1 < (int8_t)a2);",
     "int32_t"},
    // test byte ptr [rcx+0x10],0x20; setne al; ret
    {"mask", "f6411020 0f95c0 c3", "(*(uint8_t *)(a1 + 0x10) & 0x20) != 0", NULL},
    // add byte ptr [rcx],dl; ret
    {"store", "0011 c3", "*(uint8_t *)a1 = (uint8_t)(*(uint8_t *)a1 + a2);", NULL},
    // cmp ecx,edx; sete cl; movzx eax,cl; ret: the result used to go to al and get lost
    {"set_cl", "39d1 0f94c1 0fb6c1 c3", "return (uint8_t)(a1 == a2);", NULL},
    // cmp ecx,edx; setb byte ptr [r8]; ret
    {"set_mem", "39d1 410f9200 c3", "*(uint8_t *)a3 = (uint8_t)(a1 < a2);", NULL},
    // test cl,cl; setne r9b; movzx eax,r9b; ret
    {"set_r9", "84c9 410f95c1 410fb6c1 c3", "return (uint8_t)(a1 != 0);", NULL},
    // test ch,4; setne al; ret: ch is the second byte of ecx, not the first of ebp
    {"high", "f6c504 0f95c0 c3", "((uint8_t)(a1 >> 8) & 0x4) != 0", "rbp"},
    // mov ch,dl; mov eax,ecx; ret
    {"high_set", "88d5 89c8 c3", "return a1 & 0xFFFF00FF | a2 << 8;", NULL},
    // or cl,0x80; mov eax,ecx; ret: the bits above the byte stay
    {"keep", "80c980 89c8 c3", "return a1 | 0x80;", NULL},
    // and cl,0xfe; mov eax,ecx; ret
    {"clear", "80e1fe 89c8 c3", "return a1 & 0xFFFFFFFE;", NULL},
    // mov eax,ecx; mul dl; movzx eax,ax; ret
    {"mul", "89c8 f6e2 0fb7c0 c3", "return (uint16_t)((uint8_t)a1 * a2);", "rsp"},
    // neg cl; setb al; ret
    {"neg", "f6d9 0f92c0 c3", "-a1 != 0", "CF"},
    // xchg dword ptr [r8],ecx; mov eax,ecx; ret: what the memory held before
    {"xchg", "418708 89c8 c3", "v1 = *(uint32_t *)a3;\n    *(uint32_t *)a3 = a1;\n    return v1;",
     NULL},
    // sub dword ptr [r8],edx; setb al; ret: the borrow is about the old value
    {"borrow", "412910 0f92c0 c3", "return (uint8_t)(v1 < a2);", NULL},
    // sub dword ptr [r8],edx; sete al; ret: and this about the new one, which needs no copy
    {"zero", "412910 0f94c0 c3", "v1 = *(uint32_t *)a3 - a2;", NULL},
};

static const byte_case_t kCases32[] = {
    // mov ecx,[esp+4]; cmp byte ptr [ecx+0xc8],0; sete al; ret
    {"cmp_mem32", "8b4c2404 80b9c800000000 0f94c0 c3",
     "(*(uint8_t *)((uint64_t)arg_4 + 0xC8) == 0)", "uint32_t *"},
    // mov ecx,[esp+4]; test ch,4; setne al; ret
    {"high32", "8b4c2404 f6c504 0f95c0 c3", "((uint8_t)(arg_4 >> 8) & 0x4) != 0", "ebp"},
};

static void check(uint16_t machine, const byte_case_t *cases, size_t n) {
    static ti_t t;
    for (size_t i = 0; i < n; i++) {
        const byte_case_t *c = &cases[i];
        re_decomp_t d;
        re_strbuf_t out;
        const char *s = "";
        ti_pe(&t, machine, 0x400000u, TI_TEXT);
        ti_hex(&t, TI_TEXT, c->code);
        RE_CHECK(ti_open(&t));
        memset(&d, 0, sizeof(d));
        d.code = &t.code;
        d.arena = &t.a;
        re_strbuf_init(&out, &t.a);
        if (ti_func(&t, TI_TEXT))
            re_decompile_func(&d, ti_func(&t, TI_TEXT), NULL, &out);
        if (out.p)
            s = out.p;
        bool ok = strstr(s, c->want) != NULL && (!c->absent || strstr(s, c->absent) == NULL);
        RE_CHECK(ok);
        if (!ok)
            printf("  %s printed:\n%s\n", c->name, s);
        ti_close(&t);
    }
}

int main(void) {
    check(0x8664, kCases64, sizeof(kCases64) / sizeof(kCases64[0]));
    check(0x14C, kCases32, sizeof(kCases32) / sizeof(kCases32[0]));
    return re_test_report("dc_byte");
}
