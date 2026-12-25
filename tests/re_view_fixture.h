// re_view_fixture.h - one hand built PE with something to follow on every page.
// Module: test (C11).
// Owns: the layout of an image with a loop, a call, a switch, an import and a string.
// Depends: nothing but byte writes. Static inline throughout.
//
// The layout, all RVAs. Every address a test names is one of these:
//
//   1000 Start   sub rsp,28; xor eax,eax
//   1006         inc eax; cmp eax,0A; jl 1006          -> a loop of one block
//   100D         call 1040; call [Sleep]; lea rcx,"hello..."; call 1060; add; ret
//   1040 (none)  mov eax,1; ret                        -> one block, no name
//   1060 Pick    cmp ecx,3; ja 108D; ...; jmp rcx      -> a switch of four entries
//   107B 1081 1087 108D                                -> its three cases and default
//   10A0 Odd     jmp rax                               -> goes nobody knows where
//   2000 the import slot of KERNEL32!Sleep   2080 the jump table   2100 the string
//   2180 two pointers: to 1040, and to the import slot   2190 a pointer to nowhere
#pragma once

#include <stdint.h>
#include <string.h>

#define VIEW_BASE 0x140000000ull
#define VIEW_HDRS 0x400u
#define VIEW_TEXT 0x1000u
#define VIEW_TEXT_N 0x200u
#define VIEW_DATA 0x2000u
#define VIEW_DATA_N 0x400u
#define VIEW_IMG_BYTES (VIEW_HDRS + VIEW_TEXT_N + VIEW_DATA_N)

#define VIEW_START (VIEW_BASE + 0x1000u)
#define VIEW_LOOP (VIEW_BASE + 0x1006u)
#define VIEW_AFTER (VIEW_BASE + 0x100Du)
#define VIEW_CALL_SLOT (VIEW_BASE + 0x1012u)
#define VIEW_LEA (VIEW_BASE + 0x1018u)
#define VIEW_CALL_PICK (VIEW_BASE + 0x101Fu)
#define VIEW_HELPER (VIEW_BASE + 0x1040u)
#define VIEW_PICK (VIEW_BASE + 0x1060u)
#define VIEW_CASE2 (VIEW_BASE + 0x1087u)
#define VIEW_DEFAULT (VIEW_BASE + 0x108Du)
#define VIEW_ODD (VIEW_BASE + 0x10A0u)
#define VIEW_SLOT (VIEW_BASE + 0x2000u)
#define VIEW_TEXT_VA (VIEW_BASE + 0x2100u)
#define VIEW_POINTERS (VIEW_BASE + 0x2180u)

static inline void view_w16(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static inline void view_w32(uint8_t *p, uint32_t v) {
    view_w16(p, v);
    view_w16(p + 2, v >> 16);
}

static inline void view_w64(uint8_t *p, uint64_t v) {
    view_w32(p, (uint32_t)v);
    view_w32(p + 4, (uint32_t)(v >> 32));
}

static inline void view_section(uint8_t *h, const char *name, uint32_t rva, uint32_t n,
                                uint32_t off, uint32_t flags) {
    memcpy(h, name, strlen(name));
    view_w32(h + 8, n);
    view_w32(h + 12, rva);
    view_w32(h + 16, n);
    view_w32(h + 20, off);
    view_w32(h + 36, flags);
}

static inline void view_headers(uint8_t *img) {
    uint8_t *coff = img + 0x44, *opt = coff + 20;
    view_w16(img, 0x5A4D);
    view_w32(img + 0x3C, 0x40);
    view_w32(img + 0x40, 0x00004550u);
    view_w16(coff, 0x8664);
    view_w16(coff + 2, 2);
    view_w16(coff + 16, 0xF0);
    view_w16(coff + 18, 0x0022);
    view_w16(opt, 0x20B);
    view_w32(opt + 16, VIEW_TEXT);
    view_w64(opt + 24, VIEW_BASE);
    view_w32(opt + 32, 0x1000);
    view_w32(opt + 36, 0x200);
    view_w32(opt + 56, 0x3000);
    view_w32(opt + 60, VIEW_HDRS);
    view_w16(opt + 68, 3);
    view_w32(opt + 108, 16);
    view_w32(opt + 112, 0x21A0); // exports
    view_w32(opt + 116, 0x120);
    view_w32(opt + 120, 0x2020); // imports
    view_w32(opt + 124, 40);
    view_section(opt + 0xF0, ".text", VIEW_TEXT, VIEW_TEXT_N, VIEW_HDRS, 0x60000020u);
    view_section(opt + 0xF0 + 40, ".rdata", VIEW_DATA, VIEW_DATA_N, VIEW_HDRS + VIEW_TEXT_N,
                 0x40000040u);
}

static inline void view_code(uint8_t *t) {
    static const uint8_t kStart[] = {0x48, 0x83, 0xEC, 0x28,             // 1000 sub rsp,28
                                     0x31, 0xC0,                         // 1004 xor eax,eax
                                     0xFF, 0xC0,                         // 1006 inc eax
                                     0x83, 0xF8, 0x0A,                   // 1008 cmp eax,0A
                                     0x7C, 0xF9,                         // 100B jl 1006
                                     0xE8, 0x2E, 0x00, 0x00, 0x00,       // 100D call 1040
                                     0xFF, 0x15, 0xE8, 0x0F, 0x00, 0x00, // 1012 call [2000]
                                     0x48, 0x8D, 0x0D, 0xE1, 0x10, 0x00,
                                     0x00,                         // 1018 lea rcx,[2100]
                                     0xE8, 0x3C, 0x00, 0x00, 0x00, // 101F call 1060
                                     0x48, 0x83, 0xC4, 0x28,       // 1024 add rsp,28
                                     0xC3};                        // 1028 ret
    static const uint8_t kHelper[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    static const uint8_t kPick[] = {
        0x83, 0xF9, 0x03,                         // 1060 cmp ecx,3
        0x77, 0x28,                               // 1063 ja 108D
        0x48, 0x63, 0xC1,                         // 1065 movsxd rax,ecx
        0x48, 0x8D, 0x15, 0x91, 0xEF, 0xFF, 0xFF, // 1068 lea rdx,[image base]
        0x8B, 0x8C, 0x82, 0x80, 0x20, 0x00, 0x00, // 106F mov ecx,[rdx+rax*4+2080]
        0x48, 0x03, 0xCA,                         // 1076 add rcx,rdx
        0xFF, 0xE1,                               // 1079 jmp rcx
        0xB8, 0x0A, 0x00, 0x00, 0x00, 0xC3,       // 107B case 0
        0xB8, 0x0B, 0x00, 0x00, 0x00, 0xC3,       // 1081 case 1
        0xB8, 0x0C, 0x00, 0x00, 0x00, 0xC3,       // 1087 cases 2 and 3
        0x31, 0xC0, 0xC3};                        // 108D default
    static const uint8_t kOdd[] = {0xFF, 0xE0};
    memset(t, 0xCC, VIEW_TEXT_N);
    memcpy(t, kStart, sizeof(kStart));
    memcpy(t + 0x40, kHelper, sizeof(kHelper));
    memcpy(t + 0x60, kPick, sizeof(kPick));
    memcpy(t + 0xA0, kOdd, sizeof(kOdd));
}

static inline void view_exports(uint8_t *d) {
    static const struct {
        const char *name;
        uint32_t rva;
    } kExp[] = {{"Greeting", 0x2100},
                {"Nap", 0x2290},
                {"Odd", 0x10A0},
                {"Pick", 0x1060},
                {"Start", 0x1000}};
    uint32_t n = (uint32_t)(sizeof(kExp) / sizeof(kExp[0])), str = 0x2210;
    uint8_t *e = d + 0x1A0;
    view_w32(e + 12, 0x2280);
    view_w32(e + 16, 1);
    view_w32(e + 20, n);
    view_w32(e + 24, n);
    view_w32(e + 28, 0x21C8);
    view_w32(e + 32, 0x21E0);
    view_w32(e + 36, 0x21F8);
    for (uint32_t i = 0; i < n; i++) {
        view_w32(d + 0x1C8 + i * 4u, kExp[i].rva);
        view_w32(d + 0x1E0 + i * 4u, str);
        view_w16(d + 0x1F8 + i * 2u, i);
        memcpy(d + (str - VIEW_DATA), kExp[i].name, strlen(kExp[i].name) + 1u);
        str += (uint32_t)strlen(kExp[i].name) + 1u;
    }
    memcpy(d + 0x280, "view.dll", 9);
    memcpy(d + 0x290, "KERNEL32.Sleep", 15); // inside the directory, so a forwarder
}

static inline void view_build_pe(uint8_t *img) {
    static const uint32_t kTable[4] = {0x107B, 0x1081, 0x1087, 0x1087};
    uint8_t *d = img + VIEW_HDRS + VIEW_TEXT_N;
    memset(img, 0, VIEW_IMG_BYTES);
    view_headers(img);
    view_code(img + VIEW_HDRS);
    view_w64(d, 0x2140);
    view_w32(d + 0x20, 0x2050);
    view_w32(d + 0x2C, 0x2160);
    view_w32(d + 0x30, 0x2000);
    view_w64(d + 0x50, 0x2140);
    for (uint32_t i = 0; i < 4; i++)
        view_w32(d + 0x80 + i * 4u, kTable[i]);
    memcpy(d + 0x100, "hello from the fixture", 23);
    memcpy(d + 0x142, "Sleep", 6);
    memcpy(d + 0x160, "KERNEL32.dll", 13);
    view_w64(d + 0x180, VIEW_HELPER);
    view_w64(d + 0x188, VIEW_SLOT);
    view_w64(d + 0x190, 0x7FF000000000ull);
    view_exports(d);
}
