// re_graph_fixture.h - hand built images whose control flow graphs are known exactly.
// Module: test (C11).
// Owns: the bytes of one function per way a block can reach the next one.
// Depends: re_pe_fixture for the little endian writers. Static inline throughout.
#pragma once

#include <stdint.h>
#include <string.h>

#include "re_pe_fixture.h"

#define GRAPH_BASE 0x140000000ull
#define GRAPH_MAX 0x100u
#define GRAPH_IMG_BYTES (HDRS + GRAPH_MAX)

// Blocks that run into the next one's label, and three that only look as if they do:
//
//   1000  test ecx, ecx
//   1002  je   1011
//   1004  xor  eax, eax        runs into the loop head at 1006
//   1006  inc  eax
//   1008  dec  ecx
//   100A  jne  1006
//   100C  call 1027            returns into 1011
//   1011  test edx, edx
//   1013  je   101C
//   1015  mov  ecx, 5
//   101A  int  0x29            __fastfail: never reaches 101C
//   101C  test r8d, r8d
//   101F  je   1024
//   1021  xor  eax, eax
//   1023  (06, no instruction in 64 bit mode, so nothing reaches 1024 from here)
//   1024  ret
//   1025  int3; int3
//   1027  ret                  the callee, outside the function
static const uint8_t kFallCode[] = {
    0x85, 0xc9, 0x74, 0x0d,       // 1000
    0x33, 0xc0,                   // 1004
    0xff, 0xc0, 0xff, 0xc9,       // 1006
    0x75, 0xfa,                   // 100A
    0xe8, 0x16, 0x00, 0x00, 0x00, // 100C
    0x85, 0xd2, 0x74, 0x07,       // 1011
    0xb9, 0x05, 0x00, 0x00, 0x00, // 1015
    0xcd, 0x29,                   // 101A
    0x45, 0x85, 0xc0, 0x74, 0x03, // 101C
    0x33, 0xc0, 0x06,             // 1021
    0xc3, 0xcc, 0xcc, 0xc3,       // 1024
};
#define FALL_SIZE 0x25u

// A switch the way MSVC writes one, the table holding RVAs right after the code. Nothing
// but the table names 101A, 1020 or 1025, entries 0 and 3 share a target, and case 1
// runs on into case 2:
//
//   1000  cmp  ecx, 3
//   1003  ja   1029            the default
//   1005  lea  rdx, [ImageBase]
//   100C  mov  eax, ecx
//   100E  mov  ecx, [rdx+rax*4+0x102C]
//   1015  add  rcx, rdx
//   1018  jmp  rcx
//   101A  mov  eax, 10; ret    cases 0 and 3
//   1020  mov  eax, 11         case 1
//   1025  add  eax, 1; ret     case 2
//   1029  xor  eax, eax; ret
//   102C  the table, and a zero that ends it
static const uint8_t kSwitchCode[] = {
    0x83, 0xf9, 0x03, 0x77, 0x24,             // 1000
    0x48, 0x8d, 0x15, 0xf4, 0xef, 0xff, 0xff, // 1005
    0x8b, 0xc1,                               // 100C
    0x8b, 0x8c, 0x82, 0x2c, 0x10, 0x00, 0x00, // 100E
    0x48, 0x03, 0xca, 0xff, 0xe1,             // 1015
    0xb8, 0x0a, 0x00, 0x00, 0x00, 0xc3,       // 101A
    0xb8, 0x0b, 0x00, 0x00, 0x00,             // 1020
    0x83, 0xc0, 0x01, 0xc3,                   // 1025
    0x33, 0xc0, 0xc3,                         // 1029
    0x1a, 0x10, 0x00, 0x00, 0x20, 0x10, 0x00, 0x00, 0x25, 0x10,
    0x00, 0x00, 0x1a, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 102C
};
#define SWITCH_SIZE 0x2Cu
#define SWITCH_DISPATCH 0x1018u

// Four calls, each skipped by a branch to whatever follows it. Two of them come back,
// though both of their callees also hold a path that ends in ud2:
//
//   1000  test ecx, ecx;   je 1009
//   1004  call 1028                    never returns
//   1009  test edx, edx;   je 1012
//   100D  call 102C                    returns, through a jump to another function
//   1012  test r8d, r8d;   je 101C
//   1017  call 1037                    returns, through a jump by way of memory
//   101C  test r9d, r9d;   je 1027
//   1021  call [107C]                  the import ExitProcess
//   1027  ret
//   1028  xor eax, eax;    ud2
//   102C  test ecx, ecx;   je 1035;    jmp 1043
//   1035  ud2
//   1037  test ecx, ecx;   je 1041;    jmp [2000]
//   1041  ud2
//   1043  ret
//   1044  the import directory: one library, one name, its address slot at 107C
static const uint8_t kNoretCode[] = {
    0x85, 0xc9, 0x74, 0x05, 0xe8, 0x1f, 0x00, 0x00, 0x00,             // 1000
    0x85, 0xd2, 0x74, 0x05, 0xe8, 0x1a, 0x00, 0x00, 0x00,             // 1009
    0x45, 0x85, 0xc0, 0x74, 0x05, 0xe8, 0x1b, 0x00, 0x00, 0x00,       // 1012
    0x45, 0x85, 0xc9, 0x74, 0x06, 0xff, 0x15, 0x55, 0x00, 0x00, 0x00, // 101C
    0xc3, 0x33, 0xc0, 0x0f, 0x0b,                                     // 1027
    0x85, 0xc9, 0x74, 0x05, 0xe9, 0x0e, 0x00, 0x00, 0x00, 0x0f, 0x0b, // 102C
    0x85, 0xc9, 0x74, 0x06, 0xff, 0x25, 0xbf, 0x0f, 0x00, 0x00,       // 1037
    0x0f, 0x0b, 0xc3,                                                 // 1041
    0x6c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,       // 1044 the library
    0x00, 0x00, 0x9a, 0x10, 0x00, 0x00, 0x7c, 0x10, 0x00, 0x00,       //
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,       // 1058 no more
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,       //
    0x8c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                   // 106C its names
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                   //
    0x8c, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                   // 107C their slots
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,                   //
    0x00, 0x00, 'E',  'x',  'i',  't',  'P',  'r',  'o',  'c',        // 108C
    'e',  's',  's',  0x00, 'k',  '.',  'd',  'l',  'l',  0x00,       //
};
#define NORET_SIZE 0x28u
#define NORET_IMPORTS 0x1044u

// Branches with somewhere to go that is not a block. Each has two ways out, and neither
// may be tied to whichever block happens to be nearest:
//
//   1000  test ecx, ecx;   je 1012     outside the function, whose extent ends at 1010
//   1004  test edx, edx;   je 100F     inside it, where there is no instruction
//   1008  test r8d, r8d;   je 1000     and nothing decodes at 100D, the other way out
//   100D  06; ret; 06
//   1010  int3; int3
//   1012  ret
static const uint8_t kLeaveCode[] = {
    0x85, 0xc9, 0x74, 0x0e, 0x85, 0xd2, 0x74, 0x07, 0x45, 0x85,
    0xc0, 0x74, 0xf3, 0x06, 0xc3, 0x06, 0xcc, 0xcc, 0xc3,
};
#define LEAVE_SIZE 0x10u

// The same questions on ARM64, whose backend numbers its instructions its own way.
// csinc has the number ud2 has on x86 and is an ordinary instruction:
//
//   1000  cbz   w0, 1008
//   1004  csinc w1, w2, w3, eq     runs into 1008
//   1008  cbz   w1, 1010
//   100C  brk   0xf003             __fastfail: never reaches 1010
//   1010  ret
static const uint8_t kArmCode[] = {
    0x40, 0x00, 0x00, 0x34, 0x41, 0x04, 0x83, 0x1a, 0x41, 0x00,
    0x00, 0x34, 0x60, 0x00, 0x3e, 0xd4, 0xc0, 0x03, 0x5f, 0xd6,
};

// csinc again, in the middle of a body no branch divides, so a reader that takes it for a
// halt loses the rest:
//
//   1000  mov   x0, x1
//   1004  csinc w1, w2, w3, eq
//   1008  add   w0, w1, 1
//   100C  ret
static const uint8_t kArmLineCode[] = {
    0xe0, 0x03, 0x01, 0xaa, 0x41, 0x04, 0x83, 0x1a, 0x20, 0x04, 0x00, 0x11, 0xc0, 0x03, 0x5f, 0xd6,
};

// The brk a compiler puts after a call that never returns:
//
//   1000  cbz   w0, 100C
//   1004  bl    1010
//   1008  brk   0xf000             never reached
//   100C  ret
//   1010  ret                      the callee, outside the function
static const uint8_t kArmCallCode[] = {
    0x60, 0x00, 0x00, 0x34, 0x03, 0x00, 0x00, 0x94, 0x00, 0x00,
    0x3e, 0xd4, 0xc0, 0x03, 0x5f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6,
};
#define ARM_CALL_SIZE 0x10u

// One image to build: what the machine runs, and where its import directory is, if any.
typedef struct {
    uint16_t machine;
    const uint8_t *code;
    size_t n;
    uint32_t imports;
} graph_fix_t;
static const graph_fix_t kFallFix = {0x8664, kFallCode, sizeof(kFallCode), 0};
static const graph_fix_t kSwitchFix = {0x8664, kSwitchCode, sizeof(kSwitchCode), 0};
static const graph_fix_t kNoretFix = {0x8664, kNoretCode, sizeof(kNoretCode), NORET_IMPORTS};
static const graph_fix_t kLeaveFix = {0x8664, kLeaveCode, sizeof(kLeaveCode), 0};
static const graph_fix_t kArmFix = {0xAA64, kArmCode, sizeof(kArmCode), 0};
static const graph_fix_t kArmLineFix = {0xAA64, kArmLineCode, sizeof(kArmLineCode), 0};
static const graph_fix_t kArmCallFix = {0xAA64, kArmCallCode, sizeof(kArmCallCode), 0};

// One executable section holding the code, entered at its first byte, and nothing else.
// img has room for the headers and the code.
static inline void graph_build_pe(uint8_t *img, const graph_fix_t *x) {
    uint8_t *coff = img + 0x44;
    uint8_t *opt = coff + 20;
    uint8_t *sec = opt + OPT_SIZE;
    memset(img, 0, HDRS + x->n);
    put16(img, 0x5A4D);
    put32(img + 0x3C, 0x40);
    put32(img + 0x40, 0x00004550u);
    put16(coff + 0, x->machine);
    put16(coff + 2, 1);
    put16(coff + 16, OPT_SIZE);
    put16(coff + 18, 0x0022);
    put16(opt, 0x20B);
    put32(opt + 16, TEXT_RVA);
    put64(opt + 24, GRAPH_BASE);
    put32(opt + 56, TEXT_RVA * 2);
    put16(opt + 68, 1);
    put32(opt + 108, 16);
    put32(opt + 120, x->imports);
    put32(opt + 124, x->imports ? 40 : 0);
    memcpy(sec, ".text", 5);
    put32(sec + 8, (uint32_t)x->n);
    put32(sec + 12, TEXT_RVA);
    put32(sec + 16, (uint32_t)x->n);
    put32(sec + 20, HDRS);
    put32(sec + 36, 0x60000020u);
    memcpy(img + HDRS, x->code, x->n);
}
