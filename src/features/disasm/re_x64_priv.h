// re_x64_priv.h - internal decoder types for x86-64. Private to src/features/disasm.
// Module: feature (C11).
// Owns: the decode result struct, the opcode classes, and the backend entry points.
// Depends: re_disasm.h. No other feature may include this; it is not a seam.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/meta/re_disasm.h"
#include "utils/text/re_strbuf.h"

// What an opcode does to the instruction stream. The decoder only needs to know
// whether a ModRM follows and how wide the immediate is, so a class is the whole
// of the knowledge needed to walk to the next instruction.
typedef enum {
    XC_BAD = 0,     // not a valid 64-bit opcode, so the walk stops here
    XC_NONE,        // nothing follows
    XC_MODRM,       // ModRM only
    XC_MODRM_IB,    // ModRM then imm8
    XC_MODRM_IW,    // ModRM then imm16
    XC_MODRM_IZ,    // ModRM then imm16 or imm32, picked by the 0x66 prefix
    XC_MODRM_IZB,   // ModRM then imm8, sign extended to the operand size
    XC_REL8,        // rel8
    XC_REL32,       // rel32, which is the only branch width 64-bit mode uses
    XC_IB,          // imm8
    XC_IW,          // imm16
    XC_IZ,          // imm16 or imm32, no ModRM
    XC_IBS,         // imm8 sign extended to 64 bits
    XC_IV,          // imm16, imm32, or imm64, the last only with REX.W
    XC_PTR,         // an absolute address of the address size, no ModRM
    XC_FAR,         // a far pointer: the offset, then a 16 bit selector
    XC_IW_IB,       // imm16 then imm8, which only enter needs
    XC_MODRM_F6,    // ModRM, then imm8 only when reg selects TEST
    XC_MODRM_F7,    // ModRM, then imm16/32 only when reg selects TEST
    XC_3DNOW,       // 0F 0F, ModRM then a trailing imm8 selector
    XC_MODRM_NOMEM, // one ModRM byte and no addressing: 0F 20..23, mov to and
                    // from a control register. Mod is ignored by the encoding, so
                    // reading a displacement there eats the next instruction.
} x64_class_t;

// A decomposed memory operand. Kept on the instruction so text rendering and the
// emitter never have to re-parse the ModRM, and so neither can disagree about it.
#define RE_REG_NONE 0xFFu
#define RE_REG_RIP 0x10u

// A decoded instruction, before it is projected onto the arch neutral re_insn_t.
typedef struct {
    uint16_t id;      // map in the high bits, opcode in the low
    uint8_t map;      // 0 one-byte, 1 for 0F, 2 for 0F38, 3 for 0F3A
    uint8_t opcode;   // the opcode byte itself, before the map is applied
    uint8_t cls;      // x64_class_t
    uint8_t modrm;    // 0 when the instruction has no ModRM
    bool has_modrm;   // separate from modrm, because a ModRM byte can be 0x00
    uint8_t reg;      // the ModRM reg field, extended by REX.R
    uint8_t rm;       // the ModRM rm field, extended by REX.B
    uint8_t mod;      // the ModRM mod field: 3 means register, otherwise memory
    uint8_t base;     // memory base register, or RE_REG_NONE
    uint8_t index;    // memory index register, or RE_REG_NONE
    uint8_t scale;    // index scale: 1, 2, 4 or 8
    bool is_mem;      // the ModRM operand is memory rather than a register
    uint8_t rex;      // REX byte, 0 when absent
    uint8_t pfx;      // the SIMD prefix: 0 none, 1 is 0x66, 2 is 0xF3, 3 is 0xF2
    uint8_t vex_pp;   // the VEX implied prefix, same encoding as pfx
    uint8_t vex_vvvv; // the VEX third register operand, 0 when the encoding is not VEX
    uint8_t size;     // bytes consumed from the span
    uint8_t opsize;   // operand size in bytes: 2, 4 or 8
    uint8_t addrsize; // address size in bytes: 4 or 8
    bool rip_rel;     // mem is known: RIP relative, or an absolute address in 32-bit code
    bool vex;         // encoded with a VEX or EVEX prefix
    bool vex_l;       // the VEX length bit: false is 128 bit, true is 256
    bool vex_w;       // the VEX W bit, which widens the same opcode the way REX.W does
    int64_t imm;      // immediate, or the relative offset for a branch
    int64_t disp;     // RIP relative displacement, signed
    uint64_t target;  // resolved branch or call destination
    uint64_t mem;     // effective address of a RIP relative operand
    bool has_target;
    // Everything below is what the renderer and the form tables need beyond the length.
    uint8_t seg;      // segment override: 0 none, 1 es, 2 cs, 3 ss, 4 ds, 5 fs, 6 gs
    uint8_t rep;      // the last repeat prefix: 0 none, 2 is F3, 3 is F2
    bool lock;        // F0 was present
    bool p66;         // 0x66 was present, whether it narrowed or selected
    bool evex;        // EVEX rather than VEX, when vex is set
    uint8_t ev_aaa;   // EVEX write mask register, 0 is no mask
    bool ev_z;        // EVEX zeroing
    bool ev_b;        // EVEX broadcast, rounding or suppress all exceptions
    uint8_t ev_ll;    // EVEX L'L: 0 is 128, 1 is 256, 2 is 512
    uint8_t vr;       // ModRM.reg as a vector register, 0..31
    uint8_t vm;       // ModRM.rm as a vector register, 0..31, register forms only
    uint8_t vv;       // VEX.vvvv with EVEX.V', 0..31
    uint8_t sib_idx;  // the raw SIB index with REX.X, and EVEX.V' as bit 4 for VSIB
    uint8_t imm_size; // bytes of the first immediate
    uint8_t imm2;     // the second immediate: enter's nesting level, extrq's index
    uint8_t disp_size;
    uint8_t raw_op0; // the first opcode byte after the prefixes: 0F, C4, C5, 62 or the op
    bool m32;        // decoded as 32-bit code
} x64_insn_t;

// The opcode id packs the map so one 16 bit value identifies any encoding.
// How many temporaries and constants one function may mint. The id lives in a
// varnode's 16 bit offset, so this is the bound that field allows, less headroom
// for the flag writer's zero. The decompiler sizes its tables from the IR, so a
// large function is no longer cut off after its first few hundred instructions.
#define RE_UNIQ_MAX 65000

#define X64_MAP_SHIFT 8
#define X64_ID(map, op) ((uint16_t)(((map) << X64_MAP_SHIFT) | (op)))
#define X64_ID_MAP(id) ((uint8_t)((id) >> X64_MAP_SHIFT))
#define X64_ID_OP(id) ((uint8_t)((id) & 0xFFu))

// Decode one instruction from the front of p. Returns false, and writes nothing
// usable, on a bad opcode or a truncated instruction. Never guesses a length.
bool x64_decode(const uint8_t *p, size_t n, uint64_t addr, bool m32, x64_insn_t *out);

// 32-bit mode, in re_x64_mode32.c. The class of an opcode that 64-bit mode lacks or reads
// differently; the displacement and registers of 16-bit addressing; the address of an
// operand that states it whole; and the short forms rewritten as the general ones.
bool x64_m32_class(uint8_t op, uint8_t *cls);
void x64_m32_addr16(const uint8_t *b, size_t *i, x64_insn_t *in);
void x64_m32_absolute(x64_insn_t *in);
void x64_m32_widen(x64_insn_t *in);

// Operand and register helpers, so re_x64_decode.c and re_x64_ops.c agree.
const char *x64_mnem(uint16_t id);
unsigned x64_reg_size(const x64_insn_t *in);
const char *x64_reg_name(unsigned reg, uint8_t opsize);
const char *x64_reg_name_ex(unsigned reg, uint8_t opsize, uint8_t rex);

// The vector register numbering the projection uses, so a renderer can tell a
// vector operand from an integer one without consulting the encoding again. The
// stride is 32 because a ymm register is what a VEX length bit makes of an xmm one,
// and the mmx file sits on top of both because its registers number eight and are
// shared with the stack of an escape that no longer exists.
#define RE_X64_XMM_BASE 128u
#define RE_X64_YMM_BASE 160u
#define RE_X64_MMX_BASE 192u
#define RE_X64_ZMM_BASE 200u
#define RE_X64_K_BASE 232u

// True when the three byte F3 0F 1E FA/FB endbr sequence starts at p. Modern
// x86-64 code opens nearly every function with one, so it must be recognized.
bool x64_is_endbr(const uint8_t *p, size_t n);

// The vtable, wired up in re_x64_ops.c.
extern const struct re_disasm re_disasm_x64;
extern const struct re_disasm re_disasm_x86;

// Text rendering, in fmt/re_x64_fmt.c, which decodes the record's raw bytes again and
// renders from the instruction forms; and the IR lowering, split across three files so
// each stays inside the line caps: re_x64_lower.c keeps the primitives, the mov and test
// forms, the integer arithmetic block and the flow ops; re_x64_lower2.c holds the second
// integer tranche (shifts, rotates, multiply and divide, the stack forms, the extensions,
// the bit tests); re_x64_lower_simd.c holds the vector and scalar float forms. The
// lowering reads the projected record rather than the bytes.
void x64_render(const re_insn_t *in, bool m32, re_strbuf_t *out);
size_t x64_lower(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);

// Lowering primitives, in re_x64_lower.c, shared with the other two files so a
// second tranche does not re-derive how an operand, an address or an immediate
// becomes a varnode. Every one refuses rather than guesses, exactly as the
// originals did.
uint16_t x64_lower_osize(const re_insn_t *in);
re_varnode_t x64_lower_reg(const re_insn_t *in, unsigned r);
re_varnode_t x64_lower_rm(const re_insn_t *in);
re_varnode_t x64_lower_uniq(re_ir_func_t *f, uint16_t size);
bool x64_lower_uniq_ok(const re_ir_func_t *f);
re_ir_op_t x64_lower_mk(re_op_kind_t kind);
bool x64_lower_push(re_ir_func_t *f, re_arena_t *a, re_ir_op_t op);
bool x64_lower_imm(re_ir_func_t *f, re_arena_t *a, int64_t v, re_varnode_t *out);
bool x64_lower_addr(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, re_varnode_t *out);

// The second integer tranche and the vector forms, in their own files, with the
// read, write, nop, trap and widening helpers the three share.
bool x64_lower2(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
bool x64_lower2_map1(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
bool x64_lower3_map0(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
bool x64_lower_simd(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
bool x64_lower_gap(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
// Fences, cpuid, xgetbv, rdtsc, pextrw, streaming stores, int3 and the absolute movs,
// in re_x64_lower_sys.c: what C reaches only through an intrinsic. Tried last.
bool x64_lower_sys(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a);
bool x64_ld_read_rm(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, uint16_t size,
                    re_varnode_t *out);
bool x64_ld_form2(re_ir_func_t *f, re_arena_t *a, re_op_kind_t kind, re_varnode_t dst,
                  re_varnode_t a0, re_varnode_t b0, re_varnode_t *result);
bool x64_ld_store_rm(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, re_varnode_t val);
bool x64_ld_nop(re_ir_func_t *f, re_arena_t *a);
bool x64_ld_int(re_ir_func_t *f, re_arena_t *a, int64_t v);
bool x64_ld_extend(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, bool sgn, uint16_t srcw);

// The flag model, in re_x64_flags.c: a flag varnode, and the two shapes of
// hidden comparison a flag setting operation records for the next branch.
re_varnode_t x64_flag_vn(unsigned flag);
bool x64_flags_pair(re_ir_func_t *f, re_arena_t *a, unsigned kind, re_varnode_t a0,
                    re_varnode_t b0);
bool x64_flags_result(re_ir_func_t *f, re_arena_t *a, unsigned kind, re_varnode_t result);
