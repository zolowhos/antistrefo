// re_x64_lower_sys.c - instructions C reaches only through intrinsics, and absolute movs.
// Module: feature (C11).
// Owns: fences, cpuid, xgetbv, rdtsc, pextrw, streaming stores, int3, and A0..A3 movs.
// Depends: re_x64_priv.h. Called only after every other lowerer returned false.
#include "features/disasm/re_x64_priv.h"

#include <stdbool.h>
#include <stdint.h>

#include "features/dec/re_ir.h"
#include "features/meta/re_disasm.h"

static const re_varnode_t kNone = {0};

static bool intrin(re_ir_func_t *f, re_arena_t *a, re_intrin_t k, re_varnode_t out,
                   re_varnode_t in0, re_varnode_t in1) {
    re_ir_op_t o = x64_lower_mk(RE_OP_INTRIN);
    o.const_val = k;
    o.out = out;
    o.in[0] = in0;
    o.in[1] = in1;
    return x64_lower_push(f, a, o);
}

// 0F AE with a register ModRM and no prefix: /5 lfence, /6 mfence, /7 sfence. The
// memory forms of 0F AE (fxsave, ldmxcsr, clflush and the rest) are not fences.
static bool lower_fence(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in) {
    static const re_intrin_t kFence[3] = {RE_INTRIN_LFENCE, RE_INTRIN_MFENCE, RE_INTRIN_SFENCE};
    unsigned sel = in->ops[2] & 7u;
    if (in->is_mem || in->pfx != 0 || sel < 5u)
        return false;
    return intrin(f, a, kFence[sel - 5u], kNone, kNone, kNone);
}

// cpuid reads the leaf in eax and the subleaf in ecx and writes all four of eax, ebx,
// ecx and edx. One statement fills cpu_info, and each register is then its own read of
// a slot, so each is used, or dropped, on its own. Leaving it unlowered left ecx holding
// the subleaf, and a bit test of the result folded against that constant.
static bool lower_cpuid(re_ir_func_t *f, re_arena_t *a) {
    static const uint16_t kSlotReg[4] = {0, 3, 1, 2}; // eax, ebx, ecx, edx
    re_ir_op_t o;
    if (!intrin(f, a, RE_INTRIN_CPUID, kNone, re_ir_vn(RE_SPACE_REG, 4, 0),
                re_ir_vn(RE_SPACE_REG, 4, 1)))
        return false;
    for (unsigned i = 0; i < 4u; i++) {
        o = x64_lower_mk(RE_OP_INTRIN);
        o.const_val = RE_INTRIN_CPUINFO;
        o.extra = i;
        o.out = re_ir_vn(RE_SPACE_REG, 4, kSlotReg[i]);
        if (!x64_lower_push(f, a, o))
            return false;
    }
    return true;
}

// xgetbv and rdtsc return one 64 bit value split across edx:eax. It is read once into a
// temporary, and the halves are a narrowing and a shift of it, so the shl and or that
// usually follow put it back together as plain arithmetic.
static bool lower_edx_eax(re_ir_func_t *f, re_arena_t *a, re_intrin_t k, re_varnode_t arg) {
    re_varnode_t t = x64_lower_uniq(f, 8), hi = x64_lower_uniq(f, 8), n32;
    re_ir_op_t o = x64_lower_mk(RE_OP_CAST);
    if (!intrin(f, a, k, t, arg, kNone))
        return false;
    o.out = re_ir_vn(RE_SPACE_REG, 4, 0);
    o.in[0] = t;
    o.const_val = 8;
    if (!x64_lower_push(f, a, o) || !x64_lower_imm(f, a, 32, &n32))
        return false;
    o = x64_lower_mk(RE_OP_INTSHR);
    o.out = hi;
    o.in[0] = t;
    o.in[1] = n32;
    if (!x64_lower_push(f, a, o))
        return false;
    o = x64_lower_mk(RE_OP_CAST);
    o.out = re_ir_vn(RE_SPACE_REG, 4, 2);
    o.in[0] = hi;
    o.const_val = 8;
    return x64_lower_push(f, a, o);
}

// pextrw r32, xmm, imm8 (66 0F C5, and its VEX form). The opcode sits in the vector
// block, so the projection numbered the general purpose destination as a vector
// register; the offset from the xmm base is the register it names. The MMX form (no
// prefix) is left alone, its source would print with the wrong register file.
static bool lower_pextrw(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in) {
    unsigned gp = (unsigned)in->reg - RE_X64_XMM_BASE;
    re_varnode_t idx;
    if (in->is_mem || in->pfx != 1 || in->vex_l || in->reg < RE_X64_XMM_BASE || gp >= 16u)
        return false;
    if (!x64_lower_imm(f, a, in->imm & 7, &idx))
        return false;
    return intrin(f, a, RE_INTRIN_PEXTRW, re_ir_vn(RE_SPACE_REG, 4, (uint16_t)gp),
                  re_ir_vn(RE_SPACE_REG, 16, in->rm), idx);
}

// The non-temporal stores: movnti (0F C3) from a general register, movntps and movntpd
// (0F 2B) and movntdq (66 0F E7) from a vector one. A store like any other, marked.
static bool lower_stream(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, uint16_t w) {
    re_varnode_t addr;
    re_ir_op_t o = x64_lower_mk(RE_OP_STORE);
    if (!in->is_mem || !x64_lower_addr(f, a, in, &addr))
        return false;
    o.extra = RE_STORE_STREAM;
    o.in[0] = re_ir_vn(RE_SPACE_HEAP, w, 0);
    o.in[1] = re_ir_vn(RE_SPACE_REG, w, in->reg);
    o.in[2] = addr;
    return x64_lower_push(f, a, o);
}

// mov between the accumulator and an absolute address the encoding carries whole (A0
// to A3), eight bytes of it unless 0x67 cuts it to four. Kernel code reads the clock
// fields of KUSER_SHARED_DATA this way. The address goes through the same path as a
// ModRM operand with no base and no index, so a gs or fs prefix lowers the way it does
// everywhere else.
static bool lower_moffs(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    uint16_t w = (op & 1u) ? (uint16_t)in->opsize : 1u;
    re_insn_t m = *in;
    re_varnode_t addr;
    re_ir_op_t o = x64_lower_mk(op <= 0xA1u ? RE_OP_LOAD : RE_OP_STORE);
    m.is_mem = true;
    m.rip_rel = false;
    m.base = RE_REG_NONE;
    m.index = RE_REG_NONE;
    m.disp = in->addrsize == 4u ? (int64_t)(uint32_t)in->imm : in->imm;
    if (!x64_lower_addr(f, a, &m, &addr))
        return false;
    if (op <= 0xA1u) {
        o.out = re_ir_vn(RE_SPACE_REG, w, 0);
        o.in[0] = addr;
    } else {
        o.in[0] = re_ir_vn(RE_SPACE_HEAP, w, 0);
        o.in[1] = re_ir_vn(RE_SPACE_REG, w, 0);
        o.in[2] = addr;
    }
    return x64_lower_push(f, a, o);
}

static bool lower_map1(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a, unsigned op) {
    if (op == 0xAEu && in->mod == 3)
        return lower_fence(f, a, in);
    if (op == 0xA2u)
        return lower_cpuid(f, a);
    if (op == 0x01u && in->has_modrm && in->modrm == 0xD0u)
        return lower_edx_eax(f, a, RE_INTRIN_XGETBV, re_ir_vn(RE_SPACE_REG, 4, 1));
    if (op == 0x31u)
        return lower_edx_eax(f, a, RE_INTRIN_RDTSC, kNone);
    if (op == 0xC5u)
        return lower_pextrw(f, a, in);
    if (op == 0xC3u && in->pfx == 0)
        return lower_stream(f, a, in, (uint16_t)in->opsize);
    if ((op == 0x2Bu && in->pfx <= 1) || (op == 0xE7u && in->pfx == 1))
        return lower_stream(f, a, in, in->vex_l ? 32u : 16u);
    return false;
}

bool x64_lower_sys(const re_insn_t *in, re_ir_func_t *f, re_arena_t *a) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned map = RE_INSN_MAP(in);
    if (!x64_lower_uniq_ok(f))
        return false;
    if (map == 1)
        return lower_map1(in, f, a, op);
    if (map != 0)
        return false;
    if (op == 0xCCu)
        return x64_ld_int(f, a, 3);
    if (op >= 0xA0u && op <= 0xA3u)
        return lower_moffs(f, a, in);
    return false;
}
