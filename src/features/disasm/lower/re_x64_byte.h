// re_x64_byte.h - the x86 instructions that work on a single byte.
// Module: feature (C11).
// Owns: which opcodes those are, how wide a memory operand is, and their lowering.
// Depends: re_disasm, re_ir. The operand size prefix says nothing about any of them.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/dec/re_ir.h"
#include "features/meta/re_disasm.h"
#include "utils/mem/re_arena.h"

// Whether the operation, or the source of a widening move, is one byte wide.
bool re_x64_byte_op(const re_insn_t *in);

// How many bytes the memory operand of an instruction covers.
uint8_t re_x64_mem_size(const re_insn_t *in);

// or, xor and and with a register destination, where the bits above the byte are known to
// stay: compilers use the short byte form to change a flag of a wider value. *done is
// false when the plain byte form says as much, and nothing was emitted.
bool x64_byte_logic(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, re_op_kind_t kind,
                    bool *done);

// mul, imul, div and idiv by a byte. All four use the 16 bits of ax and never dx.
bool x64_byte_muldiv(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in);

// Without a REX prefix the byte registers 4 to 7 are ah, ch, dh and bh, the second bytes of
// the first four registers. The IR has no name for those, so the ops an instruction added
// from `first` on are rewritten to read and write them as part of the register.
bool x64_byte_high(re_ir_func_t *f, re_arena_t *a, const re_insn_t *in, size_t first);
#ifdef __cplusplus
}
#endif
