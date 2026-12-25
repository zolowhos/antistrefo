// re_uses32.h - the general registers a 32-bit x86 instruction reads and writes.
// Module: feature (C11).
// Owns: nothing; one function over one decoded instruction.
// Depends: re_disasm.h.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdint.h>

#include "features/meta/re_disasm.h"

// Bit n is general register n: eax ecx edx ebx esp ebp esi edi. A push is not a read: at the
// top of a function "push ecx" makes room for a local and "push esi" saves a register, and
// neither says that anything was passed there. An operation whose result does not depend on
// its register, such as xor eax, eax, reads nothing.
void re_uses32(const re_insn_t *in, uint32_t *reads, uint32_t *writes);
#ifdef __cplusplus
}
#endif
