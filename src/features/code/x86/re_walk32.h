// re_walk32.h - where functions begin and end in 32-bit x86 code.
// Module: feature (C11).
// Owns: the 32-bit start test, switch tables, pointer seeds, and the gap pass.
// Depends: re_func_priv.h, re_seeds.h. Used for PE images of machine 0x014C only.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/code/re_func_priv.h"

// A 64-bit image states the extent of nearly every function in its unwind table. A 32-bit
// one states nothing, so what the table answers there has to be read from the code here:
// which jump stays inside the function, where a switch goes, and what follows a return.

// True for a 32-bit x86 PE.
bool re_x86_image(const re_code_t *c);

// The bytes every compiler opens a framed function with: push ebp; mov ebp, esp, with or
// without the two byte "mov edi, edi" that makes a function patchable. The patchable form
// starts at the mov, and taking the push as the start put every such function two bytes
// late, where neither a call nor a signature ever finds it.
bool re_x86_start(const re_code_t *c, uint64_t va);

// Walk the cases of "jmp [reg*4 + table]" as blocks of this function, and mark the table so
// that it is not decoded as code when it lies between two functions. False when the
// instruction is not that jump.
bool re_x86_switch(walk_t *w, const re_insn_t *in);

// True when the walk must not fall into next: another function is known to start there, or
// a call is followed by int3, which is what a compiler puts after a call that never returns.
bool re_x86_stops(const walk_t *w, const re_func_t *f, const re_insn_t *in);

// A jump forward either stays inside the function or is a tail call, and which one is only
// known once the rest has been walked: a function is contiguous, so a target inside what
// was walked belongs to it, and one past the start of another function does not. Note one
// with re_x86_later; re_x86_settle pushes the ones that turned out to be blocks and says
// whether there were any.
void re_x86_later(walk_t *w, const re_insn_t *in, uint64_t target);
bool re_x86_settle(walk_t *w, uint64_t hi);

// The addresses an instruction uses as data: at most one displacement and one immediate.
// A code address among them is kept for re_x86_pointers. Returns how many it wrote.
#define RE_X86_REFS 2u
unsigned re_x86_refs(walk_t *w, const re_insn_t *in, uint64_t out[RE_X86_REFS]);

// Queue what direct calls anywhere in the code go to, where the bytes there or before them
// agree that a function starts, and read the relocation table. Before any walk, so that a
// function ending in a call that never returns stops at the next one's start.
void re_x86_calls(walk_t *w);

// The code pointers data and instructions hold, queued in address order and walked. The
// relocation table says which values are addresses; without one, an aligned value that
// points at a function opening is taken for one.
void re_x86_pointers(walk_t *w);

// The bytes no walk reached, each run tried once at its first byte that is not padding.
void re_x86_gaps(walk_t *w);
#ifdef __cplusplus
}
#endif
