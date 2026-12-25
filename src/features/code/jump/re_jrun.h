// re_jrun.h - what the instructions in front of an indirect jump say about its table.
// Module: feature (C11).
// Owns: registers with a known value, the range of the others, reads out of a table.
// Depends: re_code. x86 and x64 only: an instruction of another machine changes nothing.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/meta/re_disasm.h"

// How many reads in front of a dispatch are held against the shape of a table. The
// nearest one is nearly always it, but a compiler can put an unrelated read in between.
#define RE_JRUN_NEAR 4u

typedef struct {
    uint64_t va;    // where the table would start
    uint32_t cases; // how many entries the index can reach, 0 when nothing limits it
    bool guess;     // the base register was not known, so va takes it for the image base
} re_jread_t;

// Zeroed, it knows nothing.
typedef struct {
    uint64_t val[16];
    uint16_t known;    // the registers whose value is val
    uint32_t cap[16];  // one more than the largest value a register can hold, 0 when open
    uint16_t compared; // the registers that hold what was last compared with a number
    uint32_t number;   // that number
    re_jread_t near[RE_JRUN_NEAR]; // the latest first
    unsigned n_near;
    uint64_t index; // the table of bytes that the case number was read from, 0 when none
} re_jrun_t;

// Take in one instruction, in address order.
void re_jrun_step(re_jrun_t *r, const re_code_t *c, const re_insn_t *in);

// Forget what belongs to one path only, and keep the registers with a known value: past a
// jump that is always taken, other code goes on.
void re_jrun_cut(re_jrun_t *r);
#ifdef __cplusplus
}
#endif
