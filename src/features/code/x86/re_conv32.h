// re_conv32.h - calling convention of a 32-bit x86 function.
// Module: feature (C11).
// Owns: telling cdecl, stdcall, fastcall and thiscall apart, and counting arguments.
// Depends: re_stack.h, whose record it fills.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>

#include "features/code/re_stack.h"

// 32-bit code has no single convention; each function states its own through three facts.
// Who removes the arguments: "ret 8" takes eight bytes with it, a bare ret leaves them to
// the caller. Whether ecx, or ecx and edx, hold something on entry. And how far above its
// return address the function reads. Arguments are counted in four byte units, so a double
// counts twice, exactly as the number behind the @ of a decorated name does.
void re_conv32_analyze(re_code_t *c, const re_func_t *f, re_stack_t *out);

// True when the code is 32-bit x86, whatever file it came in.
bool re_conv32_applies(const re_code_t *c);
#ifdef __cplusplus
}
#endif
