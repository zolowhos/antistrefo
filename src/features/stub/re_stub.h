// re_stub.h - names for the small functions a compiler or linker writes itself.
// Module: feature (C11).
// Owns: system call wrappers, import and jump thunks, this-adjusting thunks, EH pieces.
// Depends: re_code, re_func, re_eh_piece. Runs after signatures, on what has no name.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "utils/mem/re_arena.h"

// What each of these names says about where it came from, in re_func_t::module.
#define RE_STUB_MODULE_SYSCALL "syscall"
#define RE_STUB_MODULE_THUNK "thunk"
#define RE_STUB_MODULE_EH "eh"

// Name every unnamed function that is one of these, and return how many were. Each name
// follows from the function's own bytes or from a table of the image. A name that takes
// in another function's name uses the one that function has by now, or sub_<address>.
size_t re_stub_name_all(re_code_t *c, re_fscan_t *scan, re_arena_t *a);

// The Linux x86-64 system call with this number, or NULL.
const char *re_syscall_linux64(uint32_t number);
#ifdef __cplusplus
}
#endif
