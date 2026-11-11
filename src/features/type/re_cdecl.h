// re_cdecl.h - a small check that a type string is a C declaration.
// Module: feature (C11).
// Owns: the accept/reject decision for text the user asked to store.
// Depends: re_str. Does not invent a type that is not in the string.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>

#include "utils/text/re_str.h"

// True for a simple declaration: an identifier, "int foo(int a)", or
// "struct S { int x; }". False for empty text and for characters that are
// not part of a declaration.
bool re_cdecl_ok(re_str_t text);

#ifdef __cplusplus
}
#endif
