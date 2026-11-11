// re_goname.h - package, receiver, and the marks a Go name carries.
// Module: feature (C11).
// Owns: the split and the generated, generic, and obfuscated flags.
// Depends: re_str. An obfuscated name is reported as written. It is not guessed.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdint.h>

#include "utils/text/re_str.h"

#define RE_GO_NF_METHOD 1u
#define RE_GO_NF_GENERATED 2u
#define RE_GO_NF_GENERIC 4u
#define RE_GO_NF_OBFUSCATED 8u

typedef struct {
    re_str_t pkg;
    re_str_t recv;
    re_str_t fn;
    uint32_t flags;
} re_go_name_t;

void re_go_name_split(re_str_t name, re_go_name_t *out);
#ifdef __cplusplus
}
#endif
