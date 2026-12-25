// re_flirt_data.h - the signature files under scripts/flirt, as the build embeds them.
// Module: feature (C11).
// Owns: the declarations only. CMakeLists.txt writes the definitions from the .sig files.
// Depends: none. The generated file sits in the build tree and is never edited.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>
#include <stdint.h>

// What one architecture's files hold.
typedef struct {
    uint16_t machine;         // PE machine constant
    const char *const *lines; // one line of a .sig file each
    size_t count;
} re_flirt_set_t;

#define RE_FLIRT_SETS 2u
#define RE_FLIRT_X64 0x8664u
#define RE_FLIRT_X86 0x014Cu

extern const re_flirt_set_t re_flirt_shipped[RE_FLIRT_SETS];
extern const uint32_t re_flirt_shipped_id; // from the files' SHA-256
#ifdef __cplusplus
}
#endif
