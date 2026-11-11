// re_alt.h - user function renames persisted in a sidecar .alt mapping file.
// Module: feature (C11).
// Owns: RVA-keyed rename map, load/save of "<binary>.alt", apply onto a scan.
// Depends: re_func, re_arena, re_vec, re_str. Key is function RVA (stable id).
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

#define RE_ALT_NAME_MAX 128u
#define RE_ALT_MAX_ENTS (1u << 20)
#define RE_USER_TEXT_MAX 1024u

// Kind byte stored with each user record. Rename stays 0 so a name lookup by RVA
// still means the display name and nothing else.
#define RE_USER_RENAME 0u
#define RE_USER_LOCAL 1u
#define RE_USER_GLOBAL 2u
#define RE_USER_VARTYPE 3u
#define RE_USER_PROTO 4u
#define RE_USER_STRUCT 5u
#define RE_USER_UNION 6u
#define RE_USER_ENUM 7u
#define RE_USER_COMMENT 8u

// One user record. A rename has kind 0, aux 0 and an empty extra string. Other
// kinds share the RVA and do not replace that rename.
typedef struct {
    uint32_t rva;
    uint32_t aux;
    uint8_t kind;
    re_str_t name;
    re_str_t extra;
} re_alt_ent_t;

// In-memory map for one binary. Sorted by rva, kind, then aux. Empty when no
// sidecar exists yet. Names live in arena.
typedef struct {
    re_vec_t ents; // re_alt_ent_t
    re_arena_t *arena;
} re_alt_t;

void re_alt_init(re_alt_t *m, re_arena_t *a);

// Sidecar path: append ".alt" to the binary path (foo.exe -> foo.exe.alt).
char *re_alt_sidecar(re_arena_t *a, const char *bin_path);

// Load "<bin>.alt" if present. Missing file is success with an empty map.
bool re_alt_load(re_alt_t *m, const char *bin_path);

// Write the map as line-oriented "0xRVA=name" text. Creates or replaces the file.
bool re_alt_save(const re_alt_t *m, const char *bin_path);

// Insert or replace a rename (kind 0, aux 0). Empty name removes that rename
// only. A prototype or a type at the same RVA is left where it is.
bool re_alt_set(re_alt_t *m, uint32_t rva, re_str_t name);

// Insert or replace one (kind, rva, aux) record. name is the text, extra the
// second string locals and types carry. Empty name removes that key only.
bool re_user_set(re_alt_t *m, uint8_t kind, uint32_t rva, uint32_t aux, re_str_t name,
                 re_str_t extra);

// The rename at rva, or NULL. Other kinds are not returned here.
const re_alt_ent_t *re_alt_find(const re_alt_t *m, uint32_t rva);

const re_alt_ent_t *re_user_find(const re_alt_t *m, uint8_t kind, uint32_t rva, uint32_t aux);

// True when this function's cached decompilation should be dropped: it has a
// type, prototype, or struct edit, or its body calls a function that has a
// prototype edit.
bool re_user_text_stale(const re_alt_t *m, const re_xrefset_t *xs, uint64_t base,
                        const re_func_t *f);

// Overwrite each matching function's display name. User renames win over exports
// and signatures. Returns how many functions were renamed.
size_t re_alt_apply(re_fscan_t *scan, const re_alt_t *m);

// Resolve a target token to an RVA: hex/decimal address, or a current function
// name (including the synthetic sub_<va> form). Returns false when nothing matches.
bool re_alt_resolve(const re_fscan_t *scan, const re_pe_t *pe, re_str_t target, uint32_t *rva_out);
#ifdef __cplusplus
}
#endif
