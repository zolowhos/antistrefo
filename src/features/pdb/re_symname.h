// re_symname.h - names from the symbols inside a PE and from its matching PDB.
// Module: feature (C11).
// Owns: nothing; it fills in the names of functions the scan already found.
// Depends: re_func, re_pdb, re_coff, re_demangle. A PDB whose identity differs names nothing.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stddef.h>

#include "features/code/re_func.h"
#include "features/image/re_image.h"
#include "features/pdb/re_pdb.h"

#define RE_SYMNAME_MODULE_PDB "pdb"

size_t re_symname_image(const re_image_t *im, re_fscan_t *scan, re_arena_t *a);

size_t re_symname_pdb(const re_pdb_t *pdb, re_fscan_t *scan, re_arena_t *a);

size_t re_symname_apply(const re_image_t *im, const char *path, re_fscan_t *scan, re_arena_t *a);
#ifdef __cplusplus
}
#endif
