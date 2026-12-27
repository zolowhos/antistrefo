// re_syms.h - the symbol record stream and the module streams.
// Module: feature (C11).
// Owns: procedures, frame sizes, locals, and register-relative names.
// Depends: re_msf, re_pdb. A record that does not fit is not added.
#pragma once

#include "features/pdb/msf/re_msf.h"
#include "features/pdb/re_pdb.h"

void re_syms_records(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                     re_pdb_t *out);
void re_syms_module(const re_msf_t *m, const re_msf_stream_t *s, uint32_t bytes, re_image_t *im,
                    re_arena_t *a, re_pdb_t *out);
