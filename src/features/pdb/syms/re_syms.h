// re_syms.h - publics, globals, and module symbol streams.
// Module: feature (C11).
// Owns: procedures, frame sizes, locals, and register-relative names.
// Depends: re_msf, re_pdb. A record that does not fit is not added.
#pragma once

#include "features/pdb/msf/re_msf.h"
#include "features/pdb/re_pdb.h"

void re_syms_publics(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                     re_pdb_t *out);
void re_syms_globals(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                     re_pdb_t *out);
void re_syms_module(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                    re_pdb_t *out);
