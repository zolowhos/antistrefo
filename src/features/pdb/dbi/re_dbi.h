// re_dbi.h - DBI modules and section contributions.
// Module: feature (C11).
// Owns: the module list and the section map the DBI stream actually contains.
// Depends: re_msf, re_pdb. A short substream stops the walk.
#pragma once

#include "features/pdb/msf/re_msf.h"
#include "features/pdb/re_pdb.h"

bool re_dbi_read(const re_msf_t *m, const re_msf_stream_t *s, re_arena_t *a, re_pdb_t *out);
