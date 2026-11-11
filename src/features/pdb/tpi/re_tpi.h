// re_tpi.h - TPI and IPI type records.
// Module: feature (C11).
// Owns: structs, unions, enums, and the other leaves the stream length covers.
// Depends: re_msf, re_pdb. A record past the claimed byte count is ignored.
#pragma once

#include "features/pdb/msf/re_msf.h"
#include "features/pdb/re_pdb.h"

bool re_tpi_read(const re_msf_t *m, const re_msf_stream_t *s, re_arena_t *a, re_pdb_t *out);
