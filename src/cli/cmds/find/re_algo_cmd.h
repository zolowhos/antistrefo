// re_algo_cmd.h - the algos command.
// Module: cli (C11).
// Owns: nothing. Declares the entry point.
// Depends: re_table for re_ctx_t.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/app/re_table.h"

int re_cmd_algos(re_ctx_t *ctx, const char *path, int argc, char **argv);
#ifdef __cplusplus
}
#endif
