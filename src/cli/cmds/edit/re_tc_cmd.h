// re_tc_cmd.h - the toolchain command, shared by argv and MCP.
// Module: cli (C11).
// Owns: nothing. Declares the table entry.
// Depends: re_table.h. The body is re_tc_cmd.c.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/app/re_table.h"

int re_cmd_toolchain(re_ctx_t *ctx, const char *path, int argc, char **argv);
#ifdef __cplusplus
}
#endif
