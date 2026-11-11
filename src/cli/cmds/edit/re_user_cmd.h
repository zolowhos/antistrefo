// re_user_cmd.h - retype, proto, and struct against the .asdb user section.
// Module: cli (C11).
// Owns: the three command entry points. The records live in the sidecar.
// Depends: re_table.h. Does not write code bytes.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/app/re_table.h"

int re_cmd_retype(re_ctx_t *ctx, const char *path, int argc, char **argv);
int re_cmd_proto(re_ctx_t *ctx, const char *path, int argc, char **argv);
int re_cmd_struct(re_ctx_t *ctx, const char *path, int argc, char **argv);

#ifdef __cplusplus
}
#endif
