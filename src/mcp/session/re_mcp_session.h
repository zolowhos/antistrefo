// re_mcp_session.h - analyses kept open between MCP calls, and the .asdb behind them.
// Module: mcp (C++17 body, C interface).
// Owns: which files stay analysed, when one is stale, and the background deep pass.
// Depends: re_analyze. A lent analysis is valid until its lease is returned, not after.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>

#include "features/analysis/re_analyze.h"

// One command's hold on one analysis. Zero it before use, and return it when the
// command is done, whether or not anything was borrowed.
typedef struct {
    void *slot;
} re_mcp_lease_t;

// The re_ctx_t lend hook. The analysis of path with every pass run and the reader's
// renames applied, or NULL when it is not a binary this build decodes. It is reused from
// the last call unless the file, its .asdb or its .alt changed since. Other callers for
// the same file wait until the lease comes back; other files are not held up. The first
// use of a file also starts the deep pass that writes "<file>.asdb", which a later call
// then loads. A lease holds one file: asking for a second returns NULL.
re_analysis_t *re_mcp_lend(void *lease, const char *path);
void re_mcp_return(re_mcp_lease_t *lease);

// Start the deep pass for path without analysing it here. Does nothing when a finished
// database exists, when one is already being written, or when RE_MCP_DEEP is 0.
void re_mcp_session_warm(const char *path);

// Forget the analysis of path and give its memory back. A deep pass already running for
// it is left to finish, since what it writes is what makes the next open fast.
void re_mcp_session_drop(const char *path);

// True while a deep pass is running.
bool re_mcp_session_busy(void);

// Cancel the deep pass for good, before the process ends. Waits a moment for it to clear
// up its temp file and no longer, because a server must not outlive its client.
void re_mcp_session_stop(void);

#ifdef __cplusplus
}
#endif
