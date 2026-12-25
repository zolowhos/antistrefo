// re_prep.h - the file open, PE parse and code map every code reading command needs.
// Module: cli (C11).
// Owns: the common preamble, so each command starts with one call, not five.
// Depends: re_table for re_ctx_t, re_file, re_pe, re_code, re_disasm, re_format, re_json.
//       them answers with and which therefore have to agree exactly.
// Depends: re_file, re_pe, re_code, re_disasm, re_format, re_json.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "features/analysis/re_analyze.h"
#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/code/re_xref.h"
#include "features/lib/re_flirt.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/json/re_json.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_str.h"
#include "cli/app/re_table.h"

#define RE_SCHEMA "antistrefo/1"

// Open path, parse the PE, and stand up the code map for the arch this build has.
// A failure is reported once through ctx->err, so a command has one error path.
bool re_prepare(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code);

// The same preamble for the commands that never decode an instruction: info, sections,
// imports, exports and strings read the parser's output and raw bytes only. When the
// build has no backend for the image's machine these still succeed, on a context bound
// for address math without a decoder, because "no disassembler for x86" is not an
// answer to a question about the section table.
bool re_prepare_loose(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code);

// The analysis already held for exactly this file, asking the lender for it when there is
// one, or NULL. Borrowed: it is never closed here, and nothing allocated for one command
// may be stored in it.
re_analysis_t *re_prep_session(re_ctx_t *ctx, const char *path);

// re_prepare plus the function table, and the reference index when xs is not NULL. The
// MCP server lends the analysis it keeps, so nothing is scanned again; every other
// caller scans the file here. The copies are the caller's, but the vectors in them may
// be the lender's: read them, and call re_prep_own before changing any.
bool re_prep_scan(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code,
                  re_fscan_t *scan, re_xrefset_t *xs);

// The same, always from the file itself.
bool re_prep_fresh(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code,
                   re_fscan_t *scan, re_xrefset_t *xs);

// Give this command its own function table, edge list and coverage map to change.
bool re_prep_own(re_ctx_t *ctx, re_code_t *code, re_fscan_t *scan);

// The analysis of path: the borrowed session when it is this file, the .asdb when one
// is valid, and a fresh entry tier run otherwise. The caller closes it with
// re_analysis_close when it is not the session. NULL when path is not a binary.
re_analysis_t *re_prep_analysis(re_ctx_t *ctx, const char *path, re_arena_t *own);

// The fields every command's JSON object starts with. The schema, the tool name and
// the arch are what let a caller parse one response without knowing which command
// produced it.
void re_envelope(re_jw_t *w, const char *tool, re_span_t img, const re_pe_t *pe);

// Name every function the image does not name itself, from the image's own function table
// when it has one and then from the built in signatures plus one file when a path is
// given. Every surface that shows a function name goes through here, so the report, the
// graph and the view cannot disagree about what a function is called. Returns how many it
// named. A table that came from the lender is already named, and is only counted.
size_t re_prep_names(re_ctx_t *ctx, const char *path, const char *sigfile, re_code_t *code,
                     re_fscan_t *scan, re_flirt_load_stat_t *stat);

// Accepts a decimal or 0x hex address, as an RVA or already absolute. A value inside
// the image is taken as a virtual address and anything else as an RVA, because
// guessing by magnitude does not work: a driver mapped at 0x10000 has virtual
// addresses around 0x11000, which are just as small as the RVAs.
bool re_parse_addr(re_ctx_t *ctx, re_str_t s, const re_pe_t *pe, uint64_t *out);

// True when s looks like 0x... or bare hex/decimal digits (not a sigfile path).
bool re_str_looks_like_addr(re_str_t s);

// Emit func_va / func_rva / func_size / func_end and unwind=true when set.
void re_emit_func_bounds(re_jw_t *w, const re_func_t *f);

// Walk from fn_va until an instruction covers at. Sets *insn_va; false on fail.
bool re_snap_insn_va(re_code_t *code, uint64_t fn_va, uint64_t at, uint64_t *insn_va);

// Decode and render at va into text/len. False when decode fails.
bool re_render_insn_at(re_ctx_t *ctx, re_code_t *code, uint64_t va, re_str_t *text, uint32_t *len);

// Prefer .pdata RUNTIME_FUNCTION begin when it covers at and recovered size disagrees.
bool re_pick_func_at(re_ctx_t *ctx, const re_fscan_t *scan, const re_pe_t *pe, const char *pos,
                     uint64_t *at_out, const re_func_t **out);
#ifdef __cplusplus
}
#endif
