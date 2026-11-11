// re_gopat.h - runtime calls rewritten into the C-like text.
// Module: feature (C11).
// Owns: the helper table, hidden checks, and the multi-result line.
// Depends: re_str, re_strbuf. show_checks false leaves a check out of the text.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "utils/text/re_str.h"
#include "utils/text/re_strbuf.h"

#define RE_GO_PAT_NONE 0u
#define RE_GO_PAT_MORESTACK 1u
#define RE_GO_PAT_BARRIER 2u
#define RE_GO_PAT_DUFFZERO 3u
#define RE_GO_PAT_DUFFCOPY 4u
#define RE_GO_PAT_CHECK 5u
#define RE_GO_PAT_NEW 6u
#define RE_GO_PAT_MAKESLICE 7u
#define RE_GO_PAT_GROWSLICE 8u
#define RE_GO_PAT_CONV 9u
#define RE_GO_PAT_ASSERT 10u
#define RE_GO_PAT_MAP 11u
#define RE_GO_PAT_CHANSEND 12u
#define RE_GO_PAT_CHANRECV 13u
#define RE_GO_PAT_SELECT 14u
#define RE_GO_PAT_GO 15u
#define RE_GO_PAT_DEFER 16u
#define RE_GO_PAT_CLOSURE 17u

// Tags the wire lowers onto. They match re_hl.h: RET_MULTI, SET_MULTI, GO.
#define RE_GO_TAG_RET_MULTI 1u
#define RE_GO_TAG_SET_MULTI 2u
#define RE_GO_TAG_GO 3u

uint8_t re_go_pat_of(re_str_t name);

// Writes the C-like line. A hidden pattern writes nothing and returns true.
// tag receives the AST tag, or 0 when the line is ordinary C.
bool re_go_emit(uint8_t pat, re_str_t callee, re_str_t type, bool show_checks, re_strbuf_t *out,
                uint8_t *tag);

bool re_go_emit_multi(re_str_t callee, re_str_t args, uint32_t nret, re_strbuf_t *out,
                      uint8_t *tag);

bool re_go_polish(re_str_t in, bool show_checks, re_strbuf_t *out);
#ifdef __cplusplus
}
#endif
