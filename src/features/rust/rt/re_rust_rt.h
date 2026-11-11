// re_rust_rt.h - panic, alloc, Arc, and format_args text for the C-like printer.
// Module: feature (C11).
// Owns: the runtime labels and the signature-file parser. No signature file is generated.
// Depends: re_strbuf, re_fatstr via the .c. show_checks false folds a bounds check.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"
#include "utils/text/re_strbuf.h"

#define RE_RUST_RT_NONE 0u
#define RE_RUST_RT_PANIC 1u
#define RE_RUST_RT_BOUNDS 2u
#define RE_RUST_RT_UNWRAP 3u
#define RE_RUST_RT_EXPECT 4u
#define RE_RUST_RT_OOM 5u
#define RE_RUST_RT_ALLOC 6u
#define RE_RUST_RT_DEALLOC 7u
#define RE_RUST_RT_REALLOC 8u
#define RE_RUST_RT_ARC 9u
#define RE_RUST_RT_RC 10u
#define RE_RUST_RT_DROP 11u
#define RE_RUST_RT_CHECK 12u
#define RE_RUST_RT_FMT 13u

typedef struct {
    re_str_t name;
    re_str_t proto;
} re_rust_sig_t;

bool re_rust_rt_kind(re_str_t name, uint8_t *kind);
bool re_rust_rt_noreturn(uint8_t kind);

// Folded checks return true and write nothing when show_checks is false.
bool re_rust_rt_text(uint8_t kind, re_str_t msg, re_str_t file, uint32_t line, uint32_t col,
                     bool show_checks, re_strbuf_t *out);

// Every piece must be a fat string inside the image. One failure drops the whole comment.
bool re_rust_fmt_args(re_span_t img, uint64_t base, uint64_t pieces, uint64_t n, re_arena_t *a,
                      re_strbuf_t *out);

// One bad line fails the parse and leaves out empty. scripts/gen_rust_sigs.py writes the file.
bool re_rust_sig_parse(re_span_t text, re_arena_t *a, re_vec_t *out);
bool re_rust_sig_find(const re_vec_t *v, re_str_t name, re_rust_sig_t *out);
#ifdef __cplusplus
}
#endif
