// re_rline.h - one line of a pane: its text, its colours and what it links to.
// Module: cli (C11).
// Owns: the line and span records, and the builder every page fills them with.
// Depends: re_arena, re_strbuf. Text is ASCII, so a byte is a column.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/text/re_str.h"
#include "utils/text/re_strbuf.h"

// What following a span does.
typedef enum {
    RE_LK_NONE = 0, // colour only, not clickable
    RE_LK_ADDR,     // go to the address, wherever it is
    RE_LK_XREFS,    // list what refers to the address
    RE_LK_LINE,     // move to line va of the same page, for a goto in the pseudo-code
} re_lk_t;

typedef struct {
    uint64_t va;
    uint16_t col;
    uint16_t n;
    uint8_t style; // re_style_t
    uint8_t kind;  // re_lk_t
} re_lspan_t;

typedef struct {
    const char *text; // terminated
    size_t n;
    const re_lspan_t *span; // ascending by column, never overlapping
    size_t n_span;
    uint64_t va;   // the address this line is about, 0 when it has none
    uint8_t style; // for text no span covers
} re_rline_t;

#define RE_RLINE_SPANS 48u
// Past this a line is cut. No pane is wider, and a hostile symbol name can be megabytes.
#define RE_RLINE_COLS 512u

typedef struct {
    re_arena_t *a;
    re_strbuf_t b;
    re_lspan_t span[RE_RLINE_SPANS];
    size_t n_span;
} re_rb_t;

void re_rb_init(re_rb_t *r, re_arena_t *a);

// Append text. Bytes that are not printable ASCII become '?', because one stray control
// byte in a symbol name would move the whole pane.
void re_rb_put(re_rb_t *r, const char *s, size_t n);
void re_rb_puts(re_rb_t *r, const char *s);
void re_rb_putf(re_rb_t *r, const char *fmt, ...);

// Make what was appended since column `at` a span. For text put together from pieces.
void re_rb_mark(re_rb_t *r, size_t at, uint8_t style, uint8_t kind, uint64_t va);

// Append text as a span. Drops the span, never the text, when the line has no room.
void re_rb_span(re_rb_t *r, const char *s, size_t n, uint8_t style, uint8_t kind, uint64_t va);

// Close the line and start the next. The result lives in the builder's arena.
re_rline_t re_rb_end(re_rb_t *r, uint8_t style, uint64_t va);

// How many of a line's spans can be followed, and the i-th of them or NULL.
size_t re_rline_links(const re_rline_t *l);
const re_lspan_t *re_rline_link(const re_rline_t *l, size_t i);
#ifdef __cplusplus
}
#endif
