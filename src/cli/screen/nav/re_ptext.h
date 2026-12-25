// re_ptext.h - finding what can be followed in a line of pseudo-code.
// Module: cli (C11).
// Owns: the words of a line that name something, and the lines a goto can reach.
// Depends: re_rline, re_target. The decompiler's text is read, never changed.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/screen/nav/re_rline.h"
#include "cli/screen/nav/re_target.h"

typedef struct {
    const re_nameidx_t *names;
    const re_analysis_t *an;
    const re_func_t *in;     // the function the text is of
    const char *const *line; // the whole body, for a goto's label
    size_t n;
    uint64_t self; // its own address: the header's own name is not a link
} re_ptext_t;

// One line with a span per word that resolves. Comments and string literals are skipped,
// except for the address a header comment states.
re_rline_t re_ptext_line(re_rb_t *rb, const re_ptext_t *p, size_t i);

// The line that defines a label, or -1.
long re_ptext_label(const char *const *line, size_t n, const char *name, size_t len);
#ifdef __cplusplus
}
#endif
