// re_ms.h - the cursor shared by the readers of Microsoft decorated names.
// Module: feature (C11, private).
// Owns: the back reference tables, the output budget, and the name and type entry points.
// Depends: re_demangle.h, re_arena, re_str. An encoding outside the subset clears ok.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>

#include "features/lib/re_demangle.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_str.h"

#define RE_MS_BACKREFS 10u
#define RE_MS_ITEMS 32u
#define RE_MS_DEPTH 24u
#define RE_MS_BUDGET 65536u

typedef struct {
    const char *p;
    const char *end;
    re_arena_t *a;
    re_str_t names[RE_MS_BACKREFS];
    re_str_t types[RE_MS_BACKREFS];
    unsigned n_names;
    unsigned n_types;
    unsigned depth;
    size_t left;
    bool ok;
} re_ms_t;

static inline char re_ms_peek(const re_ms_t *m) {
    return m->ok && m->p < m->end ? *m->p : '\0';
}

static inline bool re_ms_eat(re_ms_t *m, const char *code) {
    re_str_t rest = re_strn(m->p, (size_t)(m->end - m->p));
    if (!m->ok || !re_str_starts_cstr(rest, code))
        return false;
    m->p += re_str(code).n;
    return true;
}

static inline re_str_t re_ms_fail(re_ms_t *m) {
    m->ok = false;
    return re_str("");
}

re_str_t re_ms_cat(re_ms_t *m, const re_str_t *parts, size_t n);
re_str_t re_ms_list(re_ms_t *m, const re_str_t *items, size_t n);
re_str_t re_ms_symbol_name(re_ms_t *m);
re_str_t re_ms_type_name(re_ms_t *m);
re_str_t re_ms_type(re_ms_t *m);
re_str_t re_ms_template_args(re_ms_t *m);
re_str_t re_ms_params(re_ms_t *m);
#ifdef __cplusplus
}
#endif
