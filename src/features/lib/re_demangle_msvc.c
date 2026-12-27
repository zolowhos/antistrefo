// re_demangle_msvc.c - Microsoft decorated functions, as a name or a whole signature.
// Module: feature (C11).
// Owns: the function class, the calling convention, and the end of the symbol.
// Depends: re_demangle.h, msvc/re_ms.h. Refuses anything it cannot read to the last byte.
#include "features/lib/re_demangle.h"

#include "features/lib/msvc/re_ms.h"

typedef enum { FN_NONE = 0, FN_FREE, FN_MEMBER } fn_class_t;

static fn_class_t function_class(char c) {
    static const char kFree[] = "CDKLSTYZ";
    static const char kMember[] = "ABEFIJMNQRUV";
    if (c && re_str_find(re_str(kFree), re_strn(&c, 1), 0) >= 0)
        return FN_FREE;
    if (c && re_str_find(re_str(kMember), re_strn(&c, 1), 0) >= 0)
        return FN_MEMBER;
    return FN_NONE;
}

static bool open_symbol(re_ms_t *m, re_arena_t *a, const char *sym, size_t n, re_str_t *name) {
    re_ms_t init = {0};
    if (!sym || n > RE_DEMANGLE_MAX)
        return false;
    init.p = sym;
    init.end = sym + n;
    init.a = a;
    init.left = RE_MS_BUDGET;
    init.ok = true;
    *m = init;
    if (n > 1u && sym[0] == '@' && sym[1] == '?')
        m->p++;
    *name = re_ms_symbol_name(m);
    return m->ok && function_class(re_ms_peek(m)) != FN_NONE;
}

static const char *member_cv(re_ms_t *m) {
    while (re_ms_eat(m, "E") || re_ms_eat(m, "F") || re_ms_eat(m, "G") || re_ms_eat(m, "H") ||
           re_ms_eat(m, "I")) {
    }
    if (re_ms_eat(m, "A"))
        return "";
    if (re_ms_eat(m, "B"))
        return " const";
    if (re_ms_eat(m, "C"))
        return " volatile";
    if (re_ms_eat(m, "D"))
        return " const volatile";
    m->ok = false;
    return "";
}

static const char *convention(re_ms_t *m) {
    if (re_ms_eat(m, "A") || re_ms_eat(m, "E"))
        return "";
    if (re_ms_eat(m, "G"))
        return " __stdcall";
    if (re_ms_eat(m, "I"))
        return " __fastcall";
    if (re_ms_eat(m, "Q"))
        return " __vectorcall";
    m->ok = false;
    return "";
}

bool re_demangle_msvc(re_arena_t *a, const char *sym, size_t n, re_str_t *out) {
    re_ms_t m;
    re_str_t parts[6];
    re_str_t text;
    fn_class_t kind;
    if (!open_symbol(&m, a, sym, n, &parts[0]))
        return false;
    kind = function_class(re_ms_peek(&m));
    m.p++;
    parts[1] = re_str("(");
    parts[3] = re_str(")");
    parts[4] = re_str(kind == FN_MEMBER ? member_cv(&m) : "");
    parts[5] = re_str(convention(&m));
    if (!re_ms_eat(&m, "@"))
        (void)re_ms_type(&m);
    parts[2] = re_ms_params(&m);
    if (!re_ms_eat(&m, "Z") && !re_ms_eat(&m, "_E"))
        return false;
    text = re_ms_cat(&m, parts, 6);
    if (!m.ok || m.p != m.end)
        return false;
    *out = text;
    return true;
}

bool re_demangle_msvc_name(re_arena_t *a, const char *sym, size_t n, re_str_t *out) {
    re_ms_t m;
    re_str_t name;
    re_str_t whole = re_strn(sym, n);
    if (!open_symbol(&m, a, sym, n, &name) ||
        (!re_str_ends_cstr(whole, "Z") && !re_str_ends_cstr(whole, "_E")))
        return false;
    *out = name;
    return true;
}
