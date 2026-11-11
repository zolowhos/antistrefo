// re_gopat.c - match a runtime call and print the C-like form.
// Module: feature (C11).
// Owns: the name table, the emitter, and the line polish used by decompile.
// Depends: re_gopat.h. morestack is omitted. A check is omitted unless asked for.
#include "features/golang/abi/re_gopat.h"

static bool starts(re_str_t n, const char *p) {
    return re_str_starts_cstr(n, p);
}

uint8_t re_go_pat_of(re_str_t name) {
    if (starts(name, "runtime.morestack"))
        return RE_GO_PAT_MORESTACK;
    if (starts(name, "runtime.gcWriteBarrier"))
        return RE_GO_PAT_BARRIER;
    if (starts(name, "runtime.duffzero"))
        return RE_GO_PAT_DUFFZERO;
    if (starts(name, "runtime.duffcopy"))
        return RE_GO_PAT_DUFFCOPY;
    if (starts(name, "runtime.panicIndex") || starts(name, "runtime.goPanicIndex") ||
        starts(name, "runtime.panicSlice") || starts(name, "runtime.panicdivide"))
        return RE_GO_PAT_CHECK;
    if (starts(name, "runtime.newobject"))
        return RE_GO_PAT_NEW;
    if (starts(name, "runtime.makeslice"))
        return RE_GO_PAT_MAKESLICE;
    if (starts(name, "runtime.growslice"))
        return RE_GO_PAT_GROWSLICE;
    if (starts(name, "runtime.convT"))
        return RE_GO_PAT_CONV;
    if (starts(name, "runtime.assertE2I"))
        return RE_GO_PAT_ASSERT;
    if (starts(name, "runtime.mapaccess"))
        return RE_GO_PAT_MAP;
    if (starts(name, "runtime.chansend1"))
        return RE_GO_PAT_CHANSEND;
    if (starts(name, "runtime.chanrecv1"))
        return RE_GO_PAT_CHANRECV;
    if (starts(name, "runtime.selectgo"))
        return RE_GO_PAT_SELECT;
    if (starts(name, "runtime.newproc"))
        return RE_GO_PAT_GO;
    if (starts(name, "runtime.deferproc"))
        return RE_GO_PAT_DEFER;
    return RE_GO_PAT_NONE;
}

static bool put_type(re_strbuf_t *out, re_str_t type) {
    if (type.n == 0)
        return re_strbuf_putc(out, 'T');
    return re_strbuf_put_re_str(out, type);
}

bool re_go_emit(uint8_t pat, re_str_t callee, re_str_t type, bool show_checks, re_strbuf_t *out,
                uint8_t *tag) {
    if (tag)
        *tag = 0;
    if (!out)
        return false;
    if (pat == RE_GO_PAT_MORESTACK || (pat == RE_GO_PAT_CHECK && !show_checks))
        return true;
    if (pat == RE_GO_PAT_CHECK)
        return re_strbuf_puts(out, "check()\n");
    if (pat == RE_GO_PAT_BARRIER)
        return re_strbuf_puts(out, "*p = v\n");
    if (pat == RE_GO_PAT_DUFFZERO)
        return re_strbuf_puts(out, "memset(p, 0, n)\n");
    if (pat == RE_GO_PAT_DUFFCOPY)
        return re_strbuf_puts(out, "memcpy(d, s, n)\n");
    if (pat == RE_GO_PAT_NEW) {
        if (!re_strbuf_puts(out, "new(") || !put_type(out, type))
            return false;
        return re_strbuf_puts(out, ")\n");
    }
    if (pat == RE_GO_PAT_MAKESLICE || pat == RE_GO_PAT_GROWSLICE) {
        if (!re_strbuf_puts(out, pat == RE_GO_PAT_MAKESLICE ? "make_slice(" : "grow_slice("))
            return false;
        if (!put_type(out, type))
            return false;
        return re_strbuf_puts(out, ")\n");
    }
    if (pat == RE_GO_PAT_CONV)
        return re_strbuf_puts(out, "conv(T, v)\n");
    if (pat == RE_GO_PAT_ASSERT)
        return re_strbuf_puts(out, "assert(T, e)\n");
    if (pat == RE_GO_PAT_MAP)
        return re_strbuf_puts(out, "map_access(T, m, k)\n");
    if (pat == RE_GO_PAT_CHANSEND)
        return re_strbuf_puts(out, "chan_send(ch, v)\n");
    if (pat == RE_GO_PAT_CHANRECV)
        return re_strbuf_puts(out, "chan_recv(ch)\n");
    if (pat == RE_GO_PAT_SELECT)
        return re_strbuf_puts(out, "selectgo()\n");
    if (pat == RE_GO_PAT_DEFER)
        return re_strbuf_puts(out, "defer(f)\n");
    if (pat == RE_GO_PAT_CLOSURE)
        return re_strbuf_puts(out, "ctx = rdx\n");
    if (pat == RE_GO_PAT_GO) {
        if (tag)
            *tag = RE_GO_TAG_GO;
        if (!re_strbuf_puts(out, "go "))
            return false;
        if (callee.n == 0)
            return re_strbuf_puts(out, "f()\n");
        if (!re_strbuf_put_re_str(out, callee))
            return false;
        return re_strbuf_puts(out, "()\n");
    }
    (void)callee;
    return false;
}

bool re_go_emit_multi(re_str_t callee, re_str_t args, uint32_t nret, re_strbuf_t *out,
                      uint8_t *tag) {
    uint32_t i;
    if (!out || nret < 2u)
        return false;
    if (tag)
        *tag = RE_GO_TAG_RET_MULTI;
    for (i = 0; i < nret; i++) {
        if (i && !re_strbuf_puts(out, ", "))
            return false;
        if (!re_strbuf_putc(out, 'r') || !re_strbuf_putc(out, (char)('0' + (i < 10u ? i : 0))))
            return false;
    }
    if (!re_strbuf_puts(out, " = "))
        return false;
    if (callee.n == 0) {
        if (!re_strbuf_putc(out, 'f'))
            return false;
    } else if (!re_strbuf_put_re_str(out, callee))
        return false;
    if (!re_strbuf_putc(out, '('))
        return false;
    if (args.n && !re_strbuf_put_re_str(out, args))
        return false;
    return re_strbuf_puts(out, ")\n");
}

static bool polish_line(re_str_t line, bool show_checks, re_strbuf_t *out) {
    uint8_t pat = RE_GO_PAT_NONE;
    long at = re_str_find_cstr(line, "runtime.", 0);
    if (at >= 0) {
        size_t i = (size_t)at;
        while (i < line.n && line.p[i] != '(' && line.p[i] != ' ' && line.p[i] != ';')
            i++;
        pat = re_go_pat_of(re_strn(line.p + (size_t)at, i - (size_t)at));
    }
    if (pat == RE_GO_PAT_MORESTACK || (pat == RE_GO_PAT_CHECK && !show_checks))
        return true;
    if (pat == RE_GO_PAT_GO) {
        long lp = re_str_find_cstr(line, "(", (size_t)(at < 0 ? 0 : at));
        long rp = lp >= 0 ? re_str_find_cstr(line, ")", (size_t)lp) : -1;
        if (lp >= 0 && rp > lp) {
            re_str_t arg = re_strn(line.p + lp + 1, (size_t)(rp - lp - 1));
            return re_go_emit(RE_GO_PAT_GO, arg, re_str(""), show_checks, out, NULL);
        }
    }
    if (pat == RE_GO_PAT_DUFFZERO || pat == RE_GO_PAT_DUFFCOPY || pat == RE_GO_PAT_BARRIER ||
        pat == RE_GO_PAT_CHECK)
        return re_go_emit(pat, re_str(""), re_str(""), show_checks, out, NULL);
    return re_strbuf_put_re_str(out, line);
}

bool re_go_polish(re_str_t in, bool show_checks, re_strbuf_t *out) {
    size_t i = 0;
    if (!out)
        return false;
    while (i < in.n) {
        size_t line = i;
        while (i < in.n && in.p[i] != '\n')
            i++;
        if (!polish_line(re_strn(in.p + line, i - line), show_checks, out))
            return false;
        if (i < in.n && in.p[i] == '\n') {
            if (!re_strbuf_putc(out, '\n'))
                return false;
            i++;
        }
    }
    return true;
}
