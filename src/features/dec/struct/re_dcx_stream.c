// re_dcx_stream.c - collapses inlined glibc putc/getc unlocked diamonds.
// Module: feature (C11).
// Owns: the FILE* +0x28/+0x30 write and +0x08/+0x10 read patterns into one call.
// Depends: re_dcx.h, re_xref. The import name must be __overflow or __uflow; anything
//           else is left as the loads, compare and call the machine has.
#include "features/dec/core/re_dcx.h"

#include "utils/text/re_str.h"

static bool stmt_has(const dx_block_t *p, const char *needle) {
    re_str_t n = re_str(needle);
    for (size_t i = 0; i < RE_VEC_LEN(&p->stmts); i++) {
        const char *s = RE_VEC_PTR(&p->stmts, dx_stmt_t, i)->s;
        if (s && re_str_find(re_str(s), n, 0) >= 0)
            return true;
    }
    return false;
}

static bool insn_named(const dx_fn_t *x, const re_insn_t *in, const char *want) {
    const re_xref_t *xr;
    if (!in->is_call)
        return false;
    xr = x->d->xrefs ? re_xref_from_at(x->d->xrefs, in->addr, 0) : NULL;
    if (xr && xr->name.n && re_str_eq_cstr(xr->name, want))
        return true;
    if (in->has_target && x->d->scan) {
        long i = re_func_index_of(x->d->scan, in->target);
        const re_func_t *g = i >= 0 ? re_func_at(x->d->scan, (size_t)i) : NULL;
        if (g && g->name.n && re_str_eq_cstr(g->name, want))
            return true;
    }
    return false;
}

static bool call_named(const dx_fn_t *x, uint32_t b, const char *want) {
    const dx_block_t *p = &x->b[b];
    for (uint32_t i = p->i0; i < p->i1; i++)
        if (insn_named(x, RE_VEC_PTR(&x->insns, re_insn_t, i), want))
            return true;
    return stmt_has(p, want);
}

static bool blk_disp(const dx_fn_t *x, uint32_t b, int64_t d) {
    const dx_block_t *p = &x->b[b];
    for (uint32_t i = p->i0; i < p->i1; i++) {
        const re_insn_t *in = RE_VEC_PTR(&x->insns, re_insn_t, i);
        if (in->is_mem && in->disp == d)
            return true;
    }
    return false;
}

static bool cond_pair(dx_fn_t *x, uint32_t b, int64_t a, int64_t c) {
    const dx_block_t *p = &x->b[b];
    const char *t;
    if (blk_disp(x, b, a) && blk_disp(x, b, c))
        return true;
    if (p->term != DX_T_COND)
        return false;
    t = dx_cond_text(x, &p->cond, false);
    if (!t)
        return false;
    if (a == 0x28)
        return re_str_find(re_str(t), re_str("0x28"), 0) >= 0 &&
               re_str_find(re_str(t), re_str("0x30"), 0) >= 0;
    return (re_str_find(re_str(t), re_str("0x8"), 0) >= 0 ||
            re_str_find(re_str(t), re_str("0x08"), 0) >= 0) &&
           re_str_find(re_str(t), re_str("0x10"), 0) >= 0;
}

static void clear_arm(dx_fn_t *x, uint32_t b, uint32_t join) {
    dx_block_t *p = &x->b[b];
    p->stmts.len = 0;
    p->dead = true;
    p->term = DX_T_FALL;
    p->succ[0] = join;
    p->succ[1] = DX_NONE;
}

static void kill_arm(dx_fn_t *x, uint32_t b) {
    dx_block_t *p = &x->b[b];
    p->stmts.len = 0;
    p->dead = true;
    p->term = DX_T_FALL;
    p->succ[0] = p->succ[1] = DX_NONE;
}

static void fold_to(dx_fn_t *x, uint32_t cond, uint32_t ok, uint32_t bad, uint32_t join,
                    const char *call) {
    dx_block_t *c = &x->b[cond];
    dx_stmt_t st = {call, c->va};
    c->stmts.len = 0;
    RE_VEC_PUSH(&c->stmts, x->a, st);
    if (join == DX_NONE || join == ok || join == bad || join >= x->nreal) {
        c->term = DX_T_RET;
        c->succ[0] = c->succ[1] = DX_NONE;
        kill_arm(x, ok);
        kill_arm(x, bad);
    } else {
        c->term = DX_T_FALL;
        c->succ[0] = join;
        c->succ[1] = DX_NONE;
        clear_arm(x, ok, join);
        clear_arm(x, bad, join);
    }
    dx_link(x);
}

static bool pick_arms(const dx_fn_t *x, uint32_t T, uint32_t F, const char *name, uint32_t *ok,
                      uint32_t *bad) {
    if (call_named(x, T, name)) {
        *bad = T;
        *ok = F;
        return true;
    }
    if (call_named(x, F, name)) {
        *bad = F;
        *ok = T;
        return true;
    }
    return false;
}

static bool ok_has_off(const dx_fn_t *x, uint32_t ok, int64_t off) {
    if (blk_disp(x, ok, off))
        return true;
    if (off == 0x28)
        return stmt_has(&x->b[ok], "0x28");
    return stmt_has(&x->b[ok], "0x8") || stmt_has(&x->b[ok], "0x08");
}

static uint32_t stream_join(const dx_fn_t *x, uint32_t cond, uint32_t ok, uint32_t bad) {
    uint32_t jo = x->b[ok].succ[0], jb = x->b[bad].succ[0], j;
    if (jo < x->nreal && jo != ok && jo != bad && jo != cond)
        return jo;
    if (jb < x->nreal && jb != ok && jb != bad && jb != cond)
        return jb;
    j = x->b[cond].ipdom;
    if (j < x->nreal && j != ok && j != bad)
        return j;
    // Both arms return: the folded call is the last statement of the function.
    if (x->b[ok].term == DX_T_RET)
        return ok;
    if (x->b[bad].term == DX_T_RET)
        return bad;
    return DX_NONE;
}

static void try_putc(dx_fn_t *x, uint32_t b) {
    const dx_block_t *c = &x->b[b];
    uint32_t T = c->succ[0], F = c->succ[1], ok, bad, join;
    const char *call;
    dx_stmt_t *ls;
    if (c->term != DX_T_COND || T >= x->nb || F >= x->nb)
        return;
    if (!pick_arms(x, T, F, "__overflow", &ok, &bad))
        return;
    if (!cond_pair(x, b, 0x28, 0x30))
        return;
    if (!ok_has_off(x, ok, 0x28))
        return;
    join = stream_join(x, b, ok, bad);
    ls = RE_VEC_LEN(&x->b[bad].stmts)
             ? RE_VEC_PTR(&x->b[bad].stmts, dx_stmt_t, RE_VEC_LEN(&x->b[bad].stmts) - 1)
             : NULL;
    // __overflow(f, ch); -> putc_unlocked(ch, f); stdout-like f -> putchar_unlocked(ch).
    if (ls && ls->s && re_str_find(re_str(ls->s), re_str("("), 0) >= 0) {
        re_str_t s = re_str(ls->s);
        long lp = re_str_find(s, re_str("("), 0);
        long comma = re_str_find(s, re_str(","), (size_t)lp + 1);
        long rp = re_str_find(s, re_str(")"), (size_t)(comma > 0 ? comma : lp) + 1);
        if (lp >= 0 && comma > lp && rp > comma) {
            const char *f = s.p + lp + 1;
            const char *ch = s.p + comma + 1;
            while (*ch == ' ')
                ch++;
            if (stmt_has(c, "qword_") || stmt_has(c, "stdout"))
                call = dx_text(x->a, 0, 8, "putchar_unlocked(%.*s);", (int)(rp - (ch - s.p)), ch).s;
            else
                call = dx_text(x->a, 0, 8, "putc_unlocked(%.*s, %.*s);", (int)(rp - (ch - s.p)), ch,
                               (int)(comma - lp - 1), f)
                           .s;
        } else
            call = "putc_unlocked(c, f);";
    } else
        call = "putc_unlocked(c, f);";
    fold_to(x, b, ok, bad, join, call);
}

static void try_getc(dx_fn_t *x, uint32_t b) {
    const dx_block_t *c = &x->b[b];
    uint32_t T = c->succ[0], F = c->succ[1], ok, bad, join;
    const char *call;
    if (c->term != DX_T_COND || T >= x->nb || F >= x->nb)
        return;
    if (!pick_arms(x, T, F, "__uflow", &ok, &bad))
        return;
    if (!cond_pair(x, b, 8, 0x10))
        return;
    join = stream_join(x, b, ok, bad);
    call = (stmt_has(c, "qword_") || stmt_has(c, "stdin")) ? "getchar_unlocked();"
                                                           : "getc_unlocked(f);";
    fold_to(x, b, ok, bad, join, call);
}

void dx_fold_stream(dx_fn_t *x) {
    for (uint32_t b = 0; b < x->nreal; b++) {
        if (x->b[b].term != DX_T_COND || x->b[b].dead)
            continue;
        try_putc(x, b);
        if (!x->b[b].dead)
            try_getc(x, b);
    }
}
