// re_func.c - what a walk of the whole image consists of: seeds and passes.
// Module: feature (C11).
// Owns: the seeds, the unwind and sweep passes, naming, and the edge counts.
// Depends: re_func_priv.h, which holds the walk itself and the state it shares
//           with the seeds. A function is reported only if it was walked.
#include "features/code/re_func.h"

#include "features/code/re_func_priv.h"
#include "features/code/re_seeds.h"
#include "features/code/x86/re_walk32.h"
#include "features/eh/re_eh_piece.h"
#include "features/pe/re_pe.h"

#include <string.h>

// Declared here because the scan sorts its table and then applies the names the image
// states; the body sits below the walk it serves, next to the sort it depends on.
static void name_exports(const re_pe_t *pe, re_fscan_t *out);

void re_fscan_init(re_fscan_t *s) {
    re_vec_init(&s->funcs, sizeof(re_func_t));
    s->linked = 0;
    re_vec_init(&s->edges, sizeof(re_edge_t));
    s->truncated = false;
    s->partial = false;
    memset(&s->stat, 0, sizeof(s->stat));
}

// Push one recovered function. No count cap: every walked start is kept. Only an
// arena failure stops the scan, and that is reported as truncated (OOM).
bool re_walk_keep(walk_t *w, re_func_t *f) {
    re_func_t copy;
    if (w->truncated)
        return false;
    copy = *f;
    if (!RE_VEC_PUSH(w->out, w->a, copy)) {
        w->truncated = true;
        return false;
    }
    return true;
}

static int cmp_va(const void *a, const void *b, void *ctx) {
    const re_func_t *x = (const re_func_t *)a;
    const re_func_t *y = (const re_func_t *)b;
    (void)ctx;
    if (x->va < y->va)
        return -1;
    return x->va > y->va ? 1 : 0;
}

// The unwind table is the compiler's own list of where its functions begin and end.
// Where it is present it beats any inference from bytes: it gives a function that no
// call points at, such as one reached only through SEH or a runtime callback, and it
// gives the exact end rather than the end the walk happened to reach. It is not
// complete, because a leaf function needing no frame has no entry, so this runs
// alongside the sweep rather than instead of it.
static void unwind_pass(walk_t *w) {
    const re_pe_t *pe = re_code_pe(w->code);
    if (!pe)
        return;
    for (size_t i = 0; i < RE_VEC_LEN(&pe->unwind) && !w->truncated; i++) {
        const re_pe_unwind_t *u = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        uint64_t start = w->code->base + u->begin;
        uint32_t end = re_pe_unwind_fn_end(u);
        // A chained entry that continues the previous one is the middle of that
        // function. Starting a walk there decompiles it with no prologue.
        if (re_pe_unwind_is_part(u))
            continue;
        if (!re_code_in_code(w->code, start) || re_code_covered(w->code, start, 1))
            continue;
        re_func_t f;
        re_walk_func(w, start, &f);
        if (f.n_insns == 0)
            continue;
        f.flags |= RE_FUNC_UNWIND;
        // The compiler knows where the function stops even when the walk stopped
        // early, so the declared end wins over the walked one.
        if (end > u->begin && f.rva + f.size < end)
            f.size = end - u->begin;
        re_walk_keep(w, &f);
    }
}

// A byte test says "sub rsp, 0x28" looks like a prologue. Inside a function the compiler
// already described, that is a stack adjustment mid body, and starting one there is how one
// real function became two.
static bool in_record(const re_code_t *c, uint64_t at) {
    const re_pe_t *pe = re_code_pe(c);
    re_pe_unwind_t u;
    re_image_bound_t b;
    if (pe)
        return re_pe_unwind_covering(pe, (uint32_t)(at - c->base), &u) &&
               c->base + re_pe_unwind_fn_begin(&u) != at;
    return c->image && re_image_bound_covering(c->image, at, &b) && b.va != at;
}

// The prologue sweep. Functions reached only through a vtable or a driver
// dispatch table are not pointed at by any call, so without this pass they are
// invisible. It is a byte test, not a decode, and it only starts a walk on
// unmarked bytes, so the cost is one comparison per byte of code.
static void sweep(walk_t *w) {
    uint64_t va = 0;
    uint64_t len = 0;
    for (uint16_t r = 0; re_code_range(w->code, r, &va, &len) && !w->truncated; r++) {
        uint64_t end = va + len;
        for (uint64_t at = va; at < end && !w->truncated && !re_walk_over_budget(w); at++) {
            re_func_t f;
            if (re_code_covered(w->code, at, 1) || re_code_hostile(w->code, at))
                continue;
            if (in_record(w->code, at) || !re_walk_looks_like_start(w->code, at))
                continue;
            re_walk_func(w, at, &f);
            if (f.n_insns == 0)
                continue;
            f.flags |= RE_FUNC_PROLOGUE;
            if (!re_walk_keep(w, &f))
                return;
            at += f.size ? f.size - 1 : 0;
        }
    }
}

// A function that begins where the compiler put an unwind entry takes its end from
// there too, whichever pass happened to discover it first. Most of the table is
// already reached by a call, so without this the declared end is available but
// unused, and a function the walk stopped short of keeps the short size.
static void adopt_unwind(const re_pe_t *pe, re_vec_t *funcs) {
    for (size_t i = 0; i < RE_VEC_LEN(funcs); i++) {
        re_func_t *f = RE_VEC_PTR(funcs, re_func_t, i);
        re_pe_unwind_t u;
        if (!re_pe_unwind_covering(pe, f->rva, &u) || u.begin != f->rva || re_pe_unwind_is_part(&u))
            continue;
        f->flags |= RE_FUNC_UNWIND;
        if (re_pe_unwind_fn_end(&u) > u.begin)
            f->size = re_pe_unwind_fn_end(&u) - u.begin;
    }
}

// The same for a Linux file, whose unwind records say where each function stops.
static void adopt_bounds(const re_image_t *im, re_vec_t *funcs) {
    for (size_t i = 0; i < RE_VEC_LEN(funcs); i++) {
        re_func_t *f = RE_VEC_PTR(funcs, re_func_t, i);
        re_image_bound_t b;
        if (!re_image_bound_covering(im, f->va, &b) || b.va != f->va || b.end <= b.va)
            continue;
        f->flags |= RE_FUNC_UNWIND;
        f->size = (uint32_t)(b.end - b.va);
    }
}

// How many transfers leave each function. One pass over the edges, with the owning
// function found by binary search, because the caller needs this for every function
// and asking the edge list per function made emitting a large file quadratic.
// Two records that share bytes. The walk of an earlier function sometimes runs
// past its real end into the next one, and then the next function's opening is
// already claimed and every branch into it looks like a target in the middle of an
// instruction. The later function is the one whose bytes were taken, so the flag
// goes there; the sizes have already been reconciled against the unwind table by
// this point, which is what makes the test exact rather than an inference.
static void mark_record_overlaps(re_fscan_t *s) {
    for (size_t i = 1; i < RE_VEC_LEN(&s->funcs); i++) {
        const re_func_t *prev = RE_VEC_PTR(&s->funcs, re_func_t, i - 1);
        re_func_t *f = RE_VEC_PTR(&s->funcs, re_func_t, i);
        uint64_t end = prev->va + prev->size;
        // A record with no size at all says nothing, so it is not an overlap.
        if (prev->size > 0 && end > f->va)
            f->flags |= RE_FUNC_OVERLAP;
    }
}

static void count_edges(re_fscan_t *s) {
    // Zeroed here as well, so the count is this pass's answer no matter what the
    // record was created with. An increment over an unset field is not a count.
    for (size_t i = 0; i < RE_VEC_LEN(&s->funcs); i++)
        RE_VEC_PTR(&s->funcs, re_func_t, i)->out_edges = 0;
    for (size_t i = 0; i < RE_VEC_LEN(&s->edges); i++) {
        const re_edge_t *e = RE_VEC_PTR(&s->edges, re_edge_t, i);
        long f = re_func_owner_of(s, e);
        if (f >= 0)
            RE_VEC_PTR(&s->funcs, re_func_t, (size_t)f)->out_edges++;
    }
}

// Name the functions the image's own structures point at, without a transfer. An
// export name and a name a structure states are not the same claim: an export entry
// is a statement about an entry point, while a dispatch slot is a statement that the
// compiler put this address in this field. So this runs after the exports and never
// replaces a name that is already there, and a seed with no name - a bare code
// pointer - has nothing to apply.
static void name_seeds(const re_vec_t *seeds, re_fscan_t *out) {
    for (size_t i = 0; i < RE_VEC_LEN(seeds); i++) {
        const re_seed_t *s = RE_VEC_PTR(seeds, re_seed_t, i);
        long idx;
        re_func_t *f;
        if (s->name.n == 0)
            continue;
        idx = re_func_index_of(out, s->va);
        if (idx < 0)
            continue;
        f = RE_VEC_PTR(&out->funcs, re_func_t, (size_t)idx);
        if (f->va != s->va || f->name.n != 0)
            continue;
        f->name = s->name;
        f->module = s->module;
    }
}

size_t re_walk_drain(walk_t *w, uint32_t flags) {
    size_t kept = 0;
    while (w->qcursor < RE_VEC_LEN(w->queue) && !w->truncated && !re_walk_over_budget(w)) {
        uint64_t start = *(const uint64_t *)RE_VEC_PTR(w->queue, uint64_t, w->qcursor);
        re_func_t f;
        w->qcursor++;
        if (!re_code_in_code(w->code, start) || re_code_covered(w->code, start, 1))
            continue;
        re_walk_func(w, start, &f);
        if (f.n_insns == 0)
            continue;
        if (w->entry_rva && f.rva == w->entry_rva)
            f.flags |= RE_FUNC_ENTRY;
        f.flags |= flags;
        if (re_walk_keep(w, &f))
            kept++;
    }
    return kept;
}

// The deep tier's per-byte state: which instructions start where, and the recogniser
// table. The queue bitmap is used by both tiers; without it a start that a thousand
// calls name is queued a thousand times.
static void walk_setup(walk_t *w, re_code_t *c, re_arena_t *a, re_fscan_t *out, re_vec_t *q) {
    memset(w, 0, sizeof(*w));
    w->code = c;
    w->a = a;
    w->edges = &out->edges;
    w->queue = q;
    w->out = &out->funcs;
    w->entry_rva = re_code_pe(c) ? re_code_pe(c)->entry_rva : 0;
    if (!re_code_pe(c) && c->image && c->image->entry_va >= c->base)
        w->entry_rva = (uint32_t)(c->image->entry_va - c->base);
    w->x86 = re_x86_image(c);
    re_vec_init(&w->blocks, sizeof(uint64_t));
    re_vec_init(&w->later, sizeof(uint64_t));
    re_vec_init(&w->ptrs, sizeof(uint64_t));
    w->queued = (uint64_t *)re_arena_calloc(a, c->n_words ? c->n_words : 1u, sizeof(uint64_t));
    if (!c->lim.deep)
        return;
    if (!c->starts)
        c->starts = (uint64_t *)re_arena_calloc(a, c->n_words ? c->n_words : 1u, 8u);
    w->tricks = (re_trick_t *)re_arena_calloc(a, RE_TRICK_SLOTS, sizeof(re_trick_t));
}

// Catch bodies, unwind steps, filters and __finally bodies: the exception tables call them
// and nothing else does, and the short ones open with no prologue a sweep would know.
static void piece_pass(walk_t *w, const re_fscan_t *out) {
    re_vec_t pieces;
    if (!re_eh_pieces(w->code, out, w->a, &pieces))
        return;
    for (size_t i = 0; i < RE_VEC_LEN(&pieces); i++)
        re_walk_queue(w, RE_VEC_PTR(&pieces, re_eh_piece_t, i)->va);
    re_walk_drain(w, 0);
}

// Everything after the queue: the unwind table (trust scored in the deep tier), the
// prologue sweep, and in the deep tier the gap sweep, each draining what it queued. Last,
// whatever the unwind table states and none of them came to first.
static void later_passes(walk_t *w, re_fscan_t *out) {
    if (w->code->lim.deep) {
        out->stat.pdata_walked = re_fdeep_pdata(w);
        re_walk_drain(w, 0);
    } else {
        unwind_pass(w);
    }
    if (w->x86)
        re_x86_pointers(w);
    piece_pass(w, out);
    if (w->x86) {
        re_x86_gaps(w);
    } else {
        sweep(w);
    }
    // The entry tier leaves the calls those two passes found unwalked; walking them
    // would change its answer, which the cache and the tests both pin.
    if (w->code->lim.deep) {
        re_walk_drain(w, 0);
        out->stat.gap_found = re_fdeep_gaps(w);
    }
    re_vec_sort(&out->funcs, cmp_va, NULL);
    if (re_walk_stated(w) && w->code->lim.deep)
        re_walk_drain(w, 0);
    out->stat.tricks = w->n_tricks;
    out->stat.pdata_rejected = w->rejected;
    out->stat.gap_rounds = w->rounds;
    out->truncated = w->truncated;
    out->partial = w->partial;
}

// ELF function symbols and .eh_frame FDE starts, after entries, same as PE exports.
static void queue_image_seeds(walk_t *w, const re_image_t *im) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->kind == 1 && s->va)
            re_walk_queue(w, s->va);
    }
    for (i = 0; i < RE_VEC_LEN(&im->bounds); i++) {
        const re_image_bound_t *b = RE_VEC_PTR(&im->bounds, re_image_bound_t, i);
        if (b->va)
            re_walk_queue(w, b->va);
    }
}

static void name_image_syms(const re_image_t *im, re_fscan_t *out) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        long idx;
        re_func_t *f;
        if (s->kind != 1 || s->name.n == 0 || !s->va)
            continue;
        idx = re_func_index_of(out, s->va);
        if (idx < 0)
            continue;
        f = RE_VEC_PTR(&out->funcs, re_func_t, (size_t)idx);
        if (f && f->va == s->va && f->name.n == 0)
            f->name = s->name;
    }
}

void re_func_scan(re_code_t *c, re_arena_t *a, re_fscan_t *out) {
    re_vec_t queue;
    re_vec_t seeds;
    re_vec_t irp;
    walk_t w;
    re_fscan_init(out);
    re_vec_init(&queue, sizeof(uint64_t));
    re_vec_init(&seeds, sizeof(re_seed_t));
    re_vec_init(&irp, sizeof(re_seed_t));
    walk_setup(&w, c, a, out, &queue);
    {
        const re_pe_t *pe = re_code_pe(c);
        if (pe) {
            re_seed_cover_exports(pe, c);
            if (pe->entry_rva)
                re_walk_queue(&w, c->base + pe->entry_rva);
            for (size_t i = 0; i < RE_VEC_LEN(&pe->exports); i++) {
                const re_pe_exp_t *e = RE_VEC_PTR(&pe->exports, re_pe_exp_t, i);
                // A forwarder names a function of another file, and what lies here is that
                // name. Where the export table is part of .text it would decode.
                if (e->rva && !re_pe_export_forwarder(pe, e->rva).n)
                    re_walk_queue(&w, c->base + e->rva);
            }
            re_seed_collect(pe, c, a, &seeds);
        } else if (c->image) {
            for (uint8_t i = 0; i < re_image_n_entry(c->image); i++)
                re_walk_queue(&w, re_image_entry(c->image, i));
            queue_image_seeds(&w, c->image);
        }
    }
    // The starts nothing branches to, queued after the ones a reader would expect, so
    // a seed that lands inside a function found the ordinary way is skipped as covered.
    for (size_t i = 0; i < RE_VEC_LEN(&seeds); i++)
        re_walk_queue(&w, RE_VEC_AT(&seeds, re_seed_t, i).va);
    if (w.x86)
        re_x86_calls(&w);
    re_walk_drain(&w, 0);
    later_passes(&w, out);
    if (re_code_pe(c))
        adopt_unwind(re_code_pe(c), &out->funcs);
    else if (c->image)
        adopt_bounds(c->image, &out->funcs);
    re_vec_sort(&out->funcs, cmp_va, NULL);
    re_func_link(out);
    mark_record_overlaps(out);
    if (re_code_pe(c))
        name_exports(re_code_pe(c), out);
    else if (c->image)
        name_image_syms(c->image, out);
    name_seeds(&seeds, out);
    // The dispatch slots a driver fills in. PE is reached through the image.
    if (re_code_pe(c))
        re_seed_irp(re_code_pe(c), c, a, &irp);
    name_seeds(&irp, out);
    count_edges(out);
    re_vec_truncate(&seeds, 0);
    re_vec_truncate(&irp, 0);
}

// The image states its own export names, which makes them the strongest name a
// function can have: everything else - a signature pattern, a recovered Go symbol
// table, a reader's own note - is an inference. Applied after the sort so each export
// is one binary search, and a function that exactly starts at the export takes the
// name; a function merely containing that address is left alone, because an export
// entry names an entry point.
static void name_exports(const re_pe_t *pe, re_fscan_t *out) {
    if (!pe)
        return;
    for (size_t i = 0; i < RE_VEC_LEN(&pe->exports); i++) {
        const re_pe_exp_t *e = RE_VEC_PTR(&pe->exports, re_pe_exp_t, i);
        long idx = re_func_index_of(out, pe->image_base + e->rva);
        re_func_t *f;
        if (idx < 0)
            continue;
        f = RE_VEC_PTR(&out->funcs, re_func_t, (size_t)idx);
        if (f->va != pe->image_base + e->rva || e->name.n == 0)
            continue;
        f->name = e->name;
        f->flags |= RE_FUNC_EXPORT;
    }
}

const re_func_t *re_func_at(const re_fscan_t *s, size_t index) {
    if (index >= RE_VEC_LEN(&s->funcs))
        return NULL;
    return RE_VEC_PTR(&s->funcs, re_func_t, index);
}

const re_func_t *re_func_ensure(re_code_t *c, re_fscan_t *scan, re_arena_t *a, uint64_t va) {
    long idx = re_func_index_of(scan, va);
    const re_func_t *have;
    re_vec_t queue;
    walk_t w;
    re_insn_t in;
    if (idx >= 0) {
        have = re_func_at(scan, (size_t)idx);
        return (have && have->va == va) ? have : NULL;
    }
    if (!re_code_in_code(c, va) || re_code_hostile(c, va))
        return NULL;
    if (!re_code_insn(c, va, &in) || in.size == 0)
        return NULL;
    re_vec_init(&queue, sizeof(uint64_t));
    walk_setup(&w, c, a, scan, &queue);
    re_walk_queue(&w, va);
    re_walk_drain(&w, 0);
    re_vec_sort(&scan->funcs, cmp_va, NULL);
    re_func_link(scan);
    mark_record_overlaps(scan);
    if (c->image)
        name_image_syms(c->image, scan);
    idx = re_func_index_of(scan, va);
    if (idx < 0)
        return NULL;
    have = re_func_at(scan, (size_t)idx);
    return (have && have->va == va) ? have : NULL;
}

// How many transfers leave this function. The count was taken when the scan
// finished, because a caller wants one per function and scanning the whole edge list
// per function made emitting a large file quadratic. The lookup is by address rather
// than by pointer, because callers hold a copy of the record, not the stored one.
size_t re_func_edge_count(const re_fscan_t *s, const re_func_t *f) {
    long i = re_func_index_of(s, f->va);
    if (i < 0)
        return 0;
    return re_func_at(s, (size_t)i)->out_edges;
}
