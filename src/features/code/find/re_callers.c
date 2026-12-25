// re_callers.c - who calls a function, and what it calls.
// Module: feature (C11).
// Owns: telling a function's own jumps from the references that enter or leave it.
// Depends: re_callers.h. The extent of a function is not enough for that: a function is
//          often laid out around others, and junk in a protected image around hundreds.
#include "features/code/find/re_callers.h"

static int cmp_u64(const void *l, const void *r, void *ctx) {
    uint64_t x = *(const uint64_t *)l, y = *(const uint64_t *)r;
    (void)ctx;
    return x < y ? -1 : x > y;
}

// The function the unwind table names for va, or -1 when it names none the scan has. whole
// answers a far away part with the function it belongs to.
static long stated_home(const re_fscan_t *scan, const re_pe_t *pe, uint64_t va, bool whole) {
    re_pe_unwind_t u;
    long i;
    if (!pe || va < pe->image_base || va - pe->image_base >= pe->size_of_image ||
        !re_pe_unwind_covering(pe, (uint32_t)(va - pe->image_base), &u))
        return -1;
    va = pe->image_base + (whole && u.cold_of ? u.cold_of : re_pe_unwind_fn_begin(&u));
    i = re_func_index_of(scan, va);
    return i >= 0 && re_func_at(scan, (size_t)i)->va == va ? i : -1;
}

long re_func_home(const re_fscan_t *scan, const re_pe_t *pe, uint64_t va) {
    long i = stated_home(scan, pe, va, false);
    return i >= 0 ? i : re_func_index_of(scan, va);
}

long re_func_whole(const re_fscan_t *scan, const re_pe_t *pe, uint64_t va) {
    long i = stated_home(scan, pe, va, true);
    return i >= 0 ? i : re_func_home(scan, pe, va);
}

typedef struct {
    const re_fscan_t *scan;
    const re_pe_t *pe;
    const re_func_t *fn;
    long self;
    bool part;      // fn is itself a far away part, asked about on its own
    re_vec_t sites; // uint64_t, sorted: the transfers the walk of fn met
} own_t;

static void own_init(own_t *o, const re_fscan_t *scan, const re_pe_t *pe, const re_func_t *fn,
                     re_arena_t *a) {
    o->scan = scan;
    o->pe = pe;
    o->fn = fn;
    o->self = re_func_index_of(scan, fn->va);
    o->part = re_func_whole(scan, pe, fn->va) != o->self;
    re_vec_init(&o->sites, sizeof(uint64_t));
    for (size_t i = 0; i < RE_VEC_LEN(&scan->edges); i++) {
        const re_edge_t *e = RE_VEC_PTR(&scan->edges, re_edge_t, i);
        if (re_func_owner_of(scan, e) == o->self)
            RE_VEC_PUSH(&o->sites, a, e->from);
    }
    re_vec_sort(&o->sites, cmp_u64, NULL);
}

static bool walked_here(const own_t *o, uint64_t va) {
    size_t lo = 0, hi = RE_VEC_LEN(&o->sites);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (RE_VEC_AT(&o->sites, uint64_t, mid) < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < RE_VEC_LEN(&o->sites) && RE_VEC_AT(&o->sites, uint64_t, lo) == va;
}

// Whether the reference is made by an instruction of the function itself: the unwind table
// decides, then the walk that met it, and for data, which no walk owns, the place it is at.
static bool made_here(const own_t *o, const re_xref_t *r) {
    long home = stated_home(o->scan, o->pe, r->from, !o->part);
    if (home >= 0)
        return home == o->self;
    return r->kind == RE_XR_DATA ? re_func_index_of(o->scan, r->from) == o->self
                                 : walked_here(o, r->from);
}

static bool calls_itself(const own_t *o, const re_xref_t *r) {
    return r->kind == RE_XR_CALL && r->to == o->fn->va;
}

static bool enters(const own_t *o, const re_xref_t *r) {
    return re_func_home(o->scan, o->pe, r->to) == o->self &&
           (!made_here(o, r) || calls_itself(o, r));
}

static bool leaves(const own_t *o, const re_xref_t *r) {
    const re_func_t *f = o->fn;
    long i;
    if (r->kind == RE_XR_DATA || !made_here(o, r))
        return false;
    if (r->kind != RE_XR_CALL && stated_home(o->scan, o->pe, r->to, !o->part) == o->self)
        return false;
    if (r->to < f->va || r->to >= f->va + f->size || calls_itself(o, r))
        return true;
    // Between its first and last byte only the start of another function is elsewhere, and
    // where the unwind table states both bytes a jump to one is to junk found inside it.
    if ((f->flags & RE_FUNC_UNWIND) && r->kind != RE_XR_CALL)
        return false;
    i = re_func_index_of(o->scan, r->to);
    return i >= 0 && i != o->self && re_func_at(o->scan, (size_t)i)->va == r->to;
}

// The references made or met by one stretch of code, those that count added to out.
static size_t pick_span(const own_t *o, const re_xrefset_t *xs, re_arena_t *a, uint64_t va,
                        uint64_t size, size_t max, re_vec_t *out, bool into) {
    re_vec_t all;
    size_t n = 0;
    re_vec_init(&all, sizeof(uint32_t));
    if (into)
        re_xref_into(xs, a, va, size, 0, &all);
    else
        re_xref_out_of(xs, a, va, size, 0, &all);
    for (size_t i = 0; i < RE_VEC_LEN(&all); i++) {
        uint32_t k = RE_VEC_AT(&all, uint32_t, i);
        const re_xref_t *r = RE_VEC_PTR(&xs->fwd, re_xref_t, k);
        if (!(into ? enters(o, r) : leaves(o, r)))
            continue;
        if (!max || RE_VEC_LEN(out) < max)
            RE_VEC_PUSH(out, a, k);
        n++;
    }
    return n;
}

static size_t pick(const re_xrefset_t *xs, const re_fscan_t *scan, const re_pe_t *pe, re_arena_t *a,
                   const re_func_t *fn, size_t max, re_vec_t *out, bool into) {
    own_t o;
    size_t total;
    re_vec_clear(out);
    own_init(&o, scan, pe, fn, a);
    total = pick_span(&o, xs, a, fn->va, fn->size, max, out, into);
    if (!pe || !(fn->flags & RE_FUNC_UNWIND))
        return total;
    for (size_t i = 0; i < RE_VEC_LEN(&pe->unwind); i++) { // its parts elsewhere
        const re_pe_unwind_t *u = RE_VEC_PTR(&pe->unwind, re_pe_unwind_t, i);
        if (u->cold_of == fn->rva && (u->begin < fn->rva || u->begin >= fn->rva + fn->size))
            total +=
                pick_span(&o, xs, a, pe->image_base + u->begin, u->end - u->begin, max, out, into);
    }
    return total;
}

size_t re_callers_of(const re_xrefset_t *xs, const re_fscan_t *scan, const re_pe_t *pe,
                     re_arena_t *a, const re_func_t *fn, size_t max, re_vec_t *out) {
    return pick(xs, scan, pe, a, fn, max, out, true);
}

size_t re_callees_of(const re_xrefset_t *xs, const re_fscan_t *scan, const re_pe_t *pe,
                     re_arena_t *a, const re_func_t *fn, size_t max, re_vec_t *out) {
    return pick(xs, scan, pe, a, fn, max, out, false);
}
