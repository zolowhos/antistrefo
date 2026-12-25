// re_func_find.c - which function an address or a transfer belongs to.
// Module: feature (C11).
// Owns: the lookup by address, also where functions overlap, and the links it follows.
// Depends: re_func.h. The table is sorted by start; nothing here changes its order.
#include "features/code/re_func.h"

static const re_func_t *fn_at(const re_fscan_t *s, size_t i) {
    return RE_VEC_PTR(&s->funcs, re_func_t, i);
}

// How many functions start in front of va.
static size_t starts_before(const re_fscan_t *s, uint64_t va) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(&s->funcs);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (fn_at(s, mid)->va < va)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}

static uint64_t end_of(const re_func_t *f) {
    return f->va + f->size;
}

void re_func_link(re_fscan_t *s) {
    size_t n = RE_VEC_LEN(&s->funcs);
    size_t stated = 0;
    for (size_t i = 0; i < n; i++) {
        re_func_t *f = RE_VEC_PTR(&s->funcs, re_func_t, i);
        size_t k = i; // 1 + the index of the candidate
        while (k && end_of(fn_at(s, k - 1u)) <= end_of(f))
            k = fn_at(s, k - 1u)->outer;
        f->outer = (uint32_t)k;
        if (f->flags & RE_FUNC_UNWIND)
            stated = i + 1u;
        f->stated = (uint32_t)stated;
    }
    s->linked = n;
}

long re_func_index_of(const re_fscan_t *s, uint64_t va) {
    size_t k = starts_before(s, va), u = k;
    bool linked = s->linked == RE_VEC_LEN(&s->funcs);
    if (k < RE_VEC_LEN(&s->funcs) && fn_at(s, k)->va == va)
        return (long)k;
    if (linked && u)
        u = fn_at(s, u - 1u)->stated;
    while (u && !(fn_at(s, u - 1u)->flags & RE_FUNC_UNWIND))
        u--;
    if (u && end_of(fn_at(s, u - 1u)) > va)
        return (long)u - 1;
    while (k && end_of(fn_at(s, k - 1u)) <= va)
        k = linked ? fn_at(s, k - 1u)->outer : k - 1u;
    return (long)k - 1;
}

long re_func_owner_of(const re_fscan_t *s, const re_edge_t *e) {
    size_t n = RE_VEC_LEN(&s->funcs);
    if (n) {
        // All starts lie the same distance from the image base.
        const re_func_t *first = fn_at(s, 0);
        uint64_t va = first->va - first->rva + e->func;
        size_t k = starts_before(s, va);
        if (k < n && fn_at(s, k)->va == va)
            return (long)k;
    }
    return re_func_index_of(s, e->from); // the walk's record was not kept
}
