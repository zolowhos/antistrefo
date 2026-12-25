// re_jtable.c - recognises a table of case targets behind an indirect branch.
// Module: feature (C11).
// Owns: the entry counting, the absolute against relative decision, and the scan.
// Depends: re_jtable.h. A table is reported only when its length is known, since
//           a case count nobody can check is worse than no case count.
#include "features/code/re_jtable.h"

#include "features/code/jump/re_jrun.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_buf.h"

#include <string.h>

// How an entry value becomes an address. A PE jump table stores an RVA, GCC
// stores an offset from the table, and a hand written one can store a full virtual
// address, so all three are tried and the one that explains the most entries wins.
typedef enum { ENC_VA = 0, ENC_RVA, ENC_REL } enc_t;

typedef struct {
    uint32_t count;
    enc_t enc;
    uint8_t width;
} shape_t;

// An entry is only a case target if it lands in code. That single test is what
// separates a jump table from a string table or an array of pointers, because
// both live in .rdata and both are full of plausible looking numbers.
static bool is_code(const re_code_t *c, uint64_t va) {
    return re_code_in_code(c, va);
}

static uint64_t decode_entry(enc_t enc, uint64_t table, uint64_t raw, uint64_t base) {
    if (enc == ENC_REL)
        return table + (uint64_t)(int64_t)(int32_t)(uint32_t)raw;
    if (enc == ENC_RVA)
        return base + raw;
    return raw;
}

// Read one entry of the given width, little endian, which is the only order a PE
// stores them in. The address is translated to a file offset first, because the
// table lives at a virtual address and the image is indexed by offset.
static bool read_entry(const re_code_t *c, uint64_t table, uint8_t width, uint32_t i,
                       uint64_t *out) {
    uint64_t off = 0;
    if (!re_code_offset(c, table + (uint64_t)i * width, &off))
        return false;
    if (width == 8)
        return re_rd64(c->img, off, out);
    uint32_t v = 0;
    if (!re_rd32(c->img, off, &v))
        return false;
    *out = v;
    return true;
}

// Read entries of the given width and encoding, stopping at the first one that is
// not code. The count is only believed when the run actually ended, so an endless
// run of valid pointers is reported as zero rather than as a huge switch.
static shape_t count_shape(const re_code_t *c, uint64_t table, uint8_t width, enc_t enc) {
    shape_t s;
    s.count = 0;
    s.enc = enc;
    s.width = width;
    for (uint32_t i = 0; i < c->lim.jtable_max; i++) {
        uint64_t raw = 0;
        if (!read_entry(c, table, width, i, &raw))
            break;
        if (!is_code(c, decode_entry(enc, table, raw, c->base))) {
            // A run that ends on the first miss is a table. A run that reaches
            // the cap without ending is not, and the count stays zero.
            s.count = (i >= RE_JTABLE_MIN) ? i : 0u;
            return s;
        }
        s.count = i + 1;
    }
    // The cap was reached, so the end was never seen. Not a table we can count.
    s.count = 0;
    return s;
}

uint64_t re_jtable_target(const re_code_t *c, const re_jtable_t *t, uint32_t i) {
    uint64_t raw = 0;
    if (i >= t->count || !read_entry(c, t->table_va, t->width, i, &raw))
        return 0;
    return decode_entry((enc_t)t->encoding, t->table_va, raw, c->base);
}

// The table of a 32-bit switch is named by the dispatch itself, jmp [reg*4 + table], and
// holds plain addresses.
static bool named_table(const re_code_t *c, const re_insn_t *in, re_jtable_t *out) {
    if (in->raw[0] != 0xFF || in->raw[1] != 0x24 || (in->raw[2] & 0xC7u) != 0x85u)
        return false;
    out->table_va = (uint32_t)in->disp;
    out->count = count_shape(c, out->table_va, 4, ENC_VA).count;
    out->width = 4;
    out->encoding = (uint8_t)ENC_VA;
    return out->count != 0;
}

static bool in_func(const re_func_t *f, uint64_t va) {
    return va >= f->va && va < f->va + f->size;
}

// How well a table fits the function that uses it, by the entries that lead into it. The
// first ones decide: what comes after them may already be something else.
static uint32_t fit_of(const re_code_t *c, const re_func_t *f, const re_jtable_t *t) {
    uint32_t n = 0;
    for (uint32_t i = 0; i < t->count; i++)
        if (in_func(f, re_jtable_target(c, t, i)))
            n += i < RE_JTABLE_MIN ? 1u << 16 : 1u;
    return n;
}

// The table at one read, in the encoding that leads into the function. How many entries an
// encoding explains says less: a small number added to the wrong base is still an address
// in the code. A table that was only guessed at has to lead there at all.
static bool shape_at(const re_code_t *c, const re_func_t *f, const re_jread_t *at,
                     re_jtable_t *out) {
    static const struct {
        uint8_t width;
        enc_t enc;
    } kinds[] = {{4, ENC_RVA}, {4, ENC_REL}, {8, ENC_RVA}, {4, ENC_VA}};
    uint32_t best = 0;
    out->count = 0;
    for (size_t i = 0; i < (at->guess ? 1u : 4u); i++) {
        re_jtable_t t = *out;
        uint32_t fit;
        t.table_va = at->va;
        t.count = count_shape(c, at->va, kinds[i].width, kinds[i].enc).count;
        t.width = kinds[i].width;
        t.encoding = (uint8_t)kinds[i].enc;
        t.bound = at->cases;
        if (t.bound >= RE_JTABLE_MIN && t.bound < t.count)
            t.count = t.bound;
        fit = fit_of(c, f, &t);
        if (fit > best || (fit == best && t.count > out->count)) {
            best = fit;
            *out = t;
        }
    }
    return out->count != 0 && (best != 0 || !at->guess);
}

// The nearest read in front of the dispatch that has the shape of a table.
static bool read_table(const re_code_t *c, const re_func_t *f, const re_jrun_t *r,
                       re_jtable_t *out) {
    for (unsigned i = 0; i < r->n_near; i++)
        if (shape_at(c, f, &r->near[i], out))
            return true;
    return false;
}

// A table of case numbers follows the table it leads to. The address in the instruction can
// lie in front of its first byte, because the smallest value switched on is folded into it,
// so an entry behind that address still counts when it leads into the function.
static void end_at_index(const re_code_t *c, const re_func_t *f, uint64_t index, re_jtable_t *t) {
    uint64_t n;
    if (index <= t->table_va)
        return;
    n = (index - t->table_va) / t->width;
    while (n < t->count && in_func(f, re_jtable_target(c, t, (uint32_t)n)))
        n++;
    if (n >= RE_JTABLE_MIN && n < t->count)
        t->count = (uint32_t)n;
}

// What binding collects.
typedef struct {
    const re_code_t *c;
    re_arena_t *a;
    re_vec_t *out; // re_jtable_t
} bind_t;

// An indirect jump, and the function that it belongs to.
typedef struct {
    uint64_t at;
    size_t func;
} turn_t;

// Bind the dispatches of one function, which are turn[0..n) in address order. Each gets the
// table read in the run that leads up to it, and that run starts over behind it: what was
// read for one switch says nothing about the next. The walk is linear, so a table set up
// on another path is not found. That limitation is deliberate: chasing control flow here
// would find tables the dispatch cannot actually reach.
static bool bind_func(bind_t *b, const re_func_t *f, const turn_t *turn, size_t n) {
    re_jrun_t r;
    uint64_t va = f->va;
    memset(&r, 0, sizeof(r));
    for (size_t k = 0; k < n; k++) {
        const uint64_t at = turn[k].at;
        re_insn_t in;
        re_jtable_t t;
        bool named = b->c->dis->mode == 32u;
        while (va < at && re_code_insn(b->c, va, &in)) {
            re_jrun_step(&r, b->c, &in);
            va += in.size;
        }
        if (va != at) // data lies in between, and what was read out of it is noise
            memset(&r, 0, sizeof(r));
        if (!re_code_insn(b->c, at, &in))
            return true;
        va = at + in.size;
        memset(&t, 0, sizeof(t));
        t.at = at;
        t.func_va = f->va;
        if (named ? named_table(b->c, &in, &t) : read_table(b->c, f, &r, &t)) {
            if (named && in.index < 16u)
                t.bound = r.cap[in.index];
            end_at_index(b->c, f, r.index, &t);
            if (!RE_VEC_PUSH(b->out, b->a, t))
                return false;
        }
        re_jrun_cut(&r);
    }
    return true;
}

static int cmp_u64(const void *a, const void *b, void *ctx) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    (void)ctx;
    return (x > y) - (x < y);
}

// Tables lie back to back, and the entries alone run on from one into the next. A table
// ends where another begins, and holds no more than the bounds check in front of it lets
// through.
static void clip(const bind_t *b) {
    re_vec_t starts; // uint64_t
    size_t n = RE_VEC_LEN(b->out);
    re_vec_init(&starts, sizeof(uint64_t));
    for (size_t i = 0; i < n; i++)
        if (!RE_VEC_PUSH(&starts, b->a, RE_VEC_PTR(b->out, re_jtable_t, i)->table_va))
            return;
    re_vec_sort(&starts, cmp_u64, NULL);
    for (size_t i = 0; i < n; i++) {
        re_jtable_t *t = RE_VEC_PTR(b->out, re_jtable_t, i);
        uint64_t room = t->count;
        size_t lo = 0;
        size_t hi = n;
        while (lo < hi) { // the first start behind this one
            size_t mid = lo + (hi - lo) / 2;
            if (RE_VEC_AT(&starts, uint64_t, mid) <= t->table_va)
                lo = mid + 1;
            else
                hi = mid;
        }
        if (lo < n)
            room = (RE_VEC_AT(&starts, uint64_t, lo) - t->table_va) / t->width;
        if (room >= RE_JTABLE_MIN && room < t->count)
            t->count = (uint32_t)room;
        if (t->bound >= RE_JTABLE_MIN && t->bound < t->count)
            t->count = t->bound;
    }
}

static int cmp_turn(const void *a, const void *b, void *ctx) {
    const turn_t *x = (const turn_t *)a;
    const turn_t *y = (const turn_t *)b;
    (void)ctx;
    if (x->func != y->func)
        return x->func < y->func ? -1 : 1;
    return (x->at > y->at) - (x->at < y->at);
}

// Every indirect jump the walk met, by function and then by address. Who a jump belongs to
// is what the walk said, never what lies around it: in a protected image a few records
// reach across nearly all of the others. The first jump of each function is in its record
// too, which is all that is left when the edge list ran into its limit.
static void dispatches(const re_fscan_t *scan, re_arena_t *a, re_vec_t *out) {
    size_t kept = 0;
    re_vec_init(out, sizeof(turn_t));
    for (size_t i = 0; i < RE_VEC_LEN(&scan->edges); i++) {
        const re_edge_t *e = RE_VEC_PTR(&scan->edges, re_edge_t, i);
        long f = e->kind == RE_EDGE_JUMP && !e->has_to ? re_func_owner_of(scan, e) : -1;
        turn_t t = {e->from, (size_t)f};
        if (f >= 0)
            RE_VEC_PUSH(out, a, t);
    }
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        turn_t t = {RE_VEC_PTR(&scan->funcs, re_func_t, i)->dispatch, i};
        if (t.at)
            RE_VEC_PUSH(out, a, t);
    }
    re_vec_sort(out, cmp_turn, NULL);
    for (size_t i = 0; i < RE_VEC_LEN(out); i++) {
        turn_t t = RE_VEC_AT(out, turn_t, i);
        const turn_t *last = kept ? RE_VEC_PTR(out, turn_t, kept - 1u) : NULL;
        if (!last || last->at != t.at || last->func != t.func)
            *RE_VEC_PTR(out, turn_t, kept++) = t;
    }
    re_vec_truncate(out, kept);
}

size_t re_jtable_scan(re_code_t *c, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out) {
    bind_t b = {c, a, out};
    re_vec_t all;
    size_t n;
    re_vec_clear(out);
    dispatches(scan, a, &all);
    n = RE_VEC_LEN(&all);
    for (size_t i = 0, end; i < n; i = end) {
        const turn_t *t = RE_VEC_PTR(&all, turn_t, i);
        for (end = i + 1u; end < n && t[end - i].func == t->func;)
            end++;
        if (!bind_func(&b, RE_VEC_PTR(&scan->funcs, re_func_t, t->func), t, end - i))
            break;
    }
    clip(&b);
    return RE_VEC_LEN(out);
}

const re_jtable_t *re_jtable_for(const re_vec_t *tables, uint64_t at) {
    size_t i;
    if (!tables || !at)
        return NULL;
    for (i = 0; i < RE_VEC_LEN(tables); i++) {
        const re_jtable_t *t = RE_VEC_PTR(tables, re_jtable_t, i);
        if (t->at != at)
            continue;
        if (t->count < RE_JTABLE_MIN || t->count > RE_JTABLE_HARD)
            return NULL;
        if (t->width != 4 && t->width != 8)
            return NULL;
        return t;
    }
    return NULL;
}
