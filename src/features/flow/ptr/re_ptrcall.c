// re_ptrcall.c - calls through a pointer, and the ones whose target is certain.
// Module: feature (C11).
// Owns: the control flow guard helpers, the site list, and the straight line proof.
// Depends: re_ptrcall.h, re_ptrregs. A join, a gap or a handler ends what is known.
#include "features/flow/ptr/re_ptrcall.h"

#include "features/code/re_jtable.h"
#include "features/flow/ptr/re_ptrregs.h"

#include <string.h>

#define CONFIG_BYTES 0x200u
#define HELPER_CHAIN 2u
#define LOOKUP_MAX 128u
#define REG_RAX 0u
#define REG_RDX 2u
#define UNSOUND                                                                                \
    (RE_FUNC_JUNK | RE_FUNC_TRUNC | RE_FUNC_SUSPECT | RE_FUNC_OBFUSCATED | RE_FUNC_FLATTENED | \
     RE_FUNC_VIRTUALIZED | RE_FUNC_OVERLAP)

typedef struct {
    re_ptrcall_t *p;
    re_ptrregs_t regs;
    re_vec_t *out;
    uint64_t next;
    bool wild;
    bool ok;
} track_t;

static int cmp_u64(const void *a, const void *b, void *ctx) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    (void)ctx;
    return (x > y) - (x < y);
}

static int cmp_site(const void *a, const void *b, void *ctx) {
    uint64_t x = ((const re_ptrsite_t *)a)->at;
    uint64_t y = ((const re_ptrsite_t *)b)->at;
    (void)ctx;
    return (x > y) - (x < y);
}

static bool has_u64(const re_vec_t *v, uint64_t key) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(v);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint64_t x = RE_VEC_AT(v, uint64_t, mid);
        if (x == key)
            return true;
        if (x < key)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return false;
}

static bool x64_pe(const re_ptrcall_t *p) {
    return p->pe && p->pe->pe32plus && p->pe->machine == 0x8664u;
}

static void read_config(re_ptrcall_t *p) {
    static const uint32_t kDispatch[3] = {0x78u, 0x120u, 0x128u};
    uint64_t off = 0;
    uint32_t size = 0;
    if (p->pe->n_dirs <= RE_PE_DD_LOAD_CONFIG || !p->pe->dd_rva[RE_PE_DD_LOAD_CONFIG] ||
        !re_pe_rva2off(p->pe, p->pe->dd_rva[RE_PE_DD_LOAD_CONFIG], &off) ||
        !re_rd32(p->code->img, off, &size))
        return;
    size = size > CONFIG_BYTES ? CONFIG_BYTES : size;
    for (uint32_t i = 0; i + 8u <= size; i += 8u) {
        uint64_t v = 0;
        if (!re_rd64(p->code->img, off + i, &v))
            break;
        if (v < p->pe->image_base)
            continue;
        RE_VEC_PUSH(&p->config, p->a, v);
        for (unsigned k = 0; k < 3u; k++)
            p->dispatch[k] = kDispatch[k] == i ? v : p->dispatch[k];
    }
    re_vec_sort(&p->config, cmp_u64, NULL);
}

void re_ptrcall_init(re_ptrcall_t *p, const re_code_t *code, const re_fscan_t *scan,
                     const re_xrefset_t *xs, const re_vec_t *jtables, re_arena_t *a) {
    memset(p, 0, sizeof(*p));
    p->code = code;
    p->pe = re_code_pe(code);
    p->scan = scan;
    p->xs = xs;
    p->jtables = jtables;
    p->a = a;
    re_vec_init(&p->config, sizeof(uint64_t));
    re_vec_init(&p->cases, sizeof(uint64_t));
    if (x64_pe(p))
        read_config(p);
}

static bool is_dispatch(const re_ptrcall_t *p, uint64_t slot) {
    return slot && (slot == p->dispatch[0] || slot == p->dispatch[1] || slot == p->dispatch[2]);
}

static bool fs_or_gs(const re_insn_t *in) {
    for (unsigned i = 0; i < in->size && i < sizeof(in->raw); i++) {
        uint8_t c = in->raw[i];
        if (c == 0x64u || c == 0x65u)
            return true;
        if (c != 0x66u && c != 0x67u && c != 0xF0u && c != 0xF2u && c != 0xF3u && c != 0x26u &&
            c != 0x2Eu && c != 0x36u && c != 0x3Eu && (c & 0xF0u) != 0x40u)
            return false;
    }
    return false;
}

static bool plain_slot(const re_insn_t *in) {
    unsigned digit = ((unsigned)in->modrm >> 3) & 7u;
    if (!in->is_mem || !in->rip_rel || in->addrsize != 8 || fs_or_gs(in))
        return false;
    return RE_INSN_OPCODE(in) != 0xFFu || digit == 2u || digit == 4u;
}

static bool helper_at(const re_ptrcall_t *p, uint64_t va, unsigned depth) {
    re_insn_t in;
    if (!re_code_insn(p->code, va, &in))
        return false;
    if (RE_INSN_MAP(&in) == 1u && RE_INSN_OPCODE(&in) == 0x1Eu &&
        !re_code_insn(p->code, va + in.size, &in))
        return false;
    if (!in.is_branch || in.is_conditional || in.is_call)
        return false;
    if (in.has_target)
        return depth < HELPER_CHAIN && helper_at(p, in.target, depth + 1u);
    if (in.is_mem)
        return plain_slot(&in) && is_dispatch(p, in.mem);
    return in.rm == REG_RAX;
}

bool re_ptrcall_is_helper(const re_ptrcall_t *p, uint64_t va) {
    return x64_pe(p) && helper_at(p, va, 0);
}

static re_str_t import_at(const re_ptrcall_t *p, uint64_t site, uint64_t slot) {
    size_t n = re_xref_from_count(p->xs, site);
    for (size_t i = 0; i < n; i++) {
        const re_xref_t *r = re_xref_from_at(p->xs, site, i);
        if (r && r->to == slot && (r->flags & RE_XRF_IMPORT) && r->name.n)
            return r->name;
    }
    return re_str("");
}

static bool read_only(const re_ptrcall_t *p, uint64_t va) {
    for (uint16_t i = 0; i < p->pe->n_sec; i++) {
        const re_pe_section_t *s = &p->pe->sec[i];
        uint64_t base = p->pe->image_base + s->vaddr;
        if (va >= base && va - base < s->rsize)
            return (s->chars & (RE_SEC_WRITE | RE_SEC_EXEC)) == 0;
    }
    return false;
}

static bool starts_func(const re_ptrcall_t *p, uint64_t va) {
    long i = re_func_index_of(p->scan, va);
    return i >= 0 && re_func_at(p->scan, (size_t)i)->va == va;
}

static re_ptrval_t value_of(const re_ptrcall_t *p, uint64_t site, uint64_t slot) {
    re_ptrval_t v;
    uint64_t off = 0;
    memset(&v, 0, sizeof(v));
    v.from = site;
    v.name = import_at(p, site, slot);
    if (v.name.n) {
        v.kind = RE_PTR_IMPORT;
        v.to = slot;
        return v;
    }
    if (has_u64(&p->config, slot) || !read_only(p, slot) ||
        !re_pe_rva2off(p->pe, (uint32_t)(slot - p->pe->image_base), &off) ||
        !re_rd64(p->code->img, off, &v.to) || !starts_func(p, v.to))
        return v;
    v.kind = RE_PTR_FUNC;
    return v;
}

static re_str_t literal(const re_ptrcall_t *p, uint64_t va) {
    uint64_t off = 0;
    re_span_t s;
    if (!read_only(p, va) || !re_pe_rva2off(p->pe, (uint32_t)(va - p->pe->image_base), &off) ||
        !re_rd_cstr(p->code->img, off, LOOKUP_MAX, &s) || s.n < 3u)
        return re_str("");
    for (size_t i = 0; i < s.n; i++) {
        char c = (char)s.p[i];
        bool word =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!word)
            return re_str("");
    }
    return re_strn((const char *)s.p, s.n);
}

static bool handled(const re_ptrcall_t *p, uint64_t va) {
    uint32_t rva = (uint32_t)(va - p->pe->image_base);
    for (unsigned depth = 0; depth < 4u; depth++) {
        re_pe_unwind_t u;
        uint64_t off = 0;
        uint8_t head = 0;
        if (!re_pe_unwind_covering(p->pe, rva, &u))
            return depth != 0;
        if (!re_pe_rva2off(p->pe, u.unwind, &off) || !re_rd8(p->code->img, off, &head) ||
            (head & 7u) == 0 || (head & 7u) > 2u || (head & 0x18u) != 0)
            return true;
        if (re_pe_unwind_is_part(&u))
            rva = u.root;
        else if (u.cold_of && u.cold_of != u.begin)
            rva = u.cold_of;
        else
            return (head & 0x20u) != 0;
    }
    return true;
}

static bool trusted(const track_t *t, uint64_t at, uint64_t from) {
    const re_ptrcall_t *p = t->p;
    long i = re_func_index_of(p->scan, at);
    const re_func_t *f;
    if (i < 0 || t->wild || p->scan->truncated ||
        (uint64_t)RE_VEC_LEN(&p->scan->edges) >= p->code->lim.edges ||
        re_func_index_of(p->scan, from) != i)
        return false;
    f = re_func_at(p->scan, (size_t)i);
    if (f->junk || (f->flags & UNSOUND) || (p->wild && p->wild[i]))
        return false;
    return !handled(p, at) && !handled(p, from);
}

static bool transfer_value(track_t *t, const re_insn_t *in, re_ptrval_t *v) {
    const re_ptrcall_t *p = t->p;
    memset(v, 0, sizeof(*v));
    if (in->has_target) {
        if (!helper_at(p, in->target, 0))
            return false;
        *v = re_ptrregs_get(&t->regs, REG_RAX);
        return true;
    }
    if (!in->is_mem) {
        *v = re_ptrregs_get(&t->regs, in->rm);
        return true;
    }
    if (!plain_slot(in))
        return true;
    *v = is_dispatch(p, in->mem) ? re_ptrregs_get(&t->regs, REG_RAX)
                                 : value_of(p, in->addr, in->mem);
    return true;
}

static void prove(track_t *t, const re_insn_t *in, const re_ptrval_t *v) {
    re_ptrsite_t s;
    if (v->kind != RE_PTR_IMPORT && v->kind != RE_PTR_FUNC && v->kind != RE_PTR_LOOKUP)
        return;
    if (v->from == in->addr ? v->kind == RE_PTR_IMPORT : !trusted(t, in->addr, v->from))
        return;
    s.at = in->addr;
    s.to = v->kind == RE_PTR_LOOKUP ? 0 : v->to;
    s.name = v->name;
    t->ok = RE_VEC_PUSH(t->out, t->p->a, s) && t->ok;
}

static void after_call(track_t *t, const re_insn_t *in, const re_ptrval_t *v) {
    re_ptrval_t arg = re_ptrregs_get(&t->regs, REG_RDX);
    re_ptrval_t got;
    bool lookup = v->kind == RE_PTR_IMPORT && re_str_eq_cstr(v->name, "GetProcAddress");
    re_ptrregs_call(&t->regs);
    if (!lookup || arg.kind != RE_PTR_ADDR)
        return;
    memset(&got, 0, sizeof(got));
    got.name = literal(t->p, arg.to);
    got.from = in->addr;
    got.kind = got.name.n ? RE_PTR_LOOKUP : RE_PTR_NONE;
    re_ptrregs_put(&t->regs, REG_RAX, &got);
}

static bool is_load(const re_insn_t *in) {
    return RE_INSN_MAP(in) == 0u && RE_INSN_OPCODE(in) == 0x8Bu && in->opsize == 8 &&
           plain_slot(in);
}

static bool is_lea(const re_insn_t *in) {
    return RE_INSN_MAP(in) == 0u && RE_INSN_OPCODE(in) == 0x8Du && in->opsize == 8 && in->rip_rel &&
           in->addrsize == 8;
}

static bool joined(const re_ptrcall_t *p, uint64_t va) {
    return re_xref_to_count(p->xs, va) != 0 || has_u64(&p->cases, va) || starts_func(p, va);
}

static void track(track_t *t, const re_insn_t *in) {
    re_ptrval_t v;
    if (in->addr != t->next || (t->regs.live && joined(t->p, in->addr)))
        re_ptrregs_clear(&t->regs);
    t->next = in->addr + in->size;
    if (in->is_call || (in->is_branch && !in->is_conditional)) {
        if (transfer_value(t, in, &v))
            prove(t, in, &v);
        if (in->is_call)
            after_call(t, in, &v);
        else
            re_ptrregs_clear(&t->regs);
        return;
    }
    if (in->is_return || in->halt != RE_HALT_NONE) {
        re_ptrregs_clear(&t->regs);
        return;
    }
    if (is_load(in)) {
        v = value_of(t->p, in->addr, in->mem);
        re_ptrregs_put(&t->regs, in->reg, &v);
        return;
    }
    if (is_lea(in)) {
        memset(&v, 0, sizeof(v));
        v.kind = starts_func(t->p, in->mem) ? RE_PTR_FUNC : RE_PTR_ADDR;
        v.to = in->mem;
        v.from = in->addr;
        re_ptrregs_put(&t->regs, in->reg, &v);
        return;
    }
    re_ptrregs_step(&t->regs, in);
}

static bool add_cases(re_ptrcall_t *p, uint64_t lo, uint64_t hi) {
    for (size_t i = 0; p->jtables && i < RE_VEC_LEN(p->jtables); i++) {
        const re_jtable_t *t = RE_VEC_PTR(p->jtables, re_jtable_t, i);
        for (uint32_t k = 0; t->at >= lo && t->at < hi && k < t->count; k++) {
            uint64_t to = re_jtable_target(p->code, t, k);
            if (!RE_VEC_PUSH(&p->cases, p->a, to))
                return false;
        }
    }
    re_vec_sort(&p->cases, cmp_u64, NULL);
    return true;
}

static bool add_joins(re_ptrcall_t *p, const re_insn_t *in, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint64_t to = in[i].has_target ? in[i].target : in[i].mem;
        if ((in[i].has_target || in[i].has_mem) && !RE_VEC_PUSH(&p->cases, p->a, to))
            return false;
    }
    return add_cases(p, in[0].addr, in[n - 1u].addr + in[n - 1u].size);
}

static bool open_jump(const re_ptrcall_t *p, const re_insn_t *in) {
    return in->is_branch && !in->is_call && !in->is_conditional && !in->has_target &&
           !in->rip_rel && !re_jtable_for(p->jtables, in->addr);
}

bool re_ptrcall_insns(re_ptrcall_t *p, const re_insn_t *in, size_t n, re_vec_t *out) {
    track_t t;
    re_vec_init(out, sizeof(re_ptrsite_t));
    if (!n || !x64_pe(p) || !p->scan || !p->xs)
        return true;
    memset(&t, 0, sizeof(t));
    t.p = p;
    t.out = out;
    t.ok = add_joins(p, in, n);
    for (size_t i = 0; i < n && !t.wild; i++)
        t.wild = open_jump(p, &in[i]);
    for (size_t i = 0; i < n; i++)
        track(&t, &in[i]);
    if (!t.ok)
        re_vec_clear(out);
    return t.ok;
}

static bool through_pointer(const re_ptrcall_t *p, const re_edge_t *e) {
    re_insn_t in;
    if (e->kind != RE_EDGE_CALL && e->kind != RE_EDGE_JUMP)
        return false;
    if (!x64_pe(p))
        return !e->has_to;
    if (e->has_to && re_code_in_code(p->code, e->to)) {
        if (!helper_at(p, e->to, 0))
            return false;
    } else if (e->has_to) {
        if (!re_code_insn(p->code, e->from, &in) || !in.rip_rel || !in.is_mem ||
            import_at(p, e->from, e->to).n ||
            (has_u64(&p->config, e->to) && !is_dispatch(p, e->to)))
            return false;
    }
    return e->kind == RE_EDGE_CALL || !helper_at(p, p->pe->image_base + e->func, 0);
}

static bool list_sites(re_ptrcall_t *p, re_vec_t *out) {
    size_t kept = 0;
    size_t n = RE_VEC_LEN(&p->scan->funcs);
    p->wild = (uint8_t *)re_arena_calloc(p->a, n + 1u, 1);
    if (!p->wild)
        return false;
    for (size_t i = 0; i < RE_VEC_LEN(&p->scan->edges); i++) {
        const re_edge_t *e = RE_VEC_PTR(&p->scan->edges, re_edge_t, i);
        re_ptrsite_t s;
        long f;
        if (!through_pointer(p, e))
            continue;
        memset(&s, 0, sizeof(s));
        s.at = e->from;
        if (!RE_VEC_PUSH(out, p->a, s))
            return false;
        if (e->kind != RE_EDGE_JUMP || e->has_to || re_jtable_for(p->jtables, e->from))
            continue;
        f = re_func_owner_of(p->scan, e);
        if (f >= 0)
            p->wild[f] = 1u;
        f = re_func_index_of(p->scan, e->from);
        if (f >= 0)
            p->wild[f] = 1u;
    }
    re_vec_sort(out, cmp_site, NULL);
    for (size_t i = 0; i < RE_VEC_LEN(out); i++) {
        re_ptrsite_t s = RE_VEC_AT(out, re_ptrsite_t, i);
        if (!kept || RE_VEC_AT(out, re_ptrsite_t, kept - 1u).at != s.at)
            *RE_VEC_PTR(out, re_ptrsite_t, kept++) = s;
    }
    re_vec_truncate(out, kept);
    return true;
}

static void track_code(track_t *t) {
    const re_code_t *c = t->p->code;
    uint64_t va = 0;
    uint64_t len = 0;
    for (uint16_t i = 0; re_code_range(c, i, &va, &len); i++) {
        uint64_t end = va + len;
        while (va < end) {
            re_insn_t in;
            if (!re_code_covered(c, va, 1) || !re_code_insn(c, va, &in) || !in.size) {
                va++;
                continue;
            }
            track(t, &in);
            va += in.size;
        }
    }
}

bool re_ptrcall_image(re_ptrcall_t *p, re_vec_t *out) {
    track_t t;
    re_vec_t proofs;
    re_vec_init(out, sizeof(re_ptrsite_t));
    if (!p->scan || !p->xs || !list_sites(p, out))
        return false;
    if (!x64_pe(p) || !RE_VEC_LEN(out))
        return true;
    memset(&t, 0, sizeof(t));
    re_vec_init(&proofs, sizeof(re_ptrsite_t));
    t.p = p;
    t.out = &proofs;
    t.ok = add_cases(p, 0, ~0ull);
    if (t.ok)
        track_code(&t);
    for (size_t i = 0; t.ok && i < RE_VEC_LEN(&proofs); i++) {
        re_ptrsite_t s = RE_VEC_AT(&proofs, re_ptrsite_t, i);
        const re_ptrsite_t *site = re_ptrcall_at(out, s.at);
        if (site)
            *RE_VEC_PTR(out, re_ptrsite_t,
                        (size_t)(site - (const re_ptrsite_t *)(void *)out->base)) = s;
    }
    return t.ok;
}

const re_ptrsite_t *re_ptrcall_at(const re_vec_t *sites, uint64_t at) {
    size_t lo = 0;
    size_t hi = RE_VEC_LEN(sites);
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        const re_ptrsite_t *s = RE_VEC_PTR(sites, re_ptrsite_t, mid);
        if (s->at == at)
            return s;
        if (s->at < at)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return NULL;
}
