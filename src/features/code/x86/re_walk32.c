// re_walk32.c - where functions begin and end in 32-bit x86 code.
// Module: feature (C11).
// Owns: the 32-bit start test, switch tables, pointer seeds, and the gap pass.
// Depends: re_walk32.h, re_pe. Never claims bytes a walk did not decode, except a switch
//           table, whose every entry was checked to point into this image's code.
#include "features/code/x86/re_walk32.h"

#include "features/pe/re_pe.h"

#define RE_X86_CASES 1024u // entries a switch table may have
#define RE_X86_REACH 4096u // bytes a jump may cross that no walk has explained
#define RE_X86_PROBE 8u    // instructions decoded before an unreached run is believed
#define RE_X86_DD_RELOC 5u // the base relocation directory
#define RE_X86_HIGHLOW 3u  // a relocation of a whole 32-bit address

bool re_x86_image(const re_code_t *c) {
    const re_pe_t *pe = re_code_pe(c);
    return pe && pe->machine == 0x014Cu && !pe->pe32plus;
}

bool re_x86_start(const re_code_t *c, uint64_t va) {
    re_span_t b;
    const uint8_t *p;
    if (!re_code_at(c, va, &b) || b.n < 5u)
        return false;
    p = b.p;
    if (p[0] == 0x8B && p[1] == 0xFF)
        p += 2; // mov edi, edi
    return p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5));
}

static bool rd32(re_span_t img, uint64_t off, uint32_t *out) {
    const uint8_t *p = img.p + off;
    if (off + 4u > img.n || off + 4u < off)
        return false;
    *out = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return true;
}

// The 32-bit value at a virtual address, wherever in the image it lies.
static bool rd32_va(const re_code_t *c, uint64_t va, uint32_t *out) {
    const re_pe_t *pe = re_code_pe(c);
    uint64_t off = 0;
    return va >= c->base && va - c->base < pe->size_of_image &&
           re_pe_rva2off(pe, (uint32_t)(va - c->base), &off) && rd32(pe->img, off, out);
}

// A table of more cases than fit a byte's worth of values is indexed through a second table
// of bytes that follows the first. Each is a case number, so a value past the last case is
// where that table ends.
static void mark_index(walk_t *w, uint64_t at, uint32_t cases) {
    for (uint32_t i = 0; i < 256u; i++) {
        re_span_t b;
        if (re_code_covered(w->code, at + i, 1) || !re_code_at(w->code, at + i, &b) || b.n == 0 ||
            b.p[0] >= cases)
            return;
        re_code_mark(w->code, at + i, 1);
    }
}

bool re_x86_switch(walk_t *w, const re_insn_t *in) {
    uint64_t table = (uint32_t)in->disp;
    uint32_t n = 0;
    bool in_code;
    if (in->raw[0] != 0xFF || in->raw[1] != 0x24 || (in->raw[2] & 0xC7u) != 0x85u)
        return false; // not jmp [reg*4 + disp32]
    in_code = re_code_in_code(w->code, table);
    for (; n < RE_X86_CASES; n++) {
        uint32_t to = 0;
        uint64_t at = table + (uint64_t)n * 4u;
        if (!rd32_va(w->code, at, &to) || !re_code_in_code(w->code, to))
            break;
        if (in_code && (re_code_covered(w->code, at, 4) || !re_code_mark(w->code, at, 4)))
            break;
        if (!re_code_covered(w->code, to, 1))
            re_walk_push(w->a, &w->blocks, to);
    }
    if (in_code && n >= 2u)
        mark_index(w, table + (uint64_t)n * 4u, n);
    return n >= 2u;
}

static bool is_queued(const walk_t *w, uint64_t va) {
    uint64_t idx = 0;
    return w->queued && re_code_index(w->code, va, &idx) && idx < w->code->n_code &&
           (w->queued[idx >> 6] >> (idx & 63u) & 1u) != 0;
}

bool re_x86_stops(const walk_t *w, const re_func_t *f, const re_insn_t *in) {
    uint64_t next = in->addr + in->size;
    re_span_t b;
    if (next != f->va && is_queued(w, next))
        return true;
    return in->is_call && re_code_at(w->code, next, &b) && b.n > 0 && b.p[0] == 0xCC;
}

static int cmp_u64(const void *a, const void *b, void *ctx) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    (void)ctx;
    return (x > y) - (x < y);
}

// Whether a function can start at va, judged by the bytes there or by what ends before it:
// padding, or the ret of the function in front.
static bool follows_end(const re_code_t *c, uint64_t va) {
    re_span_t b;
    if (re_x86_start(c, va))
        return true;
    if (!re_code_at(c, va - 3u, &b) || b.n < 4u || b.p[3] == 0xCC || b.p[3] == 0x90)
        return false;
    return b.p[2] == 0xCC || b.p[2] == 0x90 || b.p[2] == 0xC3 || (b.p[0] == 0xC2 && b.p[2] == 0);
}

void re_x86_later(walk_t *w, const re_insn_t *in, uint64_t target) {
    re_span_t b;
    bool tail = !in->is_conditional;
    // The frame is gone when pop ebp or leave comes first, so nothing of this function can
    // follow the jump.
    if (tail && re_code_at(w->code, in->addr - 1u, &b) && b.n > 0 &&
        (b.p[0] == 0x5D || b.p[0] == 0xC9)) {
        re_walk_queue(w, target);
        return;
    }
    re_walk_push(w->a, &w->later, target << 1 | (tail ? 1u : 0u));
}

// Whether a target past everything walked so far still belongs to this function: nothing
// between here and there may be the start of another one. An unconditional jump there also
// must not land where a function could begin, since that is what a tail call looks like.
static bool reaches(const walk_t *w, uint64_t hi, uint64_t to, bool tail) {
    if (to - hi > RE_X86_REACH || (tail && follows_end(w->code, to)))
        return false;
    for (uint64_t at = hi; at <= to; at++)
        if (is_queued(w, at) || re_x86_start(w->code, at))
            return false;
    return true;
}

static bool belongs(const walk_t *w, uint64_t hi, uint64_t to, bool tail) {
    if (to > hi)
        return reaches(w, hi, to, tail);
    return !is_queued(w, to) && !(tail && re_x86_start(w->code, to));
}

bool re_x86_settle(walk_t *w, uint64_t hi) {
    size_t n = RE_VEC_LEN(&w->later);
    size_t keep = 0;
    bool any = false;
    re_vec_sort(&w->later, cmp_u64, NULL); // the nearest first: each one walked moves hi
    for (size_t i = 0; i < n; i++) {
        uint64_t e = *RE_VEC_PTR(&w->later, uint64_t, i);
        uint64_t to = e >> 1;
        if (re_code_covered(w->code, to, 1))
            continue;
        if (to > hi && any) { // hi is about to move, so judge this one next time
            *RE_VEC_PTR(&w->later, uint64_t, keep++) = e;
        } else if (belongs(w, hi, to, (e & 1u) != 0)) {
            re_walk_push(w->a, &w->blocks, to);
            any = true;
        } else {
            re_walk_queue(w, to);
        }
    }
    re_vec_truncate(&w->later, keep);
    return any;
}

// One place the loader adjusts. In code it is noted, so that an instruction can tell an
// address from a number; in data it is a pointer, and one to code is worth following.
static void take_reloc(walk_t *w, uint64_t at) {
    uint64_t idx = 0;
    uint32_t v = 0;
    if (re_code_index(w->code, at, &idx)) {
        if (idx < w->code->n_code)
            w->fixed[idx >> 6] |= (uint64_t)1 << (idx & 63u);
    } else if (rd32_va(w->code, at, &v) && re_code_in_code(w->code, v)) {
        re_walk_push(w->a, &w->ptrs, v);
    }
}

// Every address the loader would have to adjust, so every pointer the image holds and
// nothing that only looks like one. Pages outside the image end the read.
static void read_relocs(walk_t *w, const re_pe_t *pe) {
    size_t words = (size_t)((w->code->n_code + 63u) / 64u);
    uint64_t off = 0;
    uint32_t left;
    if (pe->n_dirs <= RE_X86_DD_RELOC || !pe->dd_rva[RE_X86_DD_RELOC] ||
        !re_pe_rva2off(pe, pe->dd_rva[RE_X86_DD_RELOC], &off))
        return;
    w->fixed = (uint64_t *)re_arena_calloc(w->a, words, sizeof(uint64_t));
    if (!w->fixed)
        return;
    left = pe->dd_size[RE_X86_DD_RELOC];
    while (left >= 8u) {
        uint32_t page = 0;
        uint32_t size = 0;
        if (!rd32(pe->img, off, &page) || !rd32(pe->img, off + 4u, &size) || size < 8u ||
            size > left)
            break;
        for (uint32_t i = 8; i + 2u <= size && off + i + 2u <= pe->img.n; i += 2u) {
            uint32_t e = (uint32_t)pe->img.p[off + i] | ((uint32_t)pe->img.p[off + i + 1] << 8);
            if (e >> 12 == RE_X86_HIGHLOW)
                take_reloc(w, w->code->base + page + (e & 0xFFFu));
        }
        off += size;
        left -= size;
    }
}

static bool in_image(const re_code_t *c, uint64_t va) {
    return re_pe_section_at_rva(re_code_pe(c), (uint32_t)(va - c->base)) != NULL && va > c->base;
}

// The four bytes at the end of an instruction that ends in a 32-bit immediate.
static bool imm32(const re_insn_t *in, uint32_t *v) {
    const uint8_t *p = in->raw + in->size - 4u;
    if (in->opsize != 4u || in->size < 5u || in->imm == 0)
        return false;
    *v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return *v == (uint32_t)in->imm;
}

// Where the relocations inside an instruction are, or without any, which of its two
// numbers fall in a section of the image.
static unsigned addresses(const walk_t *w, const re_insn_t *in, uint64_t *out) {
    uint64_t idx = 0;
    uint32_t v = 0;
    unsigned n = 0;
    if (w->fixed && re_code_index(w->code, in->addr, &idx)) {
        for (unsigned i = 1; i + 4u <= in->size && n < RE_X86_REFS; i++)
            if ((w->fixed[(idx + i) >> 6] >> ((idx + i) & 63u) & 1u) != 0 &&
                rd32_va(w->code, in->addr + i, &v))
                out[n++] = v;
        return n;
    }
    if (in->is_mem && in_image(w->code, (uint32_t)in->disp))
        out[n++] = (uint32_t)in->disp;
    if (imm32(in, &v) && in_image(w->code, v))
        out[n++] = v;
    return n;
}

unsigned re_x86_refs(walk_t *w, const re_insn_t *in, uint64_t out[RE_X86_REFS]) {
    unsigned n;
    if (in->is_call || in->is_branch)
        return 0; // the operand is the transfer's own target, not a data use
    n = addresses(w, in, out);
    for (unsigned i = 0; i < n; i++)
        if (re_code_in_code(w->code, out[i]) && (w->fixed || re_x86_start(w->code, out[i])))
            re_walk_push(w->a, &w->ptrs, out[i]);
    return n;
}

void re_x86_calls(walk_t *w) {
    uint64_t va = 0;
    uint64_t len = 0;
    read_relocs(w, re_code_pe(w->code));
    for (uint16_t r = 0; re_code_range(w->code, r, &va, &len); r++) {
        re_span_t b;
        if (!re_code_at(w->code, va, &b))
            continue;
        for (uint64_t i = 0; i + 5u <= len && i + 5u <= b.n; i++) {
            uint32_t d = 0;
            uint64_t to;
            if (b.p[i] != 0xE8 || !rd32(b, i + 1u, &d))
                continue;
            to = (uint32_t)(va + i + 5u + d);
            if (re_code_in_code(w->code, to) && follows_end(w->code, to))
                re_walk_queue(w, to);
        }
    }
}

static void scan_pointers(walk_t *w, const re_pe_t *pe, re_vec_t *out) {
    for (uint16_t i = 0; i < pe->n_sec; i++) {
        const re_pe_section_t *s = &pe->sec[i];
        uint32_t bytes = s->rsize < s->vsize ? s->rsize : s->vsize;
        if ((s->chars & (RE_SEC_EXEC | RE_SEC_CODE)) != 0)
            continue;
        for (uint32_t k = 0; k + 4u <= bytes; k += 4u) {
            uint32_t v = 0;
            if (rd32(pe->img, (uint64_t)s->rptr + k, &v) && re_code_in_code(w->code, v) &&
                re_x86_start(w->code, v))
                re_walk_push(w->a, out, v);
        }
    }
}

void re_x86_pointers(walk_t *w) {
    if (!w->fixed)
        scan_pointers(w, re_code_pe(w->code), &w->ptrs);
    // In address order, so that a function is walked before the cases of its switch and the
    // handlers inside it, which data also points at. A walk can add more, so go round again.
    while (RE_VEC_LEN(&w->ptrs) > 0) {
        re_vec_t now = w->ptrs;
        re_vec_init(&w->ptrs, sizeof(uint64_t));
        re_vec_sort(&now, cmp_u64, NULL);
        for (size_t i = 0; i < RE_VEC_LEN(&now) && (uint64_t)i < w->code->lim.ptr_seeds; i++) {
            uint64_t va = *RE_VEC_PTR(&now, uint64_t, i);
            if (re_code_covered(w->code, va, 1))
                continue;
            re_walk_queue(w, va);
            re_walk_drain(w, 0);
        }
    }
}

// A run is believed to be code when it decodes for a while without meeting covered bytes,
// and does not open with something no compiler emits first.
static bool plausible(const walk_t *w, uint64_t at) {
    uint64_t va = at;
    for (uint32_t k = 0; k < RE_X86_PROBE; k++) {
        re_insn_t in;
        if (re_code_covered(w->code, va, 1) || !re_code_insn(w->code, va, &in))
            return false;
        if (k == 0 && (in.raw[0] == 0x00u || in.raw[0] == 0xFFu))
            return in.raw[0] == 0xFFu && in.raw[1] == 0x35u; // push [global]
        if (in.is_return || (in.is_branch && !in.is_conditional))
            return true;
        va += in.size;
    }
    return true;
}

static uint64_t next_open(const re_code_t *c, uint64_t at, uint64_t end) {
    for (; at < end; at++) {
        re_span_t b;
        if (re_code_covered(c, at, 1))
            continue;
        if (!re_code_at(c, at, &b) || b.n == 0 ||
            (b.p[0] != 0xCCu && b.p[0] != 0x90u && b.p[0] != 0x00u))
            break;
    }
    return at;
}

void re_x86_gaps(walk_t *w) {
    uint64_t va = 0;
    uint64_t len = 0;
    for (uint16_t r = 0; re_code_range(w->code, r, &va, &len) && !w->truncated; r++) {
        uint64_t end = va + len;
        uint64_t at = next_open(w->code, va, end);
        while (at < end && !w->truncated && !re_walk_over_budget(w)) {
            re_func_t f;
            if (!re_code_hostile(w->code, at) && plausible(w, at)) {
                re_walk_func(w, at, &f);
                if (f.n_insns > 0 && re_walk_keep(w, &f))
                    re_walk_drain(w, 0);
            } else {
                // Not a head. The next prologue in this run may still be one.
                while (++at < end && !re_code_covered(w->code, at, 1) && !re_x86_start(w->code, at))
                    ;
            }
            at = next_open(w->code, at, end);
        }
    }
}
