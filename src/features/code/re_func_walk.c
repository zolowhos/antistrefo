// re_func_walk.c - the recursive descent over one function's decoded control flow.
// Module: feature (C11).
// Owns: the block walk, the junk resync, edge recording, and the frame size.
// Depends: re_func_priv.h and re_code. Split from re_func.c, which now holds only
// the seeding passes; the seam between them is re_func_priv.h and nothing else.
#include "features/code/re_func_priv.h"

#include "features/code/x86/re_walk32.h"
#include "features/pe/re_pe.h"

// How far the walk scans for the next decodable byte after one it cannot decode.
// Bounded because an unbounded scan is a decode of the whole section, and a
// function that needs more than this is not one the recovery can honestly claim.
#define RE_JUNK_MAX 16u

// Everything about the body being walked that is not part of its record. The
// pending-block list lives on walk_t so its capacity is reused across functions.
typedef struct {
    size_t cursor;
    uint64_t hi;   // highest address walked, plus the length of what was there
    uint64_t end;  // the compiler's declared end, 0 when it declared none
    uint64_t halt; // end of the highest halting instruction seen, 0 when none
    uint64_t blo;  // the lowest and the highest address a branch names
    uint64_t bhi;
    bool leaves; // a jump goes through a register or an import slot
    bool cut;    // the walk met bytes it could not explain and stopped there
} fnwalk_t;

void re_walk_push(re_arena_t *a, re_vec_t *v, uint64_t x) {
    RE_VEC_PUSH(v, a, x);
}

void re_walk_queue(walk_t *w, uint64_t va) {
    uint64_t idx;
    uint64_t bit;
    if (!re_code_index(w->code, va, &idx) || idx >= w->code->n_code)
        return;
    if (re_code_hostile(w->code, va))
        return;
    if (w->queued) {
        bit = (uint64_t)1 << (idx & 63u);
        if (w->queued[idx >> 6] & bit)
            return;
        w->queued[idx >> 6] |= bit;
    }
    re_walk_push(w->a, w->queue, va);
}

bool re_walk_over_budget(walk_t *w) {
    uint64_t max = w->code->lim.mem_max;
    if (max == RE_LIM_NONE || (uint64_t)w->a->total <= max)
        return false;
    w->partial = true;
    return true;
}

static void add_edge(walk_t *w, uint64_t from, uint64_t to, uint8_t kind, bool has_to) {
    re_edge_t e;
    if ((uint64_t)RE_VEC_LEN(w->edges) >= w->code->lim.edges) {
        w->partial = true;
        return;
    }
    e.from = from;
    e.to = to;
    e.kind = kind;
    e.has_to = has_to;
    e.func = w->self;
    RE_VEC_PUSH(w->edges, w->a, e);
}

// A block worth walking: bytes nobody claimed, or, in the deep tier, claimed bytes
// where no instruction starts, which is an instruction overlapping another one.
static bool want_block(const walk_t *w, uint64_t va) {
    if (!re_code_covered(w->code, va, 1))
        return true;
    return w->code->starts && !re_code_is_start(w->code, va);
}

bool re_walk_looks_like_start(const re_code_t *c, uint64_t va) {
    re_span_t b;
    const uint8_t *p;
    if (!re_code_at(c, va, &b) || b.n < 4)
        return false;
    p = (const uint8_t *)b.p;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && (p[3] == 0xFA || p[3] == 0xFB))
        return true; // endbr64 or endbr32
    if (p[0] == 0x55)
        return true; // push rbp
    if (p[0] == 0x48 && p[1] == 0x89 && p[2] == 0xE5)
        return true; // mov rbp, rsp
    if (p[0] == 0x48 && p[1] == 0x83 && p[2] == 0xEC)
        return true; // sub rsp, imm8
    if (p[0] == 0x48 && p[1] == 0x81 && p[2] == 0xEC)
        return true; // sub rsp, imm32
    return false;
}

// The stack a function reserves. Only a sub rsp inside the prologue window
// counts, and the window is counted in instructions this function actually walked
// rather than in bytes, so a frame size can never be read out of the next
// function when this one is short.
static bool sub_rsp(const re_insn_t *in, uint32_t *out) {
    if (in->insn_id != 0x0081 && in->insn_id != 0x0083)
        return false;
    if (in->modrm != 0xEC)
        return false;
    if (in->imm <= 0 || in->imm >= 65536)
        return false;
    *out = (uint32_t)in->imm;
    return true;
}

// A data reference is a RIP relative operand, or a wide immediate that looks like
// an address in this image. Both are how code reaches strings, jump tables and
// import addresses, and neither is a control flow edge, so they are recorded
// separately or a caller asking "what does this function touch" sees nothing.
static bool data_ref(const re_code_t *c, const re_insn_t *in) {
    if (in->is_call || in->is_branch)
        return false; // the operand is the transfer's own target, not a data use
    if (in->has_mem)
        return true;
    // A file linked at zero is moved when loaded, so a plain number in it is never an address.
    return c->base && in->opsize == 8 && in->imm > 0xFFFF && (uint64_t)in->imm >= c->base;
}

// The address the compiler declared as this function's end, or 0 when nothing
// declares one. A walk that runs past the declared end is how the next function's
// body ends up inside this function's record, and the unwind table is the only
// statement of where a function stops that is not an inference.
static uint64_t elf_end(const re_code_t *c, uint64_t start) {
    re_image_bound_t b;
    if (!c->image || !re_image_bound_covering(c->image, start, &b))
        return 0;
    if (b.va != start || b.end <= start)
        return 0;
    return b.end;
}

static uint64_t declared_end(walk_t *w, uint64_t start) {
    re_pe_unwind_t u;
    if (!re_code_pe(w->code))
        return elf_end(w->code, start);
    if (!re_pe_unwind_covering(re_code_pe(w->code), (uint32_t)(start - w->code->base), &u))
        return 0;
    if (w->code->base + u.begin != start || u.end <= u.begin || re_pe_unwind_is_part(&u))
        return 0;
    return w->code->base + re_pe_unwind_fn_end(&u);
}

// Skip over bytes that do not decode. They are data the compiler left inside a
// function - a jump table, a string, an alignment fill - and the honest move is
// to count them and resume at the first address that decodes again. Returns 0
// when nothing decodes inside the bound, which ends the function there.
static uint64_t skip_junk(walk_t *w, uint64_t va, uint64_t bound, uint32_t *junk) {
    re_insn_t in;
    for (uint64_t k = 1; k <= (uint64_t)RE_JUNK_MAX; k++) {
        if (bound && va + k >= bound)
            break;
        if (!re_code_in_code(w->code, va + k))
            break;
        w->decodes++;
        if (re_code_insn(w->code, va + k, &in)) {
            *junk += (uint32_t)k;
            return va + k;
        }
    }
    return 0;
}

// A branch into the middle of an instruction somebody else already walked. The
// decode at the target succeeds, which is why this cannot be told from an
// ordinary boundary by the covered bit alone; its bytes being covered is the
// difference, and it is what a target in the middle of a long instruction looks
// like. A target that does not decode at all is the same fact.
static bool mid_insn(const re_code_t *c, uint64_t va) {
    re_insn_t in;
    if (!re_code_insn(c, va, &in))
        return true;
    return re_code_covered(c, va, in.size);
}

// One direct transfer, and what to do about it. The distinction that matters is
// conditional against unconditional: a conditional branch target is another block
// of this same function, while an unconditional jmp is a tail call into a
// different function and its target must go to the function queue instead.
// Treating the second as a block is how one function ends up reporting another
// function's instructions as its own.
//
// A transfer through a RIP relative operand names its target too. That form is how
// a driver calls a Windows API, through the import slot, and calling it indirect
// would throw away the single most useful fact about the reference.
static bool other_unwind(const walk_t *w, const re_func_t *f, uint64_t target) {
    re_pe_unwind_t u;
    uint32_t rva = (uint32_t)(target - w->code->base);
    if (!re_code_pe(w->code))
        return false;
    return re_pe_unwind_covering(re_code_pe(w->code), rva, &u) &&
           w->code->base + re_pe_unwind_fn_begin(&u) != f->va;
}

// A jump that stays inside the extent a Linux file records for this function is no tail
// call. It matters where the walk stopped at its limit and the target was never reached.
static bool own_bound(const re_code_t *c, const re_func_t *f, uint64_t target) {
    re_image_bound_t b;
    return !re_code_pe(c) && target != f->va && re_image_bound_covering(c->image, target, &b) &&
           b.va == f->va;
}

// An unresolved transfer is still a fact about the function: a call through a register
// cannot be resolved, and an indirect jump is a dispatch. Both are recorded so the report
// can say so out loud.
static void open_edge(walk_t *w, const re_insn_t *in, re_func_t *f, uint8_t kind) {
    add_edge(w, in->addr, 0, kind, false);
    f->open_edges++;
    if (in->is_call) {
        f->n_calls++;
        return;
    }
    f->n_jumps++;
    f->flags |= RE_FUNC_JTABLE;
    if (!f->dispatch)
        f->dispatch = in->addr;
}

static void take_edge(walk_t *w, const re_insn_t *in, re_func_t *f) {
    uint8_t kind = RE_EDGE_NONE;
    uint64_t target = in->has_target ? in->target : (in->has_mem ? in->mem : 0);
    bool have = in->has_target || in->has_mem;
    if (w->x86) {
        uint64_t refs[RE_X86_REFS];
        for (unsigned i = re_x86_refs(w, in, refs); i-- > 0;)
            add_edge(w, in->addr, refs[i], RE_EDGE_DATA, true);
    } else if (data_ref(w->code, in)) {
        add_edge(w, in->addr, in->has_mem ? in->mem : (uint64_t)in->imm, RE_EDGE_DATA, true);
    }
    if (in->is_call)
        kind = RE_EDGE_CALL;
    else if (in->is_branch)
        kind = in->is_conditional ? RE_EDGE_COND : RE_EDGE_JUMP;
    if (kind == RE_EDGE_NONE)
        return;
    if (!have) {
        open_edge(w, in, f, kind);
        return;
    }
    add_edge(w, in->addr, target, kind, true);
    if (in->is_call)
        f->n_calls++;
    else
        f->n_jumps++;
    if (!re_code_in_code(w->code, target)) {
        // A call through an import slot lands in data, not code, and that is
        // expected rather than a call that left the image.
        if (!in->has_mem)
            f->flags |= RE_FUNC_EXTERNAL;
        return;
    }
    if (w->x86 && !in->is_call && target > f->va) {
        re_x86_later(w, in, target);
        return;
    }
    if (in->is_call || (!in->is_conditional && !own_bound(w->code, f, target))) {
        re_walk_queue(w, target);
        return;
    }
    if (want_block(w, target)) {
        if (other_unwind(w, f, target))
            re_walk_queue(w, target);
        else
            re_walk_push(w->a, &w->blocks, target);
    }
    // The bytes are claimed and the target is not on a boundary. Inside this
    // function's own body that is a branch into a mis-decoded stretch, which is a
    // decode problem; outside it two records share bytes, which is the overlap
    // worth reporting. The edge is already recorded and the walk does not descend,
    // because descending would let this function claim instructions that another
    // one already reported.
    else if (!(target >= f->va && target < f->va + f->size) && mid_insn(w->code, target))
        f->flags |= RE_FUNC_OVERLAP;
}

// Everything the record starts out as. A record that is only partly initialised
// reports whatever was in the memory behind it, and the field that was left out is
// always the one that matters, so all of them are set here.
static void start_func(fnwalk_t *s, walk_t *w, uint64_t start, re_func_t *f) {
    s->cursor = 0;
    s->hi = start;
    s->halt = 0;
    s->blo = start;
    s->bhi = start;
    s->leaves = false;
    s->cut = false;
    // Clear length only: keep the buffer so the next function does not pay for
    // another grow-array abandoned in the arena.
    re_vec_clear(&w->blocks);
    re_walk_push(w->a, &w->blocks, start);
    s->end = declared_end(w, start);
    f->va = start;
    f->dispatch = 0;
    f->rva = (uint32_t)(start - w->code->base);
    w->self = f->rva;
    f->n_insns = 0;
    f->n_calls = 0;
    f->n_jumps = 0;
    f->junk = 0;
    f->open_edges = 0;
    f->flags = 0;
    f->name = re_str("");
    f->module = re_str("");
    f->frame_size = 0;
    f->size = 0;
    f->out_edges = 0;
}

// One block: decode at va and either record the instruction, skip the bytes that
// do not decode, or note that the walk could go no further.
static void enqueue_block(walk_t *w, uint64_t next) {
    // Already-covered fall-through is common on rejoins; pushing it still grows
    // the block list and was a major arena cost on large images.
    if (want_block(w, next))
        re_walk_push(w->a, &w->blocks, next);
}

// Take the instruction's bytes for this function. Covered bytes end the block, except
// in the deep tier when no instruction starts here: that is an instruction hidden
// inside another one, and walking it is how an anti-disassembly jump is followed.
static bool claim_insn(walk_t *w, const re_insn_t *in, re_func_t *f) {
    if (re_code_covered(w->code, in->addr, in->size)) {
        if (!w->code->starts || re_code_is_start(w->code, in->addr))
            return false;
        f->flags |= RE_FUNC_OBFUSCATED;
        w->n_tricks++;
    } else {
        re_code_mark(w->code, in->addr, in->size);
    }
    re_code_set_start(w->code, in->addr);
    f->n_insns++;
    return true;
}

// A transfer the trick recognisers rewrote. A jump that always lands somewhere is a
// block of this function; a branch that is never taken is not a branch at all.
static bool flow_trick(walk_t *w, re_func_t *f, const re_insn_t *in) {
    uint64_t to = 0;
    int t = w->tricks ? re_trick_step(w, in, &to) : RE_TRICK_NONE;
    if (t == RE_TRICK_NONE)
        return false;
    f->flags |= RE_FUNC_OBFUSCATED;
    w->n_tricks++;
    if (t == RE_TRICK_FALL) {
        enqueue_block(w, in->addr + in->size);
        return true;
    }
    add_edge(w, in->addr, to, RE_EDGE_JUMP, true);
    f->n_jumps++;
    if (re_code_in_code(w->code, to) && want_block(w, to))
        re_walk_push(w->a, &w->blocks, to);
    return true;
}

// A symbol or an FDE that starts here is another function. Falling into it is
// how one recovered body swallows the next.
static bool next_is_foreign(const re_code_t *c, uint64_t next, uint64_t self) {
    const re_image_sym_t *s;
    re_image_bound_t b;
    if (!c->image || next == self)
        return false;
    s = re_image_symbol_at(c->image, next);
    if (s && s->kind == 1 && s->va == next)
        return true;
    return re_image_bound_covering(c->image, next, &b) && b.va == next;
}

// Where the body's branches go, to be held against its extent once that is known.
static void note_branch(fnwalk_t *s, const re_insn_t *in) {
    if (!in->is_branch || in->is_call)
        return;
    if (!in->has_target)
        s->leaves = true;
    else if (in->target < s->blo)
        s->blo = in->target;
    else if (in->target > s->bhi)
        s->bhi = in->target;
}

static void flow_insn(walk_t *w, fnwalk_t *s, re_func_t *f, const re_insn_t *in) {
    uint64_t next = in->addr + in->size;
    if (flow_trick(w, f, in))
        return;
    if (next_is_foreign(w->code, next, f->va))
        return;
    if (in->is_return)
        f->flags |= RE_FUNC_RET;
    // A trap is also padding, so the walk goes on past one; a stop ends the block.
    if (in->halt)
        s->halt = next;
    note_branch(s, in);
    take_edge(w, in, f);
    if (w->x86 &&
        ((in->is_branch && !in->has_target && re_x86_switch(w, in)) || re_x86_stops(w, f, in)))
        return;
    // A declared end beats the first ret. The bytes after it belong to this
    // function until the compiler's end, and stopping here is how a filter
    // that has its own unwind entry gets merged into the parent.
    if (s->end && next < s->end && in->halt != RE_HALT_STOP)
        enqueue_block(w, next);
    else if (!in->is_return && in->halt != RE_HALT_STOP && !(in->is_branch && !in->is_conditional))
        enqueue_block(w, next);
}

static void walk_block(walk_t *w, fnwalk_t *s, re_func_t *f, uint64_t va) {
    re_insn_t in;
    uint32_t frame = 0;
    if (s->end && va >= s->end)
        return; // the declared end of this function, not the next one's body
    if (re_code_hostile(w->code, va)) {
        s->cut = true; // packed or encrypted bytes decode as noise; never walk them
        f->flags |= RE_FUNC_SUSPECT;
        return;
    }
    w->decodes++;
    if (!re_code_insn(w->code, va, &in)) {
        uint64_t next = skip_junk(w, va, s->end, &f->junk);
        if (!next) {
            s->cut = true;
            return;
        }
        if (next > s->hi)
            s->hi = next;
        f->flags |= RE_FUNC_JUNK;
        enqueue_block(w, next);
        return;
    }
    if (!claim_insn(w, &in, f))
        return;
    if (va + in.size > s->hi)
        s->hi = va + in.size;
    // The extent so far, so a transfer can tell a branch into this function's own
    // body from one into bytes another function claimed.
    f->size = (uint32_t)(s->hi - f->va);
    if (s->end > f->va)
        f->size = (uint32_t)(s->end - f->va);
    if (f->n_insns <= 12 && f->frame_size == 0 && sub_rsp(&in, &frame))
        f->frame_size = frame;
    flow_insn(w, s, f, &in);
}

// The instruction ceiling, and in the deep tier the decode budget, which also counts
// the junk skips a body of garbage spends without ever adding an instruction.
static bool over_limits(const walk_t *w, const re_func_t *f) {
    if ((uint64_t)f->n_insns >= w->code->lim.insns)
        return true;
    return w->decodes >= w->code->lim.decode_budget;
}

// What the record says once the walk is over: its extent, whether it was cut short,
// whether it is a thunk, and whether it can return at all.
static void finish_func(walk_t *w, fnwalk_t *s, re_func_t *f) {
    uint64_t end = s->end > s->hi ? s->end : s->hi;
    f->size = (uint32_t)(s->hi - f->va);
    // Truncation is the instruction ceiling and nothing else. Stopping with blocks
    // pending because they lie past the declared end is the walk having finished
    // the function, and calling that truncation marked three quarters of a system
    // image as cut short.
    if (s->cursor < RE_VEC_LEN(&w->blocks) && over_limits(w, f)) {
        f->flags |= RE_FUNC_TRUNC;
        if (w->code->lim.deep)
            w->partial = true;
    }
    // A body that is little more than a jump is a thunk: a jump through the
    // import table, or a tail call the compiler left in place.
    if (f->n_insns <= 2 && f->n_jumps >= 1)
        f->flags |= RE_FUNC_THUNK;
    // The body ends on a halting instruction, no path returned, and the walk ended
    // on its own rather than by running into bytes it could not explain. A branch out
    // of the body is a way back to the caller, because whatever it reaches can return,
    // and the padding after a tail call is a halting instruction too.
    if (s->halt && s->halt == s->hi && !s->cut && !s->leaves && s->blo >= f->va && s->bhi < end &&
        !(f->flags & (RE_FUNC_RET | RE_FUNC_TRUNC | RE_FUNC_JTABLE)))
        f->flags |= RE_FUNC_NORETURN;
    re_vec_clear(&w->blocks);
}

void re_walk_func(walk_t *w, uint64_t start, re_func_t *f) {
    fnwalk_t s;
    start_func(&s, w, start, f);
    w->decodes = 0;
    do {
        while (s.cursor < RE_VEC_LEN(&w->blocks) && !over_limits(w, f)) {
            uint64_t va = *(const uint64_t *)RE_VEC_PTR(&w->blocks, uint64_t, s.cursor);
            s.cursor++;
            walk_block(w, &s, f, va);
        }
    } while (w->x86 && re_x86_settle(w, s.hi) && !over_limits(w, f));
    finish_func(w, &s, f);
}
