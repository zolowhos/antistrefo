// re_conv32.c - calling convention of a 32-bit x86 function.
// Module: feature (C11).
// Owns: the register use masks, the stack pointer tracking, and the final decision.
// Depends: re_conv32.h, re_uses32.h. An argument is only counted when it was read, or when
//           the function's own ret says how many bytes it was given.
#include "features/code/x86/re_conv32.h"

#include <string.h>

#include "features/code/x86/re_uses32.h"

#define EAX 0u
#define ECX 1u
#define EDX 2u
#define EBX 3u
#define ESP 4u
#define EBP 5u
#define BIT(r) (1u << (r))
#define RE_ARG_BYTES 0x100 // an operand further above the return address is no argument

typedef struct {
    re_stack_t *out;
    uint32_t written; // registers written so far
    uint32_t live;    // registers read before anything wrote them
    bool open;        // still on the straight run from the entry, where live means argument
    unsigned frame;   // the register arguments are reached through, 0 while it is esp
    int32_t frame_at; // where that register points, relative to the return address
    int32_t sp;       // esp relative to the return address: 0 on entry, -4 after a push
    int32_t base;     // sp once the prologue is done, where a callee-cleaned call returns it
    bool body;        // the prologue is over
    int32_t reach;    // bytes of stack arguments read
    int32_t popped;   // the immediate of ret, -1 when no ret was seen
} conv_t;

bool re_conv32_applies(const re_code_t *c) {
    return c && c->dis && c->dis->mode == 32u;
}

static void note_slot(re_stack_t *out, int32_t d) {
    for (uint32_t i = 0; i < out->n_slots; i++)
        if (out->slots[i] == d)
            return;
    if (out->n_slots < RE_SLOT_MAX)
        out->slots[out->n_slots++] = d;
}

// How many bytes the operand covers, as far as it matters: a double fills two slots.
static int32_t span_of(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    if (RE_INSN_MAP(in) == 0u)
        return op == 0xDDu || op == 0xDCu || op == 0xDFu ? 8 : 4;
    return in->pfx == 3u && (op == 0x10u || (op >= 0x51u && op <= 0x5Fu)) ? 8 : 4;
}

// A memory operand reached through the stack or the frame, as an offset from the return
// address. Above it are the arguments, below it the locals.
static void take_operand(conv_t *k, const re_insn_t *in) {
    int32_t at;
    if (!in->is_mem || in->index != RE_REG_NONE)
        return;
    if (k->frame && in->base == k->frame)
        at = k->frame_at + (int32_t)in->disp;
    else if (in->base == ESP)
        at = k->sp + (int32_t)in->disp;
    else
        return;
    if (at < 0) {
        note_slot(k->out, at);
        return;
    }
    if (at < 4 || at > RE_ARG_BYTES)
        return;
    at += span_of(in) - 4;
    if (at > k->reach)
        k->reach = at;
}

static void set_frame(conv_t *k, unsigned reg, int32_t at) {
    k->frame = reg;
    k->frame_at = at;
    if (reg == EBP)
        k->out->uses_frame_ptr = true;
}

// The effect on esp. A constant is followed; anything else, such as an alignment, ends the
// tracking by way of the frame register that such functions always have.
static void track_sp(conv_t *k, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned digit = ((unsigned)in->modrm >> 3) & 7u;
    if (RE_INSN_MAP(in) != 0u)
        return;
    if ((op >= 0x50u && op <= 0x57u) || op == 0x68u || op == 0x6Au || (op == 0xFFu && digit == 6u))
        k->sp -= 4;
    else if ((op >= 0x58u && op <= 0x5Fu) || op == 0x8Fu)
        k->sp += 4;
    else if ((op == 0x81u || op == 0x83u) && !in->is_mem && in->rm == ESP && digit == 5u)
        k->sp -= (int32_t)in->imm;
    else if ((op == 0x81u || op == 0x83u) && !in->is_mem && in->rm == ESP && digit == 0u)
        k->sp += (int32_t)in->imm;
    else if (op == 0xC9u && k->frame == EBP)
        k->sp = k->frame_at + 4;
}

// mov reg, esp in the prologue makes reg the way to the arguments: ebp in an ordinary
// frame, ebx in one that realigns the stack for vector locals.
static void track_frame(conv_t *k, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned to;
    if (RE_INSN_MAP(in) != 0u || in->is_mem || k->frame)
        return;
    if (op == 0x8Bu && in->rm == ESP)
        to = in->reg;
    else if (op == 0x89u && in->reg == ESP)
        to = in->rm;
    else
        return;
    if (to == EBP || to == EBX)
        set_frame(k, to, k->sp);
}

// The prologue helpers of the runtime build the frame for their caller and keep ecx and
// edx: "push size; push table; call __SEH_prolog4", "push size; mov eax, handler; call
// _EH_prolog3", and "mov eax, size; call __chkstk". Told by the instruction in front.
static bool is_helper(conv_t *k, const re_code_t *c, const re_func_t *f, const re_insn_t *in) {
    re_span_t b;
    if (!k->open || in->addr - f->va > 24u || in->addr - f->va < 5u ||
        !re_code_at(c, in->addr - 5u, &b) || b.n < 5u || !in->has_target)
        return false;
    if (b.p[0] != 0x68u && b.p[0] != 0xB8u)
        return false;
    if (!k->frame && in->addr - f->va >= 7u && re_code_at(c, in->addr - 7u, &b) && b.p[0] == 0x6Au)
        set_frame(k, EBP, -4);
    return true;
}

// What a call leaves behind. When the caller does not remove what it pushed, the callee
// did, and esp is back where the prologue left it.
static void after_call(conv_t *k, const re_code_t *c, const re_insn_t *in) {
    re_insn_t next;
    unsigned op;
    k->written |= BIT(EAX) | BIT(ECX) | BIT(EDX);
    k->open = false;
    if (!re_code_insn(c, in->addr + in->size, &next))
        return;
    op = RE_INSN_OPCODE(&next);
    if (RE_INSN_MAP(&next) == 0u &&
        (op == 0x59u || ((op == 0x83u || op == 0x81u) && !next.is_mem && next.modrm == 0xC4u)))
        return;
    k->sp = k->base;
}

static void take_use(conv_t *k, const re_insn_t *in) {
    uint32_t rd = 0;
    uint32_t wr = 0;
    re_uses32(in, &rd, &wr);
    if (k->open)
        k->live |= rd & ~k->written;
    k->written |= wr;
}

static void step(conv_t *k, const re_code_t *c, const re_func_t *f, const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    bool map0 = RE_INSN_MAP(in) == 0u;
    if (!k->body && (in->is_branch || in->is_call || (map0 && op == 0x8Bu && in->is_mem))) {
        k->body = true;
        k->base = k->sp;
    }
    take_operand(k, in);
    take_use(k, in);
    track_frame(k, in);
    track_sp(k, in);
    if (in->is_call && !is_helper(k, c, f, in))
        after_call(k, c, in);
    if (in->is_return) {
        if (k->popped <= 0)
            k->popped = op == 0xC2u ? (int32_t)((uint32_t)in->imm & 0xFFFFu) : 0;
        k->sp = k->base; // what follows a ret was jumped to from the body
        k->open = false;
    }
    if (in->is_branch && !in->is_conditional)
        k->open = false;
}

// The record. The registers come first, then the stack, in the order the source had them.
static void decide(const conv_t *k, re_stack_t *out) {
    bool ecx = (k->live & BIT(ECX)) != 0;
    bool edx = (k->live & BIT(EDX)) != 0;
    uint32_t regs = ecx ? (edx ? 2u : 1u) : 0u;
    uint32_t bytes = k->popped > 0 ? (uint32_t)k->popped : (uint32_t)k->reach;
    out->n_params = regs + (bytes + 3u) / 4u;
    for (uint32_t i = 0; i < RE_CC_MAX_ARGS; i++)
        out->arg_regs[i] = (uint8_t)i;
    if (regs)
        out->cc = regs == 2u ? RE_CC_FASTCALL : RE_CC_THISCALL;
    else if (k->popped > 0)
        out->cc = RE_CC_STDCALL;
    else if (k->popped == 0)
        out->cc = RE_CC_CDECL;
    else
        out->cc = RE_CC_UNKNOWN; // it never returns, so nothing says who cleans up
    out->n_locals = out->n_slots;
}

void re_conv32_analyze(re_code_t *c, const re_func_t *f, re_stack_t *out) {
    conv_t k;
    uint64_t va = f->va;
    memset(&k, 0, sizeof(k));
    k.out = out;
    k.open = true;
    k.popped = -1;
    out->n_slots = 0;
    out->uses_frame_ptr = false;
    while (va < f->va + f->size) {
        re_insn_t in;
        if (!re_code_insn(c, va, &in))
            break;
        step(&k, c, f, &in);
        va += in.size;
    }
    decide(&k, out);
}
