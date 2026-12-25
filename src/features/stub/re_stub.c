// re_stub.c - what a function of a few instructions is, read from those instructions.
// Module: feature (C11).
// Owns: the system call, thunk and import stub shapes, and naming EH pieces.
// Depends: re_stub.h, re_eh_piece.h. A shape that is not complete names nothing.
#include "features/stub/re_stub.h"

#include "features/eh/re_eh_piece.h"

#include <string.h>

// A wrapper around one system call: the call, the error path, and in glibc the check for
// another thread. A larger function does more than wrap.
#define STUB_WRAP_BYTES 176u
#define STUB_NAME_MAX 512u
#define STUB_CHAIN 4u

typedef struct {
    re_code_t *c;
    re_fscan_t *scan;
    re_arena_t *a;
    const re_image_t *im;
    size_t named;
} stub_t;

static void set_name(stub_t *s, re_func_t *f, const re_strbuf_t *sb, const char *module) {
    if (sb->len == 0 || sb->len > STUB_NAME_MAX)
        return;
    f->name = re_strn(re_arena_strndup(s->a, sb->p, sb->len), sb->len);
    f->module = re_str(module);
    s->named++;
}

static re_func_t *func_at(const stub_t *s, uint64_t va) {
    long i = re_func_index_of(s->scan, va);
    re_func_t *f = i < 0 ? NULL : RE_VEC_PTR(&s->scan->funcs, re_func_t, (size_t)i);
    return f && f->va == va ? f : NULL;
}

static bool jump_stub(stub_t *s, re_func_t *f, unsigned depth);

// The name of the function at va as every view shows it. A thunk of a thunk is named from
// the far end, so the near one is not left with an address for a name.
static void put_func(stub_t *s, re_strbuf_t *sb, uint64_t va, unsigned depth) {
    re_func_t *f = func_at(s, va);
    if (f && !f->name.n && depth < STUB_CHAIN)
        (void)jump_stub(s, f, depth + 1u);
    if (f && f->name.n)
        re_strbuf_put_re_str(sb, f->name);
    else
        re_strbuf_appendf(sb, "sub_%llX", (unsigned long long)va);
}

// mov eax, imm32 (B8), xor eax, eax and xor r32, r32 forms of it (31 C0, 33 C0).
static bool loads_number(const re_insn_t *in, uint32_t *number) {
    if (RE_INSN_MAP(in) != 0)
        return false;
    if (RE_INSN_OPCODE(in) == 0xB8u && (in->rex & 1u) == 0) {
        *number = (uint32_t)in->imm;
        return true;
    }
    if ((RE_INSN_OPCODE(in) == 0x31u || RE_INSN_OPCODE(in) == 0x33u) && in->modrm == 0xC0u &&
        (in->rex & 5u) == 0) {
        *number = 0;
        return true;
    }
    return false;
}

// The common ways a compiler writes something other than a constant to eax or rax: a load,
// a move, an address, or a pop into it.
static bool loads_other(const re_insn_t *in) {
    unsigned op = RE_INSN_OPCODE(in);
    bool to_reg = in->has_modrm && in->reg == 0;
    if (RE_INSN_MAP(in) == 1u)
        return to_reg && ((op >= 0x40u && op <= 0x4Fu) || (op & 0xF6u) == 0xB6u);
    if (RE_INSN_MAP(in) != 0)
        return false;
    if (op == 0x58u)
        return (in->rex & 1u) == 0;
    if (op == 0x89u)
        return in->modrm >= 0xC0u && in->rm == 0;
    return to_reg && (op == 0x8Bu || op == 0x8Du || op == 0x63u);
}

// The instruction that enters the kernel: syscall, sysenter or int 0x2E, and in a 32-bit
// program on 64-bit Windows the call through edx or fs:[0xC0] that switches modes.
static bool enters_kernel(const stub_t *s, const re_insn_t *in, const re_insn_t *prev) {
    bool two = RE_INSN_MAP(in) == 1u;
    unsigned op = RE_INSN_OPCODE(in);
    if (two && op == 0x05u)
        return true;
    if (s->c->dis->mode != 32u)
        return false;
    if ((two && op == 0x34u) || (!two && op == 0xCDu && (in->imm & 0xFF) == 0x2E))
        return true;
    if (two || op != 0xFFu)
        return false;
    if (in->modrm == 0xD2u || in->modrm == 0x12u) // call edx, call [edx]
        return RE_INSN_MAP(prev) == 0 && RE_INSN_OPCODE(prev) == 0xBAu;
    return in->raw[0] == 0x64u && in->is_mem && (uint32_t)in->disp == 0xC0u;
}

// True when every system call in the function is given the same number, which is what
// separates a wrapper from a function that happens to make a call or two.
static bool one_number(stub_t *s, const re_func_t *f, uint32_t *number) {
    re_insn_t in;
    re_insn_t prev;
    uint32_t held = 0;
    bool have = false;
    bool found = false;
    memset(&prev, 0, sizeof(prev));
    for (uint64_t at = f->va; at < f->va + f->size; at += in.size, prev = in) {
        if (!re_code_insn(s->c, at, &in) || in.size == 0)
            return found;
        if (loads_number(&in, &held)) {
            have = true;
        } else if (enters_kernel(s, &in, &prev)) {
            if (!have || (found && held != *number))
                return false;
            *number = held;
            found = true;
        } else if (in.is_call || loads_other(&in)) {
            have = false;
        }
    }
    return found;
}

// A Linux number means the same call on every kernel. A Windows number changes with the
// build, so there the number itself is all that can be said.
static bool syscall_stub(stub_t *s, re_func_t *f) {
    uint32_t number = 0;
    const char *linux_name;
    re_strbuf_t sb;
    if (f->size == 0 || f->size > STUB_WRAP_BYTES || !one_number(s, f, &number))
        return false;
    linux_name = s->im->kind == RE_IMAGE_ELF64 ? re_syscall_linux64(number) : NULL;
    re_strbuf_init(&sb, s->a);
    if (linux_name)
        re_strbuf_appendf(&sb, "sys_%s", linux_name);
    else
        re_strbuf_appendf(&sb, "syscall_0x%X", (unsigned)number);
    set_name(s, f, &sb, RE_STUB_MODULE_SYSCALL);
    return true;
}

// The instructions of a stub that ends in one unconditional jump, at most three.
typedef struct {
    re_insn_t in[3];
    uint32_t n;
} tail_t;

static bool read_tail(const stub_t *s, uint64_t at, tail_t *t) {
    for (t->n = 0; t->n < 3u; t->n++) {
        re_insn_t *in = &t->in[t->n];
        if (!re_code_insn(s->c, at, in) || in->size == 0 || in->is_call || in->is_return)
            return false;
        at += in->size;
        if (in->is_branch) {
            t->n++;
            return !in->is_conditional;
        }
        if (RE_INSN_MAP(in) == 1u && RE_INSN_OPCODE(in) == 0x1Eu) // endbr64
            t->n--;
    }
    return false;
}

// Delay-loaded imports: lea rax, [slot] / jmp helper, or mov eax, slot / jmp helper.
static const re_image_imp_t *delay_slot(const stub_t *s, const tail_t *t) {
    const re_insn_t *in = &t->in[0];
    if (t->n != 2u || !t->in[1].has_target || RE_INSN_MAP(in) != 0)
        return NULL;
    if (RE_INSN_OPCODE(in) == 0x8Du && in->rip_rel && in->reg == 0)
        return re_image_import_slot(s->im, in->mem);
    if (RE_INSN_OPCODE(in) == 0xB8u && s->c->dis->mode == 32u)
        return re_image_import_slot(s->im, (uint32_t)in->imm);
    return NULL;
}

// sub this, N or add this, -N in front of the jump: the entry a base class's table holds
// for a method that expects the whole object. The register is the first argument's.
static bool adjusts_this(const stub_t *s, const re_insn_t *in, int64_t *by) {
    unsigned op = RE_INSN_OPCODE(in);
    unsigned ext = (in->modrm >> 3) & 7u;
    unsigned self = s->im->kind == RE_IMAGE_ELF64 ? 7u : 1u;
    if (RE_INSN_MAP(in) != 0 || (op != 0x81u && op != 0x83u) || (in->modrm >> 6) != 3u ||
        in->rm != self || in->opsize != (s->c->dis->mode == 32u ? 4u : 8u))
        return false;
    if (ext != 0u && ext != 5u)
        return false;
    *by = ext == 5u ? in->imm : -in->imm;
    return *by != 0;
}

// Moving a pointer and jumping on is also how plain C steps back to a header, as free()
// wrappers do. Only a target known to be a C++ method makes it an adjusted this.
static bool is_method(const stub_t *s, uint64_t va) {
    const re_func_t *f = func_at(s, va);
    const char *p = f && f->name.n ? f->name.p : "";
    size_t n = f ? f->name.n : 0;
    if (n > 2u && ((p[0] == '_' && p[1] == 'Z') || p[0] == '?'))
        return true;
    for (size_t i = 0; i + 1u < n; i++)
        if (p[i] == ':' && p[i + 1u] == ':')
            return true;
    return false;
}

static bool jump_stub(stub_t *s, re_func_t *f, unsigned depth) {
    tail_t t;
    const re_insn_t *jmp;
    const re_image_imp_t *imp;
    int64_t by = 0;
    re_strbuf_t sb;
    if (!read_tail(s, f->va, &t))
        return false;
    jmp = &t.in[t.n - 1u];
    re_strbuf_init(&sb, s->a);
    imp = t.n == 1u && jmp->rip_rel ? re_image_import_slot(s->im, jmp->mem) : delay_slot(s, &t);
    if (imp && imp->name.n) {
        bool plt = s->im->kind == RE_IMAGE_ELF64;
        re_strbuf_puts(&sb, plt ? "" : t.n == 1u ? "j_" : "__imp_load_");
        re_strbuf_put_re_str(&sb, imp->name);
        re_strbuf_puts(&sb, plt ? "@plt" : "");
        set_name(s, f, &sb, RE_SEED_MODULE_IMPORT);
        return true;
    }
    if (t.n == 2u && s->im->kind == RE_IMAGE_ELF64 && RE_INSN_MAP(&t.in[0]) == 0 &&
        RE_INSN_OPCODE(&t.in[0]) == 0x68u) {
        // push n / jmp to the head of the PLT: has the loader look up the nth import.
        re_strbuf_appendf(&sb, "plt_bind_%u", (unsigned)t.in[0].imm);
        set_name(s, f, &sb, RE_SEED_MODULE_IMPORT);
        return true;
    }
    if (!jmp->has_target || jmp->target == f->va || !func_at(s, jmp->target))
        return false;
    if (t.n == 1u) {
        re_strbuf_puts(&sb, "j_");
        put_func(s, &sb, jmp->target, depth);
    } else if (t.n == 2u && adjusts_this(s, &t.in[0], &by) && is_method(s, jmp->target)) {
        put_func(s, &sb, jmp->target, depth);
        re_strbuf_appendf(&sb, "`adjustor{%lld}'", (long long)by);
    } else {
        return false;
    }
    set_name(s, f, &sb, RE_STUB_MODULE_THUNK);
    return true;
}

// The unwind step of a noexcept function: it ignores the frame it is given and makes one
// call that never returns. All of them share one copy, so it belongs to no function.
static bool is_terminate(const stub_t *s, uint64_t va) {
    static const uint8_t kOpen[4] = {0x48, 0x83, 0xEC, 0x28}; // sub rsp, 0x28
    size_t i = s->c->dis->mode == 32u ? 0 : sizeof(kOpen);
    re_span_t b;
    if (!re_code_at(s->c, va, &b) || b.n < i + 6u)
        return false;
    return memcmp(b.p, kOpen, i) == 0 && b.p[i] == 0xE8u &&
           (b.p[i + 5u] == 0xCCu || b.p[i + 5u] == 0x90u);
}

static void name_pieces(stub_t *s) {
    re_vec_t pieces;
    if (!re_eh_pieces(s->c, s->scan, s->a, &pieces))
        return;
    for (size_t i = 0; i < RE_VEC_LEN(&pieces); i++) {
        const re_eh_piece_t *p = RE_VEC_PTR(&pieces, re_eh_piece_t, i);
        re_func_t *f = func_at(s, p->va);
        re_strbuf_t sb;
        if (!f || f->name.n)
            continue;
        re_strbuf_init(&sb, s->a);
        if (p->kind == RE_EHP_DTOR && is_terminate(s, p->va)) {
            re_strbuf_puts(&sb, "__std_terminate");
        } else {
            put_func(s, &sb, p->parent, STUB_CHAIN);
            re_strbuf_appendf(&sb, "$%s$%u", re_ehp_name(p->kind), (unsigned)p->ordinal);
        }
        set_name(s, f, &sb, RE_STUB_MODULE_EH);
    }
}

size_t re_stub_name_all(re_code_t *c, re_fscan_t *scan, re_arena_t *a) {
    stub_t s;
    if (!c || !c->dis || !c->image || !scan || !a)
        return 0;
    s.c = c;
    s.scan = scan;
    s.a = a;
    s.im = c->image;
    s.named = 0;
    // Pieces first: a two instruction unwind piece ends in a jump to a destructor and
    // would otherwise be taken for a thunk of it.
    name_pieces(&s);
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&scan->funcs, re_func_t, i);
        if (!f->name.n && !jump_stub(&s, f, 0))
            (void)syscall_stub(&s, f);
    }
    return s.named;
}
