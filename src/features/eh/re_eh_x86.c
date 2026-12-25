// re_eh_x86.c - the exception tables of 32-bit functions, found from their prologue.
// Module: feature (C11).
// Owns: the C++ handler stub, and the scope table __except_handler3 and 4 read.
// Depends: re_eh_table.h. 32-bit images have no unwind directory to start from.
#include "features/eh/re_eh_priv.h"
#include "features/eh/re_eh_table.h"

// How far into a function its table is named, and how long a handler stub gets.
#define X86_HEAD 48u
#define X86_STUB 64u
#define X86_MAX_SCOPES 256u
// A filter or a finally body lies next to its function; anything further is not one.
#define X86_NEAR 0x100000u

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// The stub a C++ function installs: an optional stack cookie check, then
// mov eax, table / jmp __CxxFrameHandler3. The table's own magic settles it.
static bool cxx_stub(re_eh_tab_t *t, uint32_t stub) {
    re_span_t b;
    if (!re_code_at(t->code, stub, &b))
        return false;
    for (uint64_t i = 0; i + 10u <= b.n && i < X86_STUB; i++) {
        if (b.p[i] != 0xB8 || b.p[i + 5u] != 0xE9 || !re_eh_tab_magic(t, le32(b.p + i + 1u)))
            continue;
        if (re_eh_tab_cxx(t, le32(b.p + i + 1u)))
            (void)re_eh_tab_add(t, stub, RE_EHP_HANDLER);
        return true;
    }
    return false;
}

static bool near_code(const re_eh_tab_t *t, uint32_t at) {
    uint64_t d = at > t->parent ? at - t->parent : t->parent - at;
    return d < X86_NEAR && re_code_in_code(t->code, at);
}

// One scope: the scope around it, a filter or 0 for a __finally, and the body.
static bool scope(re_eh_tab_t *t, uint64_t off, uint32_t i, uint32_t outer) {
    uint32_t f[3] = {0};
    for (uint32_t k = 0; k < 3u; k++)
        if (!re_rd32(t->im->bytes, off + (uint64_t)i * 12u + k * 4u, &f[k]))
            return false;
    if ((f[0] != outer && f[0] >= i) || !near_code(t, f[2]) || (f[1] && !near_code(t, f[1])))
        return false;
    if (!f[1])
        return re_eh_tab_add(t, f[2], RE_EHP_FINALLY);
    return re_eh_tab_add(t, f[1], RE_EHP_FILTER) && re_eh_tab_add(t, f[2], RE_EHP_EXCEPT);
}

// Version 4 puts four cookie fields first and ends its chain at -2, version 3 has the
// scopes only and ends at -1. The table does not say how many scopes it has, so it is
// read until one does not fit, and the first one has to.
static bool scope_table(re_eh_tab_t *t, uint32_t va) {
    uint64_t off = 0;
    uint32_t first = 0;
    uint32_t n = 0;
    uint32_t outer = 0xFFFFFFFFu;
    if (re_code_in_code(t->code, va) || !re_eh_off(t->im, va, &off))
        return false;
    if (!re_rd32(t->im->bytes, off, &first))
        return false;
    if (first != outer) {
        off += 16u;
        outer = 0xFFFFFFFEu;
        if (!re_rd32(t->im->bytes, off, &first) || first != outer)
            return false;
    }
    while (n < X86_MAX_SCOPES && scope(t, off, n, outer))
        n++;
    return n != 0;
}

// push imm32 and mov eax, imm32 are how the prologue passes either table along.
static void one_func(re_eh_tab_t *t, uint32_t size) {
    re_span_t b;
    uint32_t head = size < X86_HEAD ? size : X86_HEAD;
    if (!re_code_at(t->code, t->parent, &b))
        return;
    for (uint64_t i = 0; i + 5u <= b.n && i + 5u <= head; i++) {
        uint32_t v;
        if (b.p[i] != 0x68 && b.p[i] != 0xB8)
            continue;
        v = le32(b.p + i + 1u);
        if (re_code_in_code(t->code, v) ? cxx_stub(t, v) : scope_table(t, v))
            return;
    }
}

void re_eh_x86_pieces(re_eh_tab_t *t, const re_fscan_t *scan) {
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        t->parent = re_func_at(scan, i)->va;
        one_func(t, re_func_at(scan, i)->size);
    }
}
