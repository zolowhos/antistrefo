// re_algo_values.c - finds an algorithm by the numbers its code works with.
// Module: feature (C11).
// Owns: collecting known constants per function and deciding when enough are there.
// Depends: re_algo_priv.h, re_code, re_func. Decodes only what looks promising.
#include "features/algo/re_algo_priv.h"

#include "utils/mem/re_bits.h"

#define MACHINE_ARM64 0xAA64u

typedef struct {
    const re_fscan_t *scan;
    re_arena_t *arena;
    re_algo_index_t ix;
    re_vec_t seen; // re_algo_seen_t
} hunt_t;

static uint64_t value_of(const re_algo_key_t *k) {
    return re_algo_values[re_algo_rules[k->row].at + k->value];
}

static void note(hunt_t *h, const re_algo_key_t *k, uint64_t va) {
    long f = re_func_index_of(h->scan, va);
    if (f < 0)
        return;
    re_algo_seen_t s = {(uint32_t)f, k->row, k->value, k->wide ? 8 : 4, 1, 0, va};
    RE_VEC_PUSH(&h->seen, h->arena, s);
}

// A constant can sit in an instruction as it is, or negated: a compiler writes x + c as
// x - (-c) when it likes that better. A 64-bit one is looked up by whichever half says more.
static bool build(hunt_t *h) {
    re_vec_t keys;
    re_vec_init(&keys, sizeof(re_algo_key_t));
    for (size_t r = 0; r < re_algo_n_rules; r++) {
        const re_algo_rule_t *rule = &re_algo_rules[r];
        for (uint8_t i = 0; i < rule->n + (rule->bar ? 1 : 0); i++) {
            uint64_t v = re_algo_values[rule->at + i];
            bool wide = v >> 32 != 0;
            bool high = wide && !(uint32_t)v;
            re_algo_key_t k = {(uint32_t)(high ? v >> 32 : v), (uint16_t)r, i, high ? 4 : 0, wide};
            RE_VEC_PUSH(&keys, h->arena, k);
            k.four = 0u - k.four;
            if (!wide)
                RE_VEC_PUSH(&keys, h->arena, k);
        }
    }
    return re_algo_index(&h->ix, &keys, h->arena);
}

// Bytes in place. A short value inside a long one that matched is part of it, not a find of
// its own: half of every SHA-512 constant is the SHA-256 one.
static void sweep(hunt_t *h, re_span_t s, uint64_t va) {
    size_t wide_end = 0;
    for (size_t at = 0; at + 4 <= s.n; at++) {
        uint32_t four = re_algo_le32(s.p + at);
        if (!re_algo_maybe(&h->ix, four))
            continue;
        for (size_t i = re_algo_find(&h->ix, four); i < h->ix.n && h->ix.keys[i].four == four;
             i++) {
            const re_algo_key_t *k = &h->ix.keys[i];
            if (at < k->back || (!k->wide && at < wide_end))
                continue;
            size_t from = at - k->back;
            if (k->wide) {
                uint64_t v = value_of(k);
                if (from + 8 > s.n || re_algo_le32(s.p + from) != (uint32_t)v ||
                    re_algo_le32(s.p + from + 4) != (uint32_t)(v >> 32))
                    continue;
                wide_end = from + 8;
            }
            note(h, k, va + from);
        }
    }
}

static void arm64_value(hunt_t *h, uint64_t v, uint64_t va) {
    uint32_t four = (uint32_t)v;
    for (int half = 0; half < 2; half++, four = (uint32_t)(v >> 32)) {
        if (!re_algo_maybe(&h->ix, four))
            continue;
        for (size_t i = re_algo_find(&h->ix, four); i < h->ix.n && h->ix.keys[i].four == four;
             i++) {
            const re_algo_key_t *k = &h->ix.keys[i];
            if (k->wide ? value_of(k) == v && half == (k->back ? 1 : 0) : !half && !(v >> 32))
                note(h, k, va);
        }
    }
}

// AArch64 puts a constant together from 16-bit pieces: movz or movn, then movk for each
// further one. What a register holds is tried after every piece.
static void arm64_moves(hunt_t *h, re_span_t s, uint64_t va) {
    uint64_t reg[32] = {0};
    for (size_t at = 0; at + 4 <= s.n; at += 4) {
        uint32_t w = re_algo_le32(s.p + at);
        uint32_t op = w >> 23 & 0xFF; // the size bit is left out
        if (op != 0x25 && op != 0xA5 && op != 0xE5)
            continue;
        unsigned shift = (w >> 21 & 3) * 16;
        uint64_t piece = (uint64_t)(w >> 5 & 0xFFFF) << shift, *r = &reg[w & 31];
        if (op == 0xE5)
            *r = (*r & ~(0xFFFFull << shift)) | piece;
        else
            *r = op == 0xA5 ? piece : ~piece;
        if (!(w >> 31))
            *r = (uint32_t)*r;
        if (op == 0xE5)
            arm64_value(h, *r, va + at);
    }
}

static bool enough(const re_algo_rule_t *rule, uint64_t mask) {
    if (rule->bar && mask >> rule->n & 1)
        return false;
    if (rule->must != RE_ALGO_NO && !(mask >> rule->must & 1))
        return false;
    return re_bits_popcount(mask) >= rule->need;
}

static void judge(const re_code_t *code, const re_fscan_t *scan, const re_algo_seen_t *s, size_t n,
                  re_arena_t *a, re_vec_t *out) {
    const re_algo_rule_t *rule = &re_algo_rules[s->rule];
    uint64_t mask = 0, first = s->va;
    for (size_t i = 0; i < n; i++)
        mask |= 1ull << s[i].value;
    if (!enough(rule, mask))
        return;
    // AArch64 keeps constants in instructions of a fixed size, or in pools outside them.
    if (code->image->machine != MACHINE_ARM64 &&
        !enough(rule, re_algo_decoded(code, re_func_at(scan, s->func), s, n, &first)))
        return;
    re_algo_hit_t hit = {rule->algo, rule->kind, rule->what, first, 0, 0, NULL, RE_ALGO_VALUES};
    re_algo_push(a, out, hit, s->func);
}

void re_algo_values_in(const re_code_t *code, const re_fscan_t *scan, re_arena_t *a,
                       re_vec_t *out) {
    hunt_t h = {.scan = scan, .arena = a};
    re_vec_init(&h.seen, sizeof(re_algo_seen_t));
    if (!build(&h))
        return;
    for (uint16_t i = 0; i < code->n_parts; i++) {
        const re_code_part_t *p = &code->parts[i];
        re_span_t s = re_algo_part(code, p);
        sweep(&h, s, p->va);
        if (code->image->machine == MACHINE_ARM64)
            arm64_moves(&h, s, p->va);
    }
    re_vec_sort(&h.seen, re_algo_by_func, NULL);
    const re_algo_seen_t *s = RE_VEC_PTR(&h.seen, re_algo_seen_t, 0);
    for (size_t i = 0, n = RE_VEC_LEN(&h.seen); i < n;) {
        size_t end = i + 1;
        while (end < n && s[end].func == s[i].func && s[end].rule == s[i].rule)
            end++;
        judge(code, scan, s + i, end - i, a, out);
        i = end;
    }
}
