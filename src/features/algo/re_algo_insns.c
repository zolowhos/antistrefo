// re_algo_insns.c - finds an algorithm by the processor instructions made for it.
// Module: feature (C11).
// Owns: the opcode bytes of AES, SHA, CRC and carry-less multiply on x86 and AArch64.
// Depends: re_algo_priv.h, re_code, re_func. Decodes only what looks promising.
#include "features/algo/re_algo_priv.h"

#include "utils/mem/re_bits.h"

#define MACHINE_ARM64 0xAA64u

typedef enum { AES, SHA1, SHA256, SHA512, CLMUL, CRC32, CRC32C, GROUPS, NONE } group_t;

static const struct {
    const char *algo, *kind;
    uint8_t need; // how many different instructions, since some have few bytes of their own
} kGroups[GROUPS] = {
    [AES] = {"AES", "cipher", 2},
    [SHA1] = {"SHA-1", "hash", 2},
    [SHA256] = {"SHA-256", "hash", 2},
    [SHA512] = {"SHA-512", "hash", 2},
    [CLMUL] = {"GCM or CRC (carry-less multiply)", "mac", 1},
    [CRC32] = {"CRC-32", "checksum", 1},
    [CRC32C] = {"CRC-32C", "checksum", 1},
};

// The opcode after 0F 38 or 0F 3A. prefix is the mandatory one, 0 for none.
static int x86_group(unsigned map, unsigned prefix, uint8_t op, unsigned *bit) {
    *bit = op & 15;
    if (map == 0x3A && prefix == 0x66)
        return op == 0xDF ? AES : op == 0x44 ? CLMUL : NONE;
    if (map == 0x3A)
        return op == 0xCC && !prefix ? SHA1 : NONE;
    if (prefix == 0x66)
        return op >= 0xDB && op <= 0xDF ? AES : NONE;
    if (prefix == 0xF2)
        return op == 0xF0 || op == 0xF1 ? CRC32C : NONE;
    if (prefix)
        return NONE;
    if (op >= 0xC8 && op <= 0xCA)
        return SHA1;
    return op >= 0xCB && op <= 0xCD ? SHA256 : NONE;
}

// One spot in the code: legacy bytes with the prefix before 0F, or a VEX form.
static int x86_at(const uint8_t *p, size_t at, size_t n, unsigned *bit) {
    if (p[at] == 0x0F && at + 3 < n && (p[at + 1] == 0x38 || p[at + 1] == 0x3A)) {
        size_t b = at;
        if (b && (p[b - 1] & 0xF0) == 0x40)
            b--;
        unsigned pre = b ? p[b - 1] : 0;
        if (pre != 0x66 && pre != 0xF2 && at && (p[at - 1] == 0x66 || p[at - 1] == 0xF2))
            pre = p[at - 1];
        return x86_group(p[at + 1], pre == 0x66 || pre == 0xF2 ? pre : 0, p[at + 2], bit);
    }
    if (p[at] != 0xC4 || at + 4 >= n || (p[at + 2] & 3) != 1)
        return NONE;
    unsigned map = p[at + 1] & 0x1F;
    return map == 2 || map == 3 ? x86_group(map == 2 ? 0x38 : 0x3A, 0x66, p[at + 3], bit) : NONE;
}

static int arm64_at(uint32_t w, unsigned *bit) {
    static const struct {
        uint32_t mask, want;
        uint8_t group;
    } kForms[] = {
        {0xFFFFFC00, 0x4E284800, AES},    {0xFFFFFC00, 0x4E285800, AES},
        {0xFFFFFC00, 0x4E286800, AES},    {0xFFFFFC00, 0x4E287800, AES},
        {0xFFE0FC00, 0x5E000000, SHA1},   {0xFFE0FC00, 0x5E001000, SHA1},
        {0xFFE0FC00, 0x5E002000, SHA1},   {0xFFFFFC00, 0x5E280800, SHA1},
        {0xFFE0FC00, 0x5E004000, SHA256}, {0xFFE0FC00, 0x5E005000, SHA256},
        {0xFFE0FC00, 0x5E006000, SHA256}, {0xFFFFFC00, 0x5E282800, SHA256},
        {0xFFE0FC00, 0xCE608000, SHA512}, {0xFFE0FC00, 0xCE608400, SHA512},
        {0xFFE0FC00, 0xCE608800, SHA512}, {0xFFFFFC00, 0xCEC08000, SHA512},
        {0xBFE0FC00, 0x0EE0E000, CLMUL},  {0x7FE0F000, 0x1AC04000, CRC32},
        {0x7FE0F000, 0x1AC05000, CRC32C},
    };
    for (unsigned i = 0; i < sizeof(kForms) / sizeof(kForms[0]); i++) {
        if ((w & kForms[i].mask) == kForms[i].want) {
            *bit = i;
            return kForms[i].group;
        }
    }
    return NONE;
}

static void find(const re_code_t *code, const re_fscan_t *scan, re_arena_t *a, re_vec_t *seen) {
    bool arm = code->image->machine == MACHINE_ARM64;
    for (uint16_t i = 0; i < code->n_parts; i++) {
        const re_code_part_t *part = &code->parts[i];
        re_span_t s = re_algo_part(code, part);
        for (size_t at = 0; at + 4 <= s.n; at += arm ? 4 : 1) {
            unsigned bit = 0;
            int g = arm ? arm64_at(re_algo_le32(s.p + at), &bit) : x86_at(s.p, at, s.n, &bit);
            long f = g == NONE ? -1 : re_func_index_of(scan, part->va + at);
            if (f < 0)
                continue;
            uint8_t op = arm ? 0 : s.p[at + (s.p[at] == 0x0F ? 2 : 3)];
            re_algo_seen_t one = {(uint32_t)f, (uint16_t)g, (uint8_t)bit, 3, 0, op, part->va + at};
            RE_VEC_PUSH(seen, a, one);
        }
    }
}

void re_algo_insns_in(const re_code_t *code, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out) {
    re_vec_t seen;
    re_vec_init(&seen, sizeof(re_algo_seen_t));
    find(code, scan, a, &seen);
    re_vec_sort(&seen, re_algo_by_func, NULL);
    const re_algo_seen_t *s = RE_VEC_PTR(&seen, re_algo_seen_t, 0);
    for (size_t i = 0, n = RE_VEC_LEN(&seen); i < n;) {
        size_t end = i + 1;
        while (end < n && s[end].func == s[i].func && s[end].rule == s[i].rule)
            end++;
        int g = s[i].rule;
        uint64_t first = s[i].va;
        uint64_t mask = re_algo_decoded(code, re_func_at(scan, s[i].func), s + i, end - i, &first);
        if (re_bits_popcount(mask) >= kGroups[g].need) {
            re_algo_hit_t hit = {
                kGroups[g].algo, kGroups[g].kind, "processor instructions", first, 0, 0, NULL,
                RE_ALGO_INSNS};
            re_algo_push(a, out, hit, s[i].func);
        }
        i = end;
    }
}
