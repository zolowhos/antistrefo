// test_algo.c - algorithms told by their tables, their constants and their instructions.
// Module: test (C11).
// Owns: what counts as evidence, and what looks like it and must not count.
// Depends: re_img_fixture.h. The tables are worked out here, not copied from the data.
#include "re_test.h"

#include "features/algo/re_algo.h"
#include "features/code/re_xref.h"
#include "features/dec/re_decompile.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

#define BASE 0x140000000ull
#define SBOX 0x2100u
#define FN(i) (0x1100u + (uint32_t)(i) * 0x80u)

typedef struct {
    ti_t t;
    re_xrefset_t xs;
    re_vec_t hits;
} al_t;

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (; b; b >>= 1) {
        if (b & 1)
            r ^= a;
        a = (uint8_t)((a << 1) ^ (a & 0x80 ? 0x1B : 0));
    }
    return r;
}

// The S-box from its definition: the inverse in GF(2^8), then a fixed rotation and xor.
static void aes_sbox(ti_t *t, uint32_t at) {
    for (unsigned x = 0; x < 256; x++) {
        uint8_t inv = 0;
        for (unsigned y = 1; y < 256 && !inv; y++)
            if (gf_mul((uint8_t)x, (uint8_t)y) == 1)
                inv = (uint8_t)y;
        uint8_t s = inv, v = inv;
        for (int i = 0; i < 4; i++) {
            v = (uint8_t)((v << 1) | (v >> 7));
            s ^= v;
        }
        ti_put(t, at + x, s ^ 0x63u, 1);
    }
}

// An x64 image whose entry calls n functions, so each is found where the test puts it.
static void begin(al_t *w, unsigned n) {
    uint32_t at = TI_TEXT;
    ti_pe(&w->t, 0x8664, BASE, TI_TEXT);
    at = ti_hex(&w->t, at, "4883ec28");
    for (unsigned i = 0; i < n; i++, at += 5) {
        ti_put(&w->t, at, 0xE8, 1);
        ti_put(&w->t, at + 1, FN(i) - (at + 5), 4);
    }
    ti_hex(&w->t, at, "4883c428 c3");
}

static bool scan(al_t *w) {
    if (!ti_open(&w->t))
        return false;
    re_xref_build_image(&w->t.code, &w->t.scan, &w->t.im, &w->t.a, &w->xs);
    re_vec_init(&w->hits, sizeof(re_algo_hit_t));
    re_algo_scan(&w->t.code, &w->t.scan, &w->xs, &w->t.a, &w->hits);
    return true;
}

// The evidence for algo found one way, or NULL.
static const re_algo_hit_t *hit(const al_t *w, const char *algo, uint8_t how) {
    for (size_t i = 0; i < RE_VEC_LEN(&w->hits); i++) {
        const re_algo_hit_t *h = RE_VEC_PTR(&w->hits, re_algo_hit_t, i);
        if (h->how == how && !strcmp(h->algo, algo))
            return h;
    }
    return NULL;
}

// The one function a hit names, as a distance from the image base.
static uint64_t owner(const al_t *w, const re_algo_hit_t *h) {
    return h && h->n_funcs == 1 ? re_func_at(&w->t.scan, h->funcs[0])->va - BASE : 0;
}

// lea rcx, [S-box] / movzx eax, byte [rcx + rax] / ret
static void put_lookup(al_t *w, uint32_t at, uint32_t table) {
    ti_hex(&w->t, at, "488d0d00000000 0fb60401 c3");
    ti_put(&w->t, at + 3, table - (at + 7), 4);
}

static void check_table(void) {
    static al_t w;
    const re_algo_hit_t *h;
    begin(&w, 2);
    put_lookup(&w, FN(0), SBOX);
    ti_hex(&w.t, FN(1), "33c0 c3");
    aes_sbox(&w.t, SBOX);
    RE_CHECK_EQ_HEX(w.t.b[SBOX + 0x53], 0xED); // the worked example in FIPS 197
    RE_CHECK(scan(&w));
    h = hit(&w, "AES", RE_ALGO_TABLE);
    RE_CHECK(h && !strcmp(h->what, "S-box") && !strcmp(h->kind, "cipher"));
    RE_CHECK_EQ_HEX(h ? h->va : 0, BASE + SBOX);
    RE_CHECK_EQ_U(h ? h->size : 0, 256);
    RE_CHECK_EQ_HEX(owner(&w, h), FN(0));
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 1);
    ti_close(&w.t);

    // One wrong byte and it is somebody's own table.
    w.t.b[SBOX + 0x47] ^= 1;
    RE_CHECK(scan(&w));
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 0);
    ti_close(&w.t);
}

// A table that is a plain ramp needs a table of the same algorithm next to it.
static void check_weak(void) {
    static const uint8_t kExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                       2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const uint8_t kOrder[19] = {16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                       11, 4,  12, 3, 13, 2, 14, 1, 15};
    static al_t w;
    begin(&w, 1);
    ti_hex(&w.t, FN(0), "33c0 c3");
    memset(w.t.b + 0x2400, 0xAA, 0x200);
    memcpy(w.t.b + 0x2480, kExtra, sizeof(kExtra));
    RE_CHECK(scan(&w));
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 0);
    ti_close(&w.t);
    memcpy(w.t.b + 0x2500, kOrder, sizeof(kOrder));
    RE_CHECK(scan(&w));
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 2);
    RE_CHECK(hit(&w, "Deflate", RE_ALGO_TABLE) != NULL);
    ti_close(&w.t);
}

static void check_values(void) {
    static al_t w;
    const re_algo_hit_t *h;
    begin(&w, 6);
    // mov dword [rcx + i], the five words SHA-1 starts from.
    ti_hex(&w.t, FN(0),
           "c70101234567 c7410489abcdef c74108fedcba98 c7410c76543210 c74110f0e1d2c3 c3");
    // The first two of them are in too much else to mean anything.
    ti_hex(&w.t, FN(1), "c70101234567 c7410489abcdef c3");
    // TEA with its delta negated, as compilers write it: sub eax, 0x61C88647.
    ti_hex(&w.t, FN(2), "2d4786c861 3d2037efc6 c3");
    // A 64-bit constant in one instruction: the GHASH polynomial.
    ti_hex(&w.t, FN(3), "48b800000000000000e1 c3");
    // The same eight bytes, split over two instructions, are not that constant.
    ti_hex(&w.t, FN(4), "b800000000 0500 0000e1 c3");
    // jmp over the first eight SHA-256 constants, which are data and nobody's operands.
    ti_hex(&w.t, FN(5),
           "eb20 982f8a42 91443771 cffbc0b5 a5dbb5e9 5bc25639 f111f159 a4823f92 "
           "d55e1cab c3");
    RE_CHECK(scan(&w));
    h = hit(&w, "SHA-1", RE_ALGO_VALUES);
    RE_CHECK(h && !strcmp(h->what, "initial state"));
    RE_CHECK_EQ_HEX(owner(&w, h), FN(0));
    h = hit(&w, "TEA, XTEA or XXTEA", RE_ALGO_VALUES);
    RE_CHECK_EQ_HEX(owner(&w, h), FN(2));
    RE_CHECK_EQ_HEX(h ? h->va : 0, BASE + FN(2)); // the instruction, not the bytes within it
    h = hit(&w, "GCM", RE_ALGO_VALUES);
    RE_CHECK_EQ_HEX(owner(&w, h), FN(3));
    RE_CHECK(hit(&w, "SHA-256", RE_ALGO_VALUES) == NULL);
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 3);
    ti_close(&w.t);
}

static void check_instructions(void) {
    static al_t w;
    begin(&w, 3);
    ti_hex(&w.t, FN(0), "660f38dcc1 660f38ddc1 c3"); // aesenc, aesenclast
    ti_hex(&w.t, FN(1), "f20f38f1c2 c3");            // crc32 eax, edx
    // The bytes of aesenc and aesenclast inside the operands of two moves.
    ti_hex(&w.t, FN(2), "48b8660f38dcc1000000 48b9660f38ddc1000000 c3");
    RE_CHECK(scan(&w));
    RE_CHECK_EQ_HEX(owner(&w, hit(&w, "AES", RE_ALGO_INSNS)), FN(0));
    RE_CHECK_EQ_HEX(owner(&w, hit(&w, "CRC-32C", RE_ALGO_INSNS)), FN(1));
    RE_CHECK_EQ_U(RE_VEC_LEN(&w.hits), 2);
    ti_close(&w.t);
}

static uint32_t arm(ti_t *t, uint32_t at, uint32_t word) {
    ti_put(t, at, word, 4);
    return at + 4;
}

// AArch64 builds a constant from two halves, movz then movk.
static uint32_t arm_const(ti_t *t, uint32_t at, uint32_t v, unsigned reg) {
    at = arm(t, at, 0x52800000u | ((v & 0xFFFFu) << 5) | reg);
    return arm(t, at, 0x72A00000u | ((v >> 16) << 5) | reg);
}

static void check_arm64(void) {
    static const uint32_t kInit[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    static al_t w;
    uint32_t at;
    ti_elf(&w.t, 183, TI_TEXT);
    ti_fde(&w.t, 0, TI_TEXT, 4);
    ti_fde(&w.t, 1, 0x1100, 44);
    ti_fde(&w.t, 2, 0x1200, 12);
    arm(&w.t, TI_TEXT, 0xD65F03C0);
    at = 0x1100;
    for (unsigned i = 0; i < 5; i++)
        at = arm_const(&w.t, at, kInit[i], i);
    arm(&w.t, at, 0xD65F03C0);
    at = arm(&w.t, 0x1200, 0x4E284820); // aese v0.16b, v1.16b
    at = arm(&w.t, at, 0x4E286800);     // aesmc v0.16b, v0.16b
    arm(&w.t, at, 0xD65F03C0);
    RE_CHECK(scan(&w));
    const re_algo_hit_t *sha = hit(&w, "SHA-1", RE_ALGO_VALUES);
    const re_algo_hit_t *aes = hit(&w, "AES", RE_ALGO_INSNS);
    RE_CHECK_EQ_HEX(sha && sha->n_funcs ? re_func_at(&w.t.scan, sha->funcs[0])->va : 0, 0x1100);
    RE_CHECK_EQ_HEX(aes && aes->n_funcs ? re_func_at(&w.t.scan, aes->funcs[0])->va : 0, 0x1200);
    ti_close(&w.t);
}

static const char *decompiled(al_t *w, uint32_t rva, const re_vec_t *tables) {
    re_strbuf_t sb;
    re_stack_t st;
    re_decomp_t d;
    const re_func_t *f = ti_func(&w->t, rva);
    memset(&d, 0, sizeof(d));
    d.code = &w->t.code;
    d.xrefs = &w->xs;
    d.arena = &w->t.a;
    d.scan = &w->t.scan;
    d.tables = tables;
    re_strbuf_init(&sb, &w->t.a);
    if (!f)
        return "";
    re_stack_analyze_abi(&w->t.code, f, &w->t.a, re_stack_abi_of(&w->t.im), &st);
    re_decompile_func(&d, f, &st, &sb);
    return sb.p ? sb.p : "";
}

// A known table has a name wherever its address is printed.
static void check_labels(void) {
    static al_t w;
    re_vec_t tables;
    char name[RE_ALGO_LABEL], few[6];
    begin(&w, 1);
    put_lookup(&w, FN(0), SBOX);
    aes_sbox(&w.t, SBOX);
    RE_CHECK(scan(&w));
    re_vec_init(&tables, sizeof(re_algo_hit_t));
    RE_CHECK_EQ_U(re_algo_tables(&w.t.im, &w.t.a, &tables), 1);
    RE_CHECK_EQ_U(re_algo_label(&tables, BASE + SBOX, name, sizeof(name)), 9);
    RE_CHECK_EQ_STR(name, "AES_S_box");
    RE_CHECK_EQ_U(re_algo_label(&tables, BASE + SBOX + 1, name, sizeof(name)), 0);
    RE_CHECK_EQ_U(re_algo_label(NULL, BASE + SBOX, name, sizeof(name)), 0);
    RE_CHECK_EQ_U(re_algo_label(&tables, BASE + SBOX, few, sizeof(few)), 5);
    RE_CHECK_EQ_STR(few, "AES_S");
    RE_CHECK(strstr(decompiled(&w, FN(0), &tables), "AES_S_box[") != NULL);
    RE_CHECK(strstr(decompiled(&w, FN(0), NULL), "byte_140002100[") != NULL);
    ti_close(&w.t);
}

int main(void) {
    check_table();
    check_weak();
    check_values();
    check_instructions();
    check_arm64();
    check_labels();
    printf("algo: %d checks, %d failed\n", re_test_count, re_test_fail);
    return re_test_fail ? 1 : 0;
}
