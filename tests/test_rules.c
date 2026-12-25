// test_rules.c - which triage findings an image gets, and what each one says for itself.
// Module: test (C11).
// Owns: imports and strings that fire a rule, near misses that must not, evidence text.
// Depends: re_img_fixture.h, re_rules. Every image here holds only what one check needs.
#include "re_test.h"

#include "features/data/re_rules.h"
#include "features/data/re_strings.h"

#include "re_img_fixture.h"

int re_test_count = 0;
int re_test_fail = 0;

static ti_t t;

static void image(void) {
    ti_pe(&t, 0x8664, 0x140000000ull, TI_TEXT);
    ti_hex(&t, TI_TEXT, "33c0 c3");
}

// An import directory with one module and these functions.
static void imports(const char *const *names, unsigned n) {
    ti_dir(&t, 1, 0x5000, 40);
    ti_put(&t, 0x5000, 0x5100, 4);
    ti_put(&t, 0x500C, 0x5200, 4);
    ti_put(&t, 0x5010, 0x4000, 4);
    ti_text(&t, 0x5200, "ADVAPI32.dll");
    for (unsigned i = 0; i < n; i++) {
        ti_put(&t, 0x5100 + i * 8, 0x5240 + i * 0x40, 8);
        ti_put(&t, 0x4000 + i * 8, 0x5240 + i * 0x40, 8);
        ti_text(&t, 0x5242 + i * 0x40, names[i]);
    }
}

// The evidence of the finding with this id, or "-" without one.
static const char *finding(const char *id) {
    static char keep[256];
    re_strings_t st;
    re_vec_t out;
    const char *got = "-";
    RE_CHECK(re_rule_find(id) != NULL); // a rule that does not exist never fires either
    RE_CHECK(ti_open(&t));
    re_strings_init(&st);
    re_strings_scan(re_span(t.b, TI_SIZE), 5, 4096, &t.a, &st);
    re_vec_init(&out, sizeof(re_finding_t));
    re_rules_eval(re_span(t.b, TI_SIZE), t.im.pe, &st, &t.a, &out);
    for (size_t i = 0; i < RE_VEC_LEN(&out); i++) {
        const re_finding_t *f = RE_VEC_PTR(&out, re_finding_t, i);
        if (!strcmp(f->id, id))
            got = f->evidence;
    }
    snprintf(keep, sizeof(keep), "%s", got);
    ti_close(&t);
    return keep;
}

static const char *with_import(const char *id, const char *name) {
    image();
    imports(&name, 1);
    return finding(id);
}

static const char *with_text(const char *id, const char *text) {
    image();
    ti_text(&t, 0x2100, text);
    return finding(id);
}

static void check_imports(void) {
    RE_CHECK_EQ_STR(with_import("persistence", "RegSetValueExW"), "matches 'RegSetValueEx'");
    RE_CHECK_EQ_STR(with_import("persistence", "RegSetValueExA"), "matches 'RegSetValueEx'");
    RE_CHECK_EQ_STR(with_import("credential-access", "CredEnumerateW"), "matches 'CredEnumerateA'");
    RE_CHECK_EQ_STR(with_import("injection", "WriteProcessMemory"), "matches 'WriteProcessMemory'");
    // A name that sorts after, or only starts the same, is another function.
    RE_CHECK_EQ_STR(with_import("injection", "ReadConsoleW"), "-");
    RE_CHECK_EQ_STR(with_import("injection", "WriteProcessMemoryVlm"), "-");
    RE_CHECK_EQ_STR(with_import("persistence", "RegQueryValueExW"), "-");
    RE_CHECK_EQ_STR(with_import("anti-debug", "IsValidCodePage"), "-");
    // A capital before the last letter: that W is part of the name.
    RE_CHECK_EQ_STR(with_import("persistence", "RegSetValueEXW"), "-");
}

static void check_strings(void) {
    // The whole string is the marker, and the marker lies inside a longer one.
    RE_CHECK_EQ_STR(with_text("credential-access", "mimikatz"), "matches 'mimikatz'");
    RE_CHECK_EQ_STR(with_text("credential-access", "run mimikatz now"), "matches 'mimikatz'");
    RE_CHECK_EQ_STR(with_text("credential-access", "mimikat"), "-");
}

// CRC-32 the way every program has it, worked out from its polynomial.
static void crc_table(uint32_t at) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t v = i;
        for (int k = 0; k < 8; k++)
            v = (v >> 1) ^ (v & 1 ? 0xEDB88320u : 0);
        ti_put(&t, at + i * 4, v, 4);
    }
}

static void check_crypto(void) {
    static const uint32_t kRound[4] = {0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5};
    image();
    crc_table(0x2400);
    RE_CHECK_EQ_STR(finding("crypto"), "-");
    // Three letters inside another word say nothing about a cipher.
    RE_CHECK_EQ_STR(with_text("crypto", "SAVES ALL BAESIAN DATA"), "-");
    image();
    for (unsigned i = 0; i < 4; i++)
        ti_put(&t, 0x2400 + i * 4, kRound[i], 4);
    RE_CHECK_EQ_STR(finding("crypto"), "-"); // the start of a table is not the table
    RE_CHECK_EQ_STR(with_text("crypto", "expand 32-byte k"),
                    "ChaCha20 or Salsa20 key setup text at 0x140002100");
}

int main(void) {
    check_imports();
    check_strings();
    check_crypto();
    return re_test_report("rules");
}
