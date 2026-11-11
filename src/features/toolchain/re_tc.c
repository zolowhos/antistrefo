// re_tc.c - Rich header, ELF .comment, section names, and CRT startup symbols.
// Module: feature (C11).
// Owns: decoding records that check out. Unknown bytes stay unreported.
// Depends: re_tc.h, re_buf. A torn Rich header contributes no entries.
#include "features/toolchain/re_tc.h"

#include "utils/mem/re_buf.h"
#include "utils/text/re_str.h"

#include <string.h>

static bool push(re_vec_t *facts, re_arena_t *a, re_tc_fact_t f) {
    return RE_VEC_PUSH(facts, a, f);
}

static bool rich_at(re_span_t img, uint64_t *rich, uint32_t *key) {
    uint32_t lfanew = 0;
    uint16_t mz = 0;
    if (!re_rd16(img, 0, &mz) || mz != 0x5A4Du)
        return false;
    if (!re_rd32(img, 0x3c, &lfanew) || lfanew < 0x40 || lfanew > img.n)
        return false;
    for (uint64_t i = 0x40; i + 8 <= lfanew; i++) {
        uint32_t mark = 0;
        if (!re_rd32(img, i, &mark) || mark != 0x68636952u)
            continue;
        if (!re_rd32(img, i + 4, key))
            return false;
        *rich = i;
        return true;
    }
    return false;
}

static bool scan_rich(re_span_t img, re_arena_t *a, re_vec_t *facts) {
    uint64_t rich = 0;
    uint32_t key = 0;
    uint64_t at;
    bool marked = false;
    if (!rich_at(img, &rich, &key))
        return true;
    at = rich;
    while (at >= 0x48) {
        uint32_t d0 = 0;
        uint32_t d1 = 0;
        at -= 8;
        if (!re_rd32(img, at, &d0) || !re_rd32(img, at + 4, &d1))
            return true;
        if ((d0 ^ key) == 0x536E6144u && (d1 ^ key) == 0) {
            marked = true;
            at += 16;
            break;
        }
    }
    if (!marked)
        return true;
    while (at + 8 <= rich) {
        uint32_t comp = 0;
        uint32_t count = 0;
        re_tc_fact_t f;
        if (!re_rd32(img, at, &comp) || !re_rd32(img, at + 4, &count))
            return true;
        comp ^= key;
        count ^= key;
        memset(&f, 0, sizeof(f));
        f.kind = RE_TC_RICH;
        f.prod = (uint16_t)(comp >> 16);
        f.build = (uint16_t)comp;
        f.count = count;
        f.text = re_str("");
        if (comp != 0 && !push(facts, a, f))
            return false;
        at += 8;
    }
    return true;
}

static bool named(const re_image_t *im, re_arena_t *a, re_vec_t *facts, const char *name,
                  uint8_t kind) {
    re_span_t s;
    re_span_t text;
    re_tc_fact_t f;
    if (!re_image_sec_bytes(im, name, &s))
        return true;
    if (kind != RE_TC_COMMENT) {
        memset(&f, 0, sizeof(f));
        f.kind = RE_TC_SECTION;
        f.text = re_str(name);
        return push(facts, a, f);
    }
    if (!re_rd_cstr(s, 0, s.n, &text))
        return true;
    memset(&f, 0, sizeof(f));
    f.kind = RE_TC_COMMENT;
    f.text = re_strn(re_arena_strndup(a, (const char *)text.p, text.n), text.n);
    return f.text.p && push(facts, a, f);
}

static bool scan_image(const re_image_t *im, re_arena_t *a, re_vec_t *facts) {
    static const char *kSec[] = {".eh_frame", ".gcc_except_table", ".pdata", ".xdata", ".CRT"};
    static const char *kStart[] = {"mainCRTStartup", "WinMainCRTStartup", "DllMainCRTStartup",
                                   "__libc_start_main", "_start"};
    if (!named(im, a, facts, ".comment", RE_TC_COMMENT))
        return false;
    for (size_t i = 0; i < sizeof(kSec) / sizeof(kSec[0]); i++) {
        if (!named(im, a, facts, kSec[i], RE_TC_SECTION))
            return false;
    }
    for (size_t i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        for (size_t k = 0; k < sizeof(kStart) / sizeof(kStart[0]); k++) {
            re_tc_fact_t f;
            if (!re_str_eq_cstr(s->name, kStart[k]))
                continue;
            memset(&f, 0, sizeof(f));
            f.kind = RE_TC_STARTUP;
            f.text = s->name;
            if (!push(facts, a, f))
                return false;
        }
    }
    return true;
}

re_err_code_t re_tc_scan(re_span_t img, re_arena_t *a, re_vec_t *facts) {
    re_image_t im;
    re_err_code_t e;
    bool mz = false;
    uint16_t sig = 0;
    if (!facts)
        return RE_E_USAGE;
    re_vec_init(facts, sizeof(re_tc_fact_t));
    if (re_rd16(img, 0, &sig) && sig == 0x5A4Du)
        mz = true;
    if (!scan_rich(img, a, facts))
        return RE_E_NOMEM;
    e = re_image_open(img, a, &im);
    if (e == RE_OK && !scan_image(&im, a, facts))
        return RE_E_NOMEM;
    if (e != RE_OK && RE_VEC_LEN(facts) == 0)
        return mz ? e : RE_E_NOTBIN;
    return RE_OK;
}
