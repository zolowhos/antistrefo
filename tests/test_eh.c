// test_eh.c - pinned try ranges from cl 14.51 and g++ 15.2, not from memory.
// Module: test (C11).
// Owns: FH3, FH4, SEH, and LSDA start, end, and handler from the linked images.
// Depends: re_eh, tests/fixtures/eh_*.bin. A torn FuncInfo magic adds that scope nothing.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/eh/re_eh.h"
#include "features/image/re_image.h"
#include "utils/mem/re_arena.h"
#include "utils/sys/re_path.h"

int re_test_count = 0;
int re_test_fail = 0;

static bool open_bin(re_arena_t *a, const char *name, re_file_t *f, re_image_t *im) {
    const char *dir = getenv("RE_FIXTURES");
    char *path;
    if (!dir)
        return false;
    path = re_path_join(a, dir, name);
    return path && re_file_open(path, a, f) == RE_OK && re_image_open(f->whole, a, im) == RE_OK;
}

static const re_eh_try_t *find_scope(const re_vec_t *v, uint64_t base, uint64_t begin, uint64_t end,
                                     uint64_t handler) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(v); i++) {
        const re_eh_try_t *s = RE_VEC_PTR(v, re_eh_try_t, i);
        if (s->begin - base == begin && s->end - base == end && s->handler - base == handler)
            return s;
    }
    return NULL;
}

static size_t count_parent(const re_vec_t *v, uint64_t base, uint64_t parent) {
    size_t i;
    size_t n = 0;
    for (i = 0; i < RE_VEC_LEN(v); i++) {
        const re_eh_try_t *s = RE_VEC_PTR(v, re_eh_try_t, i);
        if (s->parent - base == parent)
            n++;
    }
    return n;
}

static void dump_scopes(const re_vec_t *v, uint64_t base) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(v); i++) {
        const re_eh_try_t *s = RE_VEC_PTR(v, re_eh_try_t, i);
        printf("scope %llx-%llx h %llx p %llx filt %u kind %u fmt %u\n",
               (unsigned long long)(s->begin - base), (unsigned long long)(s->end - base),
               (unsigned long long)(s->handler - base), (unsigned long long)(s->parent - base),
               s->filter, s->kind, s->fmt);
    }
}

static void check_one(re_arena_t *a, const char *name, uint64_t begin, uint64_t end,
                      uint64_t handler, uint64_t parent, uint32_t filter, uint8_t kind,
                      uint8_t fmt) {
    re_file_t f;
    re_image_t im;
    re_vec_t v;
    const re_eh_try_t *s;
    if (!open_bin(a, name, &f, &im)) {
        RE_FAIL("fixture missing");
        return;
    }
    re_eh_init(&v);
    RE_CHECK(re_eh_collect(&im, a, &v));
    s = find_scope(&v, im.base, begin, end, handler);
    if (!s)
        dump_scopes(&v, im.base);
    RE_CHECK(s != NULL);
    RE_CHECK(s && s->kind == kind && s->fmt == fmt && s->filter == filter);
    RE_CHECK(s && s->parent - im.base == parent);
    RE_CHECK_EQ_U(count_parent(&v, im.base, parent), 1u);
    re_file_close(&f);
}

static void check_torn(re_arena_t *a) {
    re_file_t f;
    re_image_t im;
    re_image_t torn;
    re_vec_t v;
    uint64_t off = 0;
    uint8_t *copy;
    if (!open_bin(a, "eh_fh3.bin", &f, &im)) {
        RE_FAIL("fixture missing");
        return;
    }
    RE_CHECK(re_image_va2off(&im, im.base + 0x10300u, &off));
    copy = (uint8_t *)re_arena_alloc(a, f.whole.n);
    RE_CHECK(copy != NULL);
    if (!copy)
        return;
    memcpy(copy, f.whole.p, f.whole.n);
    copy[off] = 0;
    RE_CHECK(re_image_open(re_span(copy, f.whole.n), a, &torn) == RE_OK);
    re_eh_init(&v);
    RE_CHECK(re_eh_collect(&torn, a, &v));
    RE_CHECK(find_scope(&v, torn.base, 0x103cu, 0x1043u, 0xf0a0u) == NULL);
    re_file_close(&f);
}

static void check_null(re_arena_t *a) {
    re_vec_t v;
    re_eh_init(&v);
    RE_CHECK(re_eh_collect(NULL, a, &v));
    RE_CHECK_EQ_U(RE_VEC_LEN(&v), 0u);
}

static void check_elf(re_arena_t *a) {
    re_file_t f;
    re_image_t im;
    re_vec_t v;
    if (!open_bin(a, "elf_syms.bin", &f, &im)) {
        RE_FAIL("elf_syms missing");
        return;
    }
    re_eh_init(&v);
    RE_CHECK(re_eh_collect(&im, a, &v));
    if (RE_VEC_LEN(&v) != 0)
        dump_scopes(&v, im.base);
    RE_CHECK_EQ_U(RE_VEC_LEN(&v), 0u);
    re_file_close(&f);
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 1024u * 1024u);
    check_null(&a);
    check_one(&a, "eh_seh.bin", 0x1000u, 0x1004u, 0x1004u, 0x1000u, 1u, RE_EH_EXCEPT,
              RE_EH_FMT_SEH);
    check_one(&a, "eh_fh3.bin", 0x103cu, 0x1043u, 0xf0a0u, 0x1000u, 0u, RE_EH_CATCH, RE_EH_FMT_FH3);
    check_one(&a, "eh_fh4.bin", 0x1033u, 0x103au, 0x11810u, 0x1000u, 0u, RE_EH_CATCH,
              RE_EH_FMT_FH4);
    check_one(&a, "eh_lsda.bin", 0x1790u, 0x1795u, 0x17a7u, 0x1760u, 0u, RE_EH_CATCH,
              RE_EH_FMT_LSDA);
    check_torn(&a);
    check_elf(&a);
    re_arena_free(&a);
    return re_test_report("eh");
}
