// test_cxx.c - Point::sum from a g++ O0 rtti binary, unnamed once stripped.
// Module: test (C11).
// Owns: the vtable slot, the field displacements, and the NULL PE scan.
// Depends: re_cxx, re_vtable, tests/fixtures/vt_point.bin. ELF adds no method.
#include "re_test.h"

#include <stdlib.h>
#include <string.h>

#include "features/cxx/re_cxx.h"
#include "features/data/re_vtable.h"
#include "features/image/re_image.h"
#include "features/lib/re_demangle.h"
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

static const re_cxx_slot_t *find_cls(const re_vec_t *v, const char *cls, uint32_t index) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(v); i++) {
        const re_cxx_slot_t *s = RE_VEC_PTR(v, re_cxx_slot_t, i);
        if (s->index == index && s->cls.p && strcmp(s->cls.p, cls) == 0)
            return s;
    }
    return NULL;
}

static void check_demangle(re_arena_t *a) {
    re_str_t nm;
    RE_CHECK(re_demangle(a, "_ZNK5Point3sumEv", strlen("_ZNK5Point3sumEv"), &nm));
    RE_CHECK_EQ_STR(nm.p, "Point::sum()");
    RE_CHECK(re_demangle(a, "_ZN5PointC1Ev", strlen("_ZN5PointC1Ev"), &nm));
    RE_CHECK_EQ_STR(nm.p, "Point::Point()");
}

static void check_fields(re_arena_t *a, const re_image_t *im, uint64_t va) {
    re_vec_t offs;
    RE_CHECK(re_cxx_fields(im, va, a, &offs));
    RE_CHECK_FITS(offs, 2);
    RE_CHECK_EQ_U(RE_VEC_AT(&offs, uint32_t, 0), 8u);
    RE_CHECK_EQ_U(RE_VEC_AT(&offs, uint32_t, 1), 12u);
}

static void check_unstripped(re_arena_t *a) {
    re_file_t f;
    re_image_t im;
    re_vec_t slots;
    re_strbuf_t text;
    const re_cxx_slot_t *s;
    if (!open_bin(a, "vt_point.bin", &f, &im)) {
        RE_FAIL("fixture missing");
        return;
    }
    RE_CHECK(re_cxx_collect(&im, a, &slots));
    s = find_cls(&slots, "Point", 0);
    RE_CHECK(s != NULL);
    RE_CHECK(s && s->target - im.base == 0x33e0u);
    RE_CHECK(s && s->n_base == 0);
    RE_CHECK(s && s->method.p);
    RE_CHECK_EQ_STR(s ? s->method.p : NULL, "Point::sum()");
    RE_CHECK_EQ_STR(s ? s->ctor.p : NULL, "Point::Point()");
    if (s)
        check_fields(a, &im, s->target);
    RE_CHECK(re_cxx_print(&im, a, &text));
    RE_CHECK(text.p && strstr(text.p, "obj->Point::sum()\n") != NULL);
    re_file_close(&f);
}

static void check_stripped(re_arena_t *a) {
    re_file_t f;
    re_image_t im;
    re_vec_t slots;
    re_strbuf_t text;
    const re_cxx_slot_t *s;
    if (!open_bin(a, "vt_point_s.bin", &f, &im)) {
        RE_FAIL("fixture missing");
        return;
    }
    RE_CHECK(re_cxx_collect(&im, a, &slots));
    s = find_cls(&slots, "Point", 0);
    RE_CHECK(s != NULL);
    RE_CHECK(s && s->n_base == 0);
    RE_CHECK(s && s->method.n == 0);
    RE_CHECK(s && s->ctor.n == 0);
    RE_CHECK(re_cxx_print(&im, a, &text));
    RE_CHECK(!text.p || strstr(text.p, "Point::sum") == NULL);
    RE_CHECK(!text.p || strstr(text.p, "Point::Point") == NULL);
    re_file_close(&f);
}

static void check_null(re_arena_t *a) {
    re_vset_t set;
    re_vec_t slots;
    re_file_t f;
    re_image_t im;
    re_strbuf_t text;
    re_vtable_scan(NULL, NULL, a, &set);
    RE_CHECK_EQ_U(set.n_col, 0u);
    RE_CHECK_EQ_U(RE_VEC_LEN(&set.vtables), 0u);
    RE_CHECK(re_cxx_collect(NULL, a, &slots));
    RE_CHECK_EQ_U(RE_VEC_LEN(&slots), 0u);
    if (!open_bin(a, "elf_syms.bin", &f, &im)) {
        RE_FAIL("elf fixture missing");
        return;
    }
    RE_CHECK(re_cxx_print(&im, a, &text));
    RE_CHECK(!text.p || strstr(text.p, "Point::sum") == NULL);
    re_file_close(&f);
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 0);
    check_demangle(&a);
    check_unstripped(&a);
    check_stripped(&a);
    check_null(&a);
    re_arena_free(&a);
    return re_test_report("cxx");
}
