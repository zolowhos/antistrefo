// test_ty.c - an inferred struct, and a PDB field that inference cannot replace.
// Module: test (C11).
// Owns: the two field pins and the intern pin. A swapped authority fails the size.
// Depends: re_test.h and re_type. Offsets 0 and 8 are the inferred layout.
#include "re_test.h"

#include "features/type/re_type.h"

int re_test_count = 0;
int re_test_fail = 0;

int main(void) {
    re_arena_t a;
    re_tys_t t;
    const re_ty_field_t *f0;
    const re_ty_field_t *f8;
    uint32_t i0;
    uint32_t i1;
    re_arena_init(&a, 1u << 20);
    re_tys_init(&t);
    i0 = re_ty_intern(&t, RE_TY_INT, 4, 0, false, &a);
    i1 = re_ty_intern(&t, RE_TY_INT, 4, 0, false, &a);
    RE_CHECK(i0 != 0 && i0 == i1);
    RE_CHECK(re_ty_field(&t, 0, 4, false, "a", &a));
    RE_CHECK(re_ty_field(&t, 8, 4, false, "b", &a));
    f0 = re_ty_field_at(&t, 0);
    f8 = re_ty_field_at(&t, 8);
    RE_CHECK(f0 && f0->offset == 0 && f0->size == 4);
    RE_CHECK(f8 && f8->offset == 8 && f8->size == 4);
    RE_CHECK(re_ty_field(&t, 0, 2, true, "x", &a));
    RE_CHECK(re_ty_field(&t, 0, 8, false, "a", &a));
    f0 = re_ty_field_at(&t, 0);
    RE_CHECK(f0 && f0->auth && f0->size == 2 && f0->name[0] == 'x' && f0->name[1] == 0);
    re_arena_free(&a);
    return re_test_report("ty");
}
