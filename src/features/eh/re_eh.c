// re_eh.c - collect try and catch scopes for one image.
// Module: feature (C11).
// Owns: the PE unwind walk and the ELF .eh_frame walk.
// Depends: re_eh_priv.h. NULL and an image with no table add nothing.
#include "features/eh/re_eh_priv.h"

void re_eh_init(re_vec_t *v) {
    if (v)
        re_vec_init(v, sizeof(re_eh_try_t));
}

bool re_eh_collect(const re_image_t *im, re_arena_t *a, re_vec_t *out) {
    re_eh_st_t st;
    if (!out)
        return false;
    if (out->esz != sizeof(re_eh_try_t))
        re_vec_init(out, sizeof(re_eh_try_t));
    if (!im || !a)
        return true;
    if (im->kind == RE_IMAGE_PE)
        st = re_eh_pe(im, a, out);
    else if (im->kind == RE_IMAGE_ELF64)
        st = re_eh_elf(im, a, out);
    else
        st = RE_EH_YES;
    return st != RE_EH_OOM;
}
