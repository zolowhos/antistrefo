// re_syms.c - CodeView symbol records from publics, globals, and modules.
// Module: feature (C11).
// Owns: the names and frame sizes a record states, and the VA when a section exists.
// Depends: re_syms.h, re_cv.h. A short record is skipped, not padded out.
#include "features/pdb/syms/re_syms.h"

#include "features/pdb/re_cv.h"

#include <string.h>

typedef struct {
    bool open;
    uint32_t index;
    uint32_t offset;
} proc_cur_t;

static uint64_t place_va(const re_image_t *im, uint16_t section, uint32_t offset) {
    const re_image_sec_t *sec;
    if (!im || section == 0)
        return 0;
    sec = re_image_sec(im, (uint16_t)(section - 1u));
    if (!sec)
        return 0;
    return sec->va + offset;
}

static bool is_proc(uint16_t kind) {
    return kind == RE_CV_S_GPROC32 || kind == RE_CV_S_LPROC32 || kind == RE_CV_S_GPROC32_ID ||
           kind == RE_CV_S_LPROC32_ID;
}

static void add_pub(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t len,
                    re_image_t *im, re_arena_t *a, re_pdb_t *out) {
    uint32_t disp = 0;
    uint16_t seg = 0;
    re_str_t name;
    re_pdb_pub_t pub;
    if (len < 10u || !re_msf_u32(m, s, off + 4u, &disp) || !re_msf_u16(m, s, off + 8u, &seg))
        return;
    if (!re_msf_name(m, s, off + 10u, len - 10u, a, &name, NULL) || name.n == 0)
        return;
    memset(&pub, 0, sizeof(pub));
    pub.section = seg;
    pub.offset = disp;
    pub.va = place_va(im, seg, disp);
    pub.name = name;
    RE_VEC_PUSH(&out->publics, a, pub);
}

static void add_global(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t len,
                       re_image_t *im, re_arena_t *a, re_pdb_t *out) {
    uint32_t disp = 0;
    uint16_t seg = 0;
    re_str_t name;
    re_pdb_pub_t g;
    if (len < 10u || !re_msf_u32(m, s, off + 4u, &disp) || !re_msf_u16(m, s, off + 8u, &seg))
        return;
    if (!re_msf_name(m, s, off + 10u, len - 10u, a, &name, NULL) || name.n == 0)
        return;
    memset(&g, 0, sizeof(g));
    g.section = seg;
    g.offset = disp;
    g.va = place_va(im, seg, disp);
    g.name = name;
    RE_VEC_PUSH(&out->globals, a, g);
}

static void add_proc(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t len,
                     re_image_t *im, re_arena_t *a, re_pdb_t *out, proc_cur_t *cur) {
    uint32_t size = 0;
    uint32_t type = 0;
    uint32_t disp = 0;
    uint16_t seg = 0;
    re_str_t name;
    re_pdb_proc_t proc;
    if (len < 35u || !re_msf_u32(m, s, off + 12u, &size) || !re_msf_u32(m, s, off + 24u, &type))
        return;
    if (!re_msf_u32(m, s, off + 28u, &disp) || !re_msf_u16(m, s, off + 32u, &seg))
        return;
    if (!re_msf_name(m, s, off + 35u, len - 35u, a, &name, NULL) || name.n == 0)
        return;
    memset(&proc, 0, sizeof(proc));
    proc.section = seg;
    proc.offset = disp;
    proc.size = size;
    proc.type_index = type;
    proc.va = place_va(im, seg, disp);
    proc.name = name;
    if (!RE_VEC_PUSH(&out->procs, a, proc))
        return;
    cur->open = true;
    cur->index = (uint32_t)(RE_VEC_LEN(&out->procs) - 1u);
    cur->offset = disp;
}

static void add_frame(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t len,
                      re_pdb_t *out, proc_cur_t *cur) {
    uint32_t frame = 0;
    re_pdb_proc_t *proc;
    if (!cur->open || len < 4u || !re_msf_u32(m, s, off, &frame))
        return;
    proc = RE_VEC_PTR(&out->procs, re_pdb_proc_t, cur->index);
    if (proc)
        proc->frame = frame;
}

static void add_local(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t len,
                      uint16_t kind, re_arena_t *a, re_pdb_t *out, const proc_cur_t *cur) {
    uint32_t disp = 0;
    uint32_t type = 0;
    uint16_t reg = 0;
    uint32_t name_at;
    uint32_t name_max;
    re_str_t name;
    re_pdb_local_t loc;
    if (kind == RE_CV_S_LOCAL) {
        if (len < 6u || !re_msf_u32(m, s, off, &type))
            return;
        name_at = off + 6u;
        name_max = len - 6u;
        disp = 0;
    } else if (kind == RE_CV_S_BPREL32) {
        if (len < 8u || !re_msf_u32(m, s, off, &disp) || !re_msf_u32(m, s, off + 4u, &type))
            return;
        name_at = off + 8u;
        name_max = len - 8u;
        reg = 334u;
    } else {
        if (len < 10u || !re_msf_u32(m, s, off, &disp) || !re_msf_u32(m, s, off + 4u, &type))
            return;
        if (!re_msf_u16(m, s, off + 8u, &reg))
            return;
        name_at = off + 10u;
        name_max = len - 10u;
    }
    if (!re_msf_name(m, s, name_at, name_max, a, &name, NULL) || name.n == 0)
        return;
    memset(&loc, 0, sizeof(loc));
    loc.offset = (int32_t)disp;
    loc.reg = reg;
    loc.type_index = type;
    loc.proc_offset = cur->open ? cur->offset : 0;
    loc.name = name;
    RE_VEC_PUSH(&out->locals, a, loc);
}

static void one_sym(const re_msf_t *m, const re_msf_stream_t *s, uint32_t data, uint32_t len,
                    uint16_t kind, re_image_t *im, re_arena_t *a, re_pdb_t *out, proc_cur_t *cur) {
    if (kind == RE_CV_S_PUB32)
        add_pub(m, s, data, len, im, a, out);
    else if (is_proc(kind))
        add_proc(m, s, data, len, im, a, out, cur);
    else if (kind == RE_CV_S_FRAMEPROC)
        add_frame(m, s, data, len, out, cur);
    else if (kind == RE_CV_S_REGREL32 || kind == RE_CV_S_BPREL32 || kind == RE_CV_S_LOCAL)
        add_local(m, s, data, len, kind, a, out, cur);
    else if (kind == RE_CV_S_GDATA32 || kind == RE_CV_S_LDATA32)
        add_global(m, s, data, len, im, a, out);
    else if (kind == RE_CV_S_END)
        cur->open = false;
}

static void walk(const re_msf_t *m, const re_msf_stream_t *s, uint32_t at, uint32_t end,
                 re_image_t *im, re_arena_t *a, re_pdb_t *out) {
    proc_cur_t cur;
    memset(&cur, 0, sizeof(cur));
    while (at + 4u <= end) {
        uint16_t len = 0;
        uint16_t kind = 0;
        if (!re_msf_u16(m, s, at, &len) || !re_msf_u16(m, s, at + 2u, &kind))
            return;
        if (len < 2u || at + 2u + len > end || at + 2u + len < at)
            return;
        one_sym(m, s, at + 4u, len - 2u, kind, im, a, out, &cur);
        at += 2u + len;
    }
}

void re_syms_publics(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                     re_pdb_t *out) {
    uint32_t hash = 0;
    uint32_t end;
    if (!s || s->size < 28u || !re_msf_u32(m, s, 0, &hash))
        return;
    end = 28u + hash;
    if (end < 28u || end > s->size)
        end = s->size;
    walk(m, s, 28u, end, im, a, out);
}

void re_syms_globals(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                     re_pdb_t *out) {
    uint32_t sig = 0;
    uint32_t at = 0;
    if (!s || s->size < 4u)
        return;
    if (re_msf_u32(m, s, 0, &sig) && (sig == 4u || sig == 1u || sig == 2u))
        at = 4u;
    walk(m, s, at, s->size, im, a, out);
}

void re_syms_module(const re_msf_t *m, const re_msf_stream_t *s, re_image_t *im, re_arena_t *a,
                    re_pdb_t *out) {
    re_syms_globals(m, s, im, a, out);
}
