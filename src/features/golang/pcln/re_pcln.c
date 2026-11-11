// re_pcln.c - read a validated pclntab into function records.
// Module: feature (C11).
// Owns: row checks, pc-value decode, file names, and the inline tree.
// Depends: re_pcln.h, re_buf, re_str. A name offset of zero is unnamed, which
//           is what the runtime stores, not a name read from the wrong place.
#include "features/golang/pcln/re_pcln.h"

#include "features/golang/re_gopath.h"

#include "utils/mem/re_buf.h"

#include <string.h>

static bool printable(re_span_t s) {
    size_t i;
    if (s.n == 0 || s.n >= RE_GO_NAME_MAX)
        return false;
    for (i = 0; i < s.n; i++) {
        if (s.p[i] < 0x20u || s.p[i] > 0x7eu)
            return false;
    }
    return true;
}

static bool cstr_at(re_span_t img, uint64_t off, re_str_t *out) {
    re_span_t s;
    if (!re_rd_cstr(img, off, RE_GO_NAME_MAX, &s) || !printable(s))
        return false;
    *out = re_strn((const char *)s.p, s.n);
    return true;
}

static int32_t zig(uint32_t u) {
    if (u & 1u)
        return (int32_t)(~(u >> 1));
    return (int32_t)(u >> 1);
}

static bool step(re_span_t img, uint64_t *off, uint64_t end, uint32_t quantum, uint64_t *pc,
                 int32_t *val, bool first) {
    uint32_t uv = 0;
    uint32_t pd = 0;
    if (!re_golay_uvar(img, off, end, &uv))
        return false;
    if (uv == 0 && !first)
        return false;
    *val += zig(uv);
    if (!re_golay_uvar(img, off, end, &pd))
        return false;
    *pc += (uint64_t)pd * quantum;
    return true;
}

bool re_pcln_value(re_span_t img, const re_go_head_t *h, uint32_t off, uint64_t entry,
                   uint64_t target, int32_t *out) {
    uint64_t pc = entry;
    uint64_t at;
    int32_t val = -1;
    bool first = true;
    if (!h || !out || off == 0 || h->pctab > img.n || off > img.n - h->pctab)
        return false;
    at = h->pctab + off;
    while (at < img.n) {
        uint64_t before = pc;
        if (!step(img, &at, img.n, h->quantum ? h->quantum : 1u, &pc, &val, first))
            break;
        first = false;
        if (target < pc) {
            (void)before;
            *out = val;
            return true;
        }
    }
    return false;
}

static bool echo_ok(re_span_t img, const re_go_head_t *h, uint64_t entry, uint64_t foff) {
    uint64_t rec = 0;
    uint64_t at = h->func_base + foff;
    if (foff > img.n || h->func_base > img.n - foff)
        return false;
    return re_golay_u(img, at, h->entry_size, &rec) && rec == entry;
}

static bool has_entry(re_span_t img, const re_go_head_t *h, uint64_t text, uint64_t entry_va) {
    uint32_t lo = 0;
    uint32_t hi = h->nfunc;
    uint64_t want;
    if (h->entry_off) {
        if (entry_va < text || entry_va - text > 0xffffffffu)
            return false;
        want = entry_va - text;
    } else {
        want = entry_va;
    }
    while (lo < hi) {
        uint64_t e = 0;
        uint64_t f = 0;
        uint32_t mid = lo + (hi - lo) / 2u;
        if (!re_golay_row(img, h, mid, &e, &f))
            return false;
        if (e == want)
            return true;
        if (e < want)
            lo = mid + 1u;
        else
            hi = mid;
    }
    return false;
}

static bool read_name(re_span_t img, const re_go_head_t *h, uint64_t rec, const re_go_floc_t *fl,
                      re_str_t *name) {
    uint32_t no = 0;
    *name = re_str("");
    if (fl->name == RE_GO_ABSENT || !re_rd32(img, rec + fl->name, &no) || no == 0)
        return true;
    if (h->names > img.n || (uint64_t)no > img.n - h->names)
        return true;
    if (!cstr_at(img, h->names + no, name))
        *name = re_str("");
    if (re_str_starts_cstr(*name, "go:"))
        *name = re_str("");
    return true;
}

static bool field_u32(re_span_t img, uint64_t rec, uint16_t off, uint32_t *out) {
    *out = 0;
    if (off == RE_GO_ABSENT)
        return true;
    return re_rd32(img, rec + off, out);
}

static void read_inl(re_span_t img, const re_go_head_t *h, uint64_t rec, const re_go_floc_t *fl,
                     uint32_t npc, uint32_t nfd, re_arena_t *a, re_vec_t *inls, re_gofunc_t *fn) {
    uint64_t fd;
    uint32_t inl = 0;
    uint64_t at;
    fn->inl0 = inls ? (uint32_t)RE_VEC_LEN(inls) : 0;
    fn->n_inl = 0;
    if (!inls || nfd <= 3u || fl->end == RE_GO_ABSENT)
        return;
    fd = rec + fl->end + (uint64_t)npc * 4u;
    if (!re_rd32(img, fd + 12u, &inl) || inl == 0 || inl == 0xffffffffu)
        return;
    at = h->at + inl;
    while (at + 16u <= img.n) {
        re_goinl_t node;
        uint32_t no = 0;
        uint32_t parent = 0;
        uint32_t line = 0;
        uint8_t id = 0;
        re_str_t nm;
        if (!re_rd8(img, at, &id) || !re_rd32(img, at + 4u, &no))
            break;
        if (!re_rd32(img, at + 8u, &parent) || !re_rd32(img, at + 12u, &line))
            break;
        if (h->names > img.n || (uint64_t)no > img.n - h->names ||
            !cstr_at(img, h->names + no, &nm))
            break;
        node.name = nm;
        node.parent_pc = (int32_t)parent;
        node.line = (int32_t)line;
        node.func_id = id;
        if (!RE_VEC_PUSH(inls, a, node))
            break;
        fn->n_inl++;
        at += 16u;
    }
}

static void bind_file(re_span_t img, const re_go_head_t *h, const re_go_floc_t *fl, uint64_t rec,
                      re_gofunc_t *fn) {
    int32_t fno = 0;
    uint32_t cu = 0;
    uint32_t slot = 0;
    re_str_t nm = re_str("");
    if (!re_pcln_value(img, h, fn->pcfile_off, fn->va, fn->va, &fno) || fno < 0)
        return;
    if (h->ver == 12 && !h->names_only) {
        uint64_t bytes = ((uint64_t)h->nfunc * 2u + 1u) * h->field;
        uint32_t fileoff = 0;
        uint32_t off = 0;
        if (!re_rd32(img, h->functab + bytes, &fileoff))
            return;
        if (!re_rd32(img, h->at + fileoff + 4u + (uint64_t)fno * 4u, &off) || off == 0)
            return;
        if (cstr_at(img, h->at + off, &nm)) {
            fn->file = nm;
            fn->has_file = true;
        }
        return;
    }
    if (fl->cu != RE_GO_ABSENT)
        field_u32(img, rec, fl->cu, &cu);
    if (!re_rd32(img, h->cutab + ((uint64_t)cu + (uint64_t)fno) * 4u, &slot))
        return;
    if (slot == 0xffffffffu)
        return;
    if (cstr_at(img, h->filetab + slot, &nm)) {
        fn->file = nm;
        fn->has_file = true;
    }
}

static bool read_offs(re_span_t img, uint64_t rec, const re_go_floc_t *fl, re_gofunc_t *fn,
                      uint32_t *npc, uint32_t *nfd) {
    uint32_t args = 0;
    uint32_t pcsp = 0;
    uint32_t pcfile = 0;
    uint32_t pcln = 0;
    uint8_t b = 0;
    *npc = 0;
    *nfd = 0;
    if (!field_u32(img, rec, fl->args, &args) || !field_u32(img, rec, fl->pcsp, &pcsp))
        return false;
    if (!field_u32(img, rec, fl->pcfile, &pcfile) || !field_u32(img, rec, fl->pcln, &pcln))
        return false;
    if (!field_u32(img, rec, fl->npc, npc))
        return false;
    if (fl->nfd_u32)
        field_u32(img, rec, fl->nfd, nfd);
    else if (fl->nfd != RE_GO_ABSENT && re_rd8(img, rec + fl->nfd, &b))
        *nfd = b;
    b = 0;
    if (fl->id != RE_GO_ABSENT && re_rd8(img, rec + fl->id, &b))
        fn->func_id = b;
    b = 0;
    if (fl->flag != RE_GO_ABSENT && re_rd8(img, rec + fl->flag, &b))
        fn->flag = b;
    fn->args = args;
    fn->pcsp_off = pcsp;
    fn->pcfile_off = pcfile;
    fn->pcln_off = pcln;
    return true;
}

static bool one_func(re_span_t img, const re_go_head_t *h, const re_go_floc_t *fl, uint32_t i,
                     uint64_t text_lo, uint64_t text_hi, re_arena_t *a, re_vec_t *inls,
                     re_gofunc_t *fn) {
    uint64_t entry = 0;
    uint64_t foff = 0;
    uint64_t rec;
    uint64_t next = 0;
    uint64_t nf = 0;
    uint32_t npc = 0;
    uint32_t nfd = 0;
    int32_t sp = 0;
    int32_t line = 0;
    memset(fn, 0, sizeof(*fn));
    if (!re_golay_row(img, h, i, &entry, &foff) || !echo_ok(img, h, entry, foff))
        return false;
    if (h->entry_off && i == 0 && entry != 0)
        return false;
    fn->va = h->entry_off ? text_lo + entry : entry;
    if (fn->va < text_lo || fn->va >= text_hi)
        return false;
    if (i + 1u < h->nfunc && re_golay_row(img, h, i + 1u, &next, &nf))
        fn->end_va = h->entry_off ? text_lo + next : next;
    else
        fn->end_va = text_hi;
    rec = h->func_base + foff;
    if (!read_name(img, h, rec, fl, &fn->name))
        return false;
    if (!read_offs(img, rec, fl, fn, &npc, &nfd))
        return false;
    fn->file = re_str("");
    fn->has_sp = re_pcln_value(img, h, fn->pcsp_off, fn->va, fn->va, &sp);
    fn->sp = fn->has_sp ? sp : 0;
    fn->has_line = re_pcln_value(img, h, fn->pcln_off, fn->va, fn->va, &line);
    fn->line = fn->has_line ? line : 0;
    fn->has_file = false;
    bind_file(img, h, fl, rec, fn);
    read_inl(img, h, rec, fl, npc, nfd, a, inls, fn);
    return true;
}

bool re_pcln_read(re_span_t img, const re_go_head_t *h, uint64_t text_lo, uint64_t text_hi,
                  uint64_t entry_va, re_arena_t *a, re_vec_t *funcs, re_vec_t *inls) {
    re_go_floc_t fl;
    uint32_t i;
    uint64_t prev = 0;
    size_t named = 0;
    size_t total = 0;
    if (!h || !a || !funcs || text_hi <= text_lo || !re_golay_floc(h, &fl))
        return false;
    if (!has_entry(img, h, text_lo, entry_va))
        return false;
    for (i = 0; i < h->nfunc; i++) {
        re_gofunc_t fn;
        if (!one_func(img, h, &fl, i, text_lo, text_hi, a, inls, &fn))
            return false;
        if (total && fn.va < prev)
            return false;
        prev = fn.va;
        if (fn.name.n)
            named++;
        total++;
        if (!RE_VEC_PUSH(funcs, a, fn))
            return false;
    }
    return total > 0 && named * 2u >= total;
}

static bool file12(re_span_t img, const re_go_head_t *h, re_arena_t *a, re_vec_t *files) {
    uint64_t bytes = ((uint64_t)h->nfunc * 2u + 1u) * h->field;
    uint32_t fileoff = 0;
    uint32_t n = 0;
    uint32_t i;
    uint64_t ft;
    if (h->functab > img.n || bytes > img.n - h->functab)
        return false;
    if (!re_rd32(img, h->functab + bytes, &fileoff))
        return false;
    if ((uint64_t)fileoff > img.n || h->at > img.n - fileoff)
        return false;
    ft = h->at + fileoff;
    if (!re_rd32(img, ft, &n) || n > RE_GO_NFUNC_MAX)
        return false;
    for (i = 0; i < n; i++) {
        uint32_t off = 0;
        re_str_t nm = re_str("");
        if (!re_rd32(img, ft + 4u + (uint64_t)i * 4u, &off))
            break;
        if (off != 0 && (uint64_t)off < img.n && h->at <= img.n - off)
            cstr_at(img, h->at + off, &nm);
        if (nm.n && !RE_VEC_PUSH(files, a, nm))
            return false;
    }
    return true;
}

static bool file116(re_span_t img, const re_go_head_t *h, re_arena_t *a, re_vec_t *files) {
    uint64_t at = h->filetab;
    uint32_t i;
    for (i = 0; i < h->nfiles && at < img.n; i++) {
        re_str_t nm;
        if (!cstr_at(img, at, &nm))
            break;
        if (!RE_VEC_PUSH(files, a, nm))
            return false;
        at += nm.n + 1u;
    }
    return true;
}

bool re_pcln_files(re_span_t img, const re_go_head_t *h, re_arena_t *a, re_vec_t *files) {
    if (!h || !a || !files)
        return false;
    if (h->ver == 12 && !h->names_only)
        return file12(img, h, a, files);
    return file116(img, h, a, files);
}
