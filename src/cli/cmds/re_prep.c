// re_prep.c - the shared preamble of the code reading commands.
// Module: cli (C11).
// Owns: opening, parsing, and the JSON envelope. Nothing here knows a command.
// Depends: re_prep.h.
#include "cli/cmds/re_prep.h"

#include "features/analysis/re_alt.h"
#include "features/analysis/re_analyze.h"
#include "features/code/find/re_callers.h"
#include "features/code/re_func.h"
#include "features/golang/re_gopath.h"
#include "features/lib/re_sigfile.h"
#include "features/pdb/re_symname.h"
#include "features/pe/re_format.h"
#include "features/pe/re_pe.h"
#include "features/stub/re_stub.h"
#include "utils/text/re_hex.h"
#include "utils/text/re_strbuf.h"

#include <string.h>

// Which registered backend an image's machine field asks for. Mapping lives in
// re_disasm_for_machine so analyze and the commands cannot drift apart.
static const char *backend_for(uint16_t machine) {
    return re_disasm_for_machine(machine);
}

// A Linux file for the commands that decode. They read the header record for the machine
// and for where the image lies, so those fields are filled in from the ELF; its tables
// stay empty and valid stays false, because there is no PE to have any.
static bool prepare_elf(re_ctx_t *ctx, re_file_t *f, re_pe_t *pe, re_code_t *code) {
    re_image_t *im = (re_image_t *)re_arena_calloc(ctx->arena, 1, sizeof(*im));
    const char *arch;
    uint64_t lo = 0;
    uint64_t hi = 0;
    if (!im || re_image_open(f->whole, ctx->arena, im) != RE_OK || im->kind != RE_IMAGE_ELF64)
        return false;
    arch = backend_for(im->machine);
    if (!arch || !re_code_from_image(code, f->whole, im, re_disasm_find(arch), ctx->arena))
        return false;
    re_code_window(code, &lo, &hi);
    re_image_fill_pe(im, hi, pe);
    return true;
}

// The shared body of the two preps. need_decoder is the line between them: a command
// that decodes instructions refuses to run without a backend for the image's machine,
// because decoding with the wrong one produced confident nonsense (SysV calling
// conventions on a stdcall binary). A command that only reads the parser's output and
// the raw bytes continues instead, because re_code_init binds the image, the machine
// and the base before it reports that it cannot decode, and that is everything address
// translation needs.
static bool prepare(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code,
                    bool need_decoder) {
    re_err_code_t e = re_file_open(path, ctx->arena, f);
    if (e != RE_OK) {
        RE_ERR_SETF(ctx->err, e, "cannot open %s", path);
        return false;
    }
    e = re_pe_parse(f->whole, ctx->arena, pe);
    if (e != RE_OK) {
        if (need_decoder && prepare_elf(ctx, f, pe, code))
            return true;
        RE_ERR_SETF(ctx->err, e, "cannot parse %s", path);
        return false;
    }
    const char *want = backend_for(pe->machine);
    const re_disasm_t *d = want ? re_disasm_find(want) : NULL;
    if (!re_code_init(code, f->whole, pe, d, ctx->arena) && (need_decoder || d || !pe->valid)) {
        // The backend either does not exist for this machine or declined the image;
        // with no backend the context above is still bound, so only a decoder consumer
        // has to stop here.
        RE_ERR_SETF(ctx->err, RE_E_UNSUPPORTED, "no disassembler for %s in this build",
                    re_pe_machine_name(pe->machine));
        return false;
    }
    return true;
}

re_analysis_t *re_prep_session(re_ctx_t *ctx, const char *path) {
    if (!path)
        return NULL;
    if (!ctx->session && ctx->lend)
        ctx->session = ctx->lend(ctx->lease, path);
    if (ctx->session && re_str_eq_cstr(ctx->session->path, path))
        return ctx->session;
    return NULL;
}

bool re_prep_fresh(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code,
                   re_fscan_t *scan, re_xrefset_t *xs) {
    if (!re_prepare(ctx, path, f, pe, code))
        return false;
    re_func_scan(code, ctx->arena, scan);
    if (xs)
        re_xref_build_image(code, scan, code->image, ctx->arena, xs);
    return true;
}

// The shell's session is left out on purpose. It is not checked against the file on
// disk, and the shell has always answered these commands from the file as it is now.
bool re_prep_scan(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code,
                  re_fscan_t *scan, re_xrefset_t *xs) {
    re_analysis_t *an = ctx->lend ? re_prep_session(ctx, path) : NULL;
    // A file these commands refuse has to be refused the same way, so it takes the
    // ordinary road to its error message.
    if (!an || !an->has_code)
        return re_prep_fresh(ctx, path, f, pe, code, scan, xs);
    memset(f, 0, sizeof(*f)); // no mapping of its own, so closing it does nothing
    f->path = re_span(an->path.p, an->path.n);
    f->whole = an->file.whole;
    f->size = an->file.size;
    *pe = an->pe;
    *code = an->code;
    *scan = an->scan;
    if (xs)
        *xs = an->xs;
    return true;
}

static bool own_vec(re_vec_t *v, re_arena_t *a) {
    void *p = re_arena_memdup(a, v->base, v->len * v->esz);
    if (!p)
        return false;
    v->base = (unsigned char *)p;
    v->cap = v->len; // the next push moves it, still inside this arena
    return true;
}

bool re_prep_own(re_ctx_t *ctx, re_code_t *code, re_fscan_t *scan) {
    uint64_t *bits = (uint64_t *)re_arena_memdup(ctx->arena, code->bits, code->n_words * 8u);
    if (!bits || !own_vec(&scan->funcs, ctx->arena) || !own_vec(&scan->edges, ctx->arena))
        return false;
    code->bits = bits;
    code->arena = ctx->arena;
    if (code->starts)
        code->starts = (uint64_t *)re_arena_memdup(ctx->arena, code->starts, code->n_words * 8u);
    return true;
}

re_analysis_t *re_prep_analysis(re_ctx_t *ctx, const char *path, re_arena_t *own) {
    re_analysis_t *an = re_prep_session(ctx, path);
    if (an)
        return re_analysis_run_all(an) ? an : NULL;
    an = (re_analysis_t *)re_arena_alloc(own, sizeof(*an));
    if (!an || !re_analysis_open(an, own, path) || !re_analysis_run_all(an))
        return NULL;
    return an;
}

bool re_prepare(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code) {
    return prepare(ctx, path, f, pe, code, true);
}

bool re_prepare_loose(re_ctx_t *ctx, const char *path, re_file_t *f, re_pe_t *pe, re_code_t *code) {
    return prepare(ctx, path, f, pe, code, false);
}

void re_envelope(re_jw_t *w, const char *tool, re_span_t img, const re_pe_t *pe) {
    // `arch` is the image's own machine field, the same answer info and triage
    // give, so every report agrees on what it opened. The backend is the one that
    // can decode that machine in this build, or none: naming the compiled-in
    // x86-64 decoder on an x86 image is the same lie the prep split exists to stop.
    const char *want = backend_for(pe->machine);
    const char *backend = (want && re_disasm_find(want)) ? want : "none";
    re_jw_obj(w);
    re_jw_kcstr(w, "schema", RE_SCHEMA);
    re_jw_kcstr(w, "tool", tool);
    re_jw_kcstr(w, "format", re_format_name(re_format_detect(img)));
    re_jw_kcstr(w, "arch", re_pe_machine_name(pe->machine));
    re_jw_kcstr(w, "disasm_backend", backend);
    re_jw_ku64(w, "size", img.n);
    re_jw_ku64(w, "image_base", pe->image_base);
}

// The names the image states about itself, before any pattern is consulted. A Go binary
// lists every function it contains and what each is called, which is evidence a signature
// cannot produce, and the signature pass below leaves those functions alone. A file with
// no such table costs one search and no names.
static size_t name_from_image(re_ctx_t *ctx, re_code_t *code, re_fscan_t *scan) {
    re_vec_t syms;
    re_goinfo_t info;
    uint64_t lo = 0;
    uint64_t hi = 0;
    re_vec_init(&syms, sizeof(re_gosym_t));
    re_code_window(code, &lo, &hi);
    if (!re_gopath_scan(code->img, lo, hi,
                        re_code_pe(code) ? code->base + re_code_pe(code)->entry_rva : code->base,
                        ctx->arena, &syms, &info))
        return 0;
    re_go_seed(scan, &syms, hi, ctx->arena);
    return re_symbols_apply(scan, &syms);
}

// The lent analysis was named when it was opened, and holds the reader's renames. It
// recorded the size of the set that did it, also when it came from a database.
static size_t count_names(const re_analysis_t *an, re_flirt_load_stat_t *stat) {
    size_t named = an->sym_named + an->named;
    if (stat)
        *stat = an->sigstat;
    for (size_t i = 0; i < RE_VEC_LEN(&an->scan.funcs); i++)
        named += re_str_eq_cstr(re_func_at(&an->scan, i)->module, "alt") ? 1u : 0u;
    return named;
}

size_t re_prep_names(re_ctx_t *ctx, const char *path, const char *sigfile, re_code_t *code,
                     re_fscan_t *scan, re_flirt_load_stat_t *stat) {
    re_vec_t sigs;
    re_sigdb_t db;
    re_alt_t alt;
    size_t named;
    if (ctx->lend && ctx->session && !sigfile && ctx->session->scan.funcs.base == scan->funcs.base)
        return count_names(ctx->session, stat);
    named = re_symname_apply(code->image, path, scan, ctx->arena);
    named += name_from_image(ctx, code, scan);
    if (stat) {
        stat->before = 0;
        stat->loaded = 0;
        stat->rejected = 0;
        stat->skipped = 0;
    }
    re_vec_init(&sigs, sizeof(re_sig_t));
    re_flirt_builtin(ctx->arena, code->image ? code->image->machine : 0u, &sigs);
    if (stat)
        stat->before = RE_VEC_LEN(&sigs);
    if (sigfile)
        re_sigfile_load(ctx->arena, sigfile, &sigs, stat);
    re_sigdb_build(ctx->arena, &sigs, &db);
    named += re_flirt_name_all(&db, code, scan);
    named += re_stub_name_all(code, scan, ctx->arena);
    // User renames in "<path>.alt" win over image and signature names.
    re_alt_init(&alt, ctx->arena);
    if (path && re_alt_load(&alt, path))
        named += re_alt_apply(scan, &alt);
    return named;
}

bool re_parse_addr(re_ctx_t *ctx, re_str_t s, const re_pe_t *pe, uint64_t *out) {
    uint64_t acc = 0;
    uint64_t mul = 10;
    size_t i = 0;
    if (s.n > 2 && s.p[0] == '0' && (s.p[1] == 'x' || s.p[1] == 'X')) {
        mul = 16;
        i = 2;
    }
    if (i >= s.n) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "expected an address");
        return false;
    }
    for (; i < s.n; i++) {
        int d = re_hex_val(s.p[i]);
        if (d < 0 || (uint64_t)d >= mul) {
            RE_ERR_SETF(ctx->err, RE_E_USAGE, "cannot read an address from %s", s.p);
            return false;
        }
        acc = acc * mul + (uint64_t)d;
    }
    // Image-base window => VA; otherwise treat the value as an RVA.
    bool in_image = acc >= pe->image_base && (acc - pe->image_base) < pe->size_of_image;
    *out = in_image ? acc : pe->image_base + acc;
    return true;
}

bool re_str_looks_like_addr(re_str_t s) {
    size_t i = 0;
    if (s.n == 0)
        return false;
    if (s.n > 2 && s.p[0] == '0' && (s.p[1] == 'x' || s.p[1] == 'X'))
        i = 2;
    if (i >= s.n)
        return false;
    for (; i < s.n; i++) {
        if (re_hex_val(s.p[i]) < 0)
            return false;
    }
    return true;
}

void re_emit_func_bounds(re_jw_t *w, const re_func_t *f) {
    re_jw_khex(w, "func_va", f->va, 16);
    re_jw_ku64(w, "func_rva", f->rva);
    re_jw_ku64(w, "func_size", f->size);
    re_jw_khex(w, "func_end", f->va + f->size, 16);
    if (f->flags & RE_FUNC_UNWIND)
        re_jw_kbool(w, "unwind", true);
}

bool re_snap_insn_va(re_code_t *code, uint64_t fn_va, uint64_t at, uint64_t *insn_va) {
    uint64_t va = fn_va;
    if (!insn_va || at < fn_va)
        return false;
    *insn_va = at;
    while (va <= at) {
        re_insn_t in;
        if (!re_code_insn(code, va, &in) || in.size == 0)
            return false;
        if (at < va + in.size) {
            *insn_va = va;
            return true;
        }
        va += in.size;
        if (va - fn_va > 65536u)
            return false;
    }
    return false;
}

bool re_render_insn_at(re_ctx_t *ctx, re_code_t *code, uint64_t va, re_str_t *text, uint32_t *len) {
    re_insn_t in;
    re_strbuf_t line;
    if (!code || !code->dis || !re_code_insn(code, va, &in))
        return false;
    re_strbuf_init(&line, ctx->arena);
    code->dis->render(code->dis->ctx, &in, ctx->arena, &line);
    if (text)
        *text = re_str(line.p ? line.p : "");
    if (len)
        *len = in.size;
    return true;
}

bool re_pick_func_at(re_ctx_t *ctx, const re_fscan_t *scan, const re_pe_t *pe, const char *pos,
                     uint64_t *at_out, const re_func_t **out) {
    uint64_t at = 0;
    long fi;
    if (pos) {
        if (!re_parse_addr(ctx, re_str(pos), pe, &at))
            return false;
    } else {
        if (!pe->entry_rva) {
            RE_ERR_SET(ctx->err, RE_E_MALFORMED, "no entry point, pass an address");
            return false;
        }
        at = pe->image_base + pe->entry_rva;
    }
    if (at_out)
        *at_out = at;
    fi = re_func_home(scan, pe, at);
    if (fi < 0) {
        RE_ERR_SETF(ctx->err, RE_E_USAGE, "no function at 0x%llx", (unsigned long long)at);
        return false;
    }
    *out = re_func_at(scan, (size_t)fi);
    return true;
}
