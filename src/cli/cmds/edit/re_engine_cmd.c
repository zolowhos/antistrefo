// re_engine_cmd.c - the new decompiler: one function from a PE or an ELF image.
// Module: cli (C11).
// Owns: the new-engine JSON object, including the C-like body.
// Depends: re_image, re_code, re_decompile. A file that does not decode adds no body.
#include "cli/cmds/re_cmds3.h"

#include "features/code/re_code.h"
#include "features/code/re_func.h"
#include "features/code/re_jtable.h"
#include "features/code/re_stack.h"
#include "features/code/re_xref.h"
#include "features/dec/re_decompile.h"
#include "features/image/re_image.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_format.h"
#include "features/pe/re_pe.h"
#include "utils/json/re_json.h"
#include "utils/text/re_hex.h"
#include "utils/text/re_strbuf.h"
#include "cli/cmds/re_prep.h"

#include <string.h>

static void name_syms(const re_image_t *im, re_fscan_t *scan) {
    size_t i;
    for (i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        long idx;
        re_func_t *f;
        if (s->kind != 1 || s->name.n == 0)
            continue;
        idx = re_func_index_of(scan, s->va);
        if (idx < 0)
            continue;
        f = RE_VEC_PTR(&scan->funcs, re_func_t, (size_t)idx);
        if (f && f->va == s->va && f->name.n == 0)
            f->name = s->name;
    }
}

static bool bind_code(re_ctx_t *ctx, const char *path, re_file_t *f, re_image_t *im,
                      re_code_t *code) {
    const char *arch;
    const re_disasm_t *dis;
    re_err_code_t e = re_file_open(path, ctx->arena, f);
    if (e != RE_OK) {
        RE_ERR_SETF(ctx->err, e, "cannot open %s", path);
        return false;
    }
    e = re_image_open(f->whole, ctx->arena, im);
    if (e != RE_OK) {
        re_file_close(f);
        RE_ERR_SETF(ctx->err, e, "%s is not a recognized binary", path);
        return false;
    }
    arch = re_disasm_for_machine(im->machine);
    dis = arch ? re_disasm_find(arch) : NULL;
    if (!dis || !re_code_from_image(code, f->whole, im, dis, ctx->arena)) {
        re_file_close(f);
        RE_ERR_SETF(ctx->err, RE_E_UNSUPPORTED, "no disassembler for this image");
        return false;
    }
    return true;
}

static bool parse_at(re_ctx_t *ctx, re_str_t s, const re_image_t *im, uint64_t *out) {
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
    // A value already in the image VA range is left alone. A small value is an RVA.
    *out = acc >= im->base ? acc : im->base + acc;
    return true;
}

static const re_func_t *fn_at(re_ctx_t *ctx, re_code_t *code, re_fscan_t *scan, uint64_t at) {
    long idx = re_func_index_of(scan, at);
    const re_func_t *fn;
    if (idx >= 0) {
        fn = re_func_at(scan, (size_t)idx);
        if (fn && fn->va == at)
            return fn;
    }
    fn = re_func_ensure(code, scan, ctx->arena, at);
    if (fn)
        return fn;
    RE_ERR_SETF(ctx->err, RE_E_USAGE, "no function at 0x%llx", (unsigned long long)at);
    return NULL;
}

static const re_func_t *pick_fn(re_ctx_t *ctx, const re_image_t *im, re_code_t *code,
                                re_fscan_t *scan, const char *pos) {
    uint64_t at = 0;
    if (pos) {
        const re_pe_t *pe = re_image_pe(im);
        const re_func_t *fn = NULL;
        if (pe)
            return re_pick_func_at(ctx, scan, pe, pos, NULL, &fn) ? fn : NULL;
        if (!parse_at(ctx, re_str(pos), im, &at))
            return NULL;
        return fn_at(ctx, code, scan, at);
    }
    if (re_image_n_entry(im) > 0)
        return fn_at(ctx, code, scan, re_image_entry(im, 0));
    if (RE_VEC_LEN(&scan->funcs) > 0)
        return RE_VEC_PTR(&scan->funcs, re_func_t, 0);
    RE_ERR_SET(ctx->err, RE_E_MALFORMED, "no function to decompile");
    return NULL;
}

static void xrefs(re_code_t *code, re_fscan_t *scan, const re_image_t *im, re_arena_t *a,
                  re_xrefset_t *xs) {
    re_xref_build_image(code, scan, im, a, xs);
}

static void write_slots(re_jw_t *w, const re_stack_t *st) {
    uint32_t i;
    re_jw_key(w, "stack_slots");
    re_jw_arr(w);
    for (i = 0; i < st->n_slots && i < RE_SLOT_MAX; i++) {
        re_jw_obj(w);
        re_jw_ki64(w, "disp", st->slots[i]);
        re_jw_obj_end(w);
    }
    re_jw_arr_end(w);
}

static void emit(re_ctx_t *ctx, re_span_t img, re_code_t *code, const re_image_t *im,
                 const re_func_t *fn, uint64_t at, const re_stack_t *st, bool ok, re_str_t src) {
    re_jw_t w;
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", "decompile");
    re_jw_kcstr(&w, "engine", "new");
    re_jw_kcstr(&w, "format", re_format_name(re_format_detect(img)));
    re_jw_kcstr(&w, "arch", re_pe_machine_name(im->machine));
    re_jw_kbool(&w, "ok", ok);
    re_jw_khex(&w, "at", at, 16);
    re_emit_func_bounds(&w, fn);
    re_jw_khex(&w, "va", fn->va, 16);
    re_jw_ku64(&w, "size", fn->size);
    write_slots(&w, st);
    re_decomp_mem_ops(&w, code, fn, at, ctx->limit ? ctx->limit : 200);
    if (fn->name.n)
        re_jw_kstr(&w, "name", fn->name);
    if (st)
        re_jw_kcstr(&w, "cc", re_cc_name(st->cc));
    re_jw_kstr(&w, "text", src);
    re_jw_kstr(&w, "source", src);
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
}

int re_cmd_decompile_new(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    re_file_t f;
    re_image_t im;
    re_code_t code;
    re_fscan_t scan;
    re_xrefset_t xs;
    re_stack_t st;
    re_vec_t tables;
    re_decomp_t d;
    re_strbuf_t text;
    const re_func_t *fn;
    const re_pe_t *pe;
    bool ok;
    if (!path) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "decompile needs a file");
        return re_err_exit_code(RE_E_USAGE);
    }
    if (!bind_code(ctx, path, &f, &im, &code))
        return re_err_exit_code(ctx->err->code);
    re_func_scan(&code, ctx->arena, &scan);
    name_syms(&im, &scan);
    // User renames in the .alt sidecar outrank the image's own symbol names.
    re_prep_names(ctx, path, NULL, &code, &scan, NULL);
    fn = pick_fn(ctx, &im, &code, &scan, re_cmd_positional(argc, argv, 1));
    if (!fn) {
        re_file_close(&f);
        return re_err_exit_code(ctx->err->code);
    }
    pe = re_image_pe(&im);
    xrefs(&code, &scan, &im, ctx->arena, &xs);
    re_stack_analyze_abi(&code, fn, ctx->arena, re_stack_abi_of(&im), &st);
    re_stack_apply_image(&st, pe);
    re_vec_init(&tables, sizeof(re_jtable_t));
    re_jtable_scan(&code, &scan, ctx->arena, &tables);
    memset(&d, 0, sizeof(d));
    d.code = &code;
    d.jtables = &tables;
    d.xrefs = &xs;
    d.arena = ctx->arena;
    d.scan = &scan;
    re_strbuf_init(&text, ctx->arena);
    ok = re_decompile_ok(&d, fn);
    if (ok)
        re_decompile_func(&d, fn, &st, &text);
    emit(ctx, f.whole, &code, &im, fn, fn->va, &st, ok, re_str(text.p ? text.p : ""));
    re_file_close(&f);
    return ok ? 0 : re_err_exit_code(RE_E_MALFORMED);
}
