// re_algo_cmd.c - the algos command: which ciphers, hashes and formats a file carries.
// Module: cli (C11).
// Owns: grouping the evidence by algorithm and writing it as JSON.
// Depends: re_prep, re_algo, re_json. Any PE or ELF64 file.
#include "cli/cmds/find/re_algo_cmd.h"

#include "features/algo/re_algo.h"
#include "cli/cmds/re_prep.h"

#define USERS_SHOWN 16u

// True when word turns up in text, in any case. No word matches everything.
static bool holds(const char *text, const char *word) {
    re_str_t t = re_str(text), w = re_str(word);
    for (size_t i = 0; i + w.n <= t.n; i++) {
        if (re_str_istarts_cstr(re_strn(t.p + i, t.n - i), word ? word : ""))
            return true;
    }
    return false;
}

static bool wanted(const re_algo_hit_t *h, const char *word) {
    return !word || holds(h->algo, word) || holds(h->kind, word);
}

static void evidence(re_jw_t *w, const re_algo_hit_t *h, const re_code_t *code,
                     const re_fscan_t *scan) {
    re_jw_obj(w);
    re_jw_kcstr(w, "what", h->what);
    re_jw_kcstr(w, "how", re_algo_how_name(h->how));
    re_jw_khex(w, "va", h->va, 16);
    re_jw_ku64(w, "rva", h->va - code->base);
    if (h->how == RE_ALGO_TABLE)
        re_jw_ku64(w, "size", h->size);
    re_jw_ku64(w, "n_functions", h->n_funcs);
    re_jw_key(w, "functions");
    re_jw_arr(w);
    for (uint32_t i = 0; i < h->n_funcs && i < USERS_SHOWN; i++) {
        const re_func_t *f = re_func_at(scan, h->funcs[i]);
        re_jw_obj(w);
        re_jw_khex(w, "va", f->va, 16);
        re_jw_ku64(w, "rva", f->rva);
        re_jw_kstr(w, "name", f->name);
        re_jw_obj_end(w);
    }
    re_jw_arr_end(w);
    re_jw_obj_end(w);
}

int re_cmd_algos(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    re_file_t f;
    re_pe_t pe;
    re_code_t code;
    re_fscan_t scan;
    re_xrefset_t xs;
    re_vec_t hits;
    const char *word = re_cmd_positional(argc, argv, 1);
    if (!re_prep_scan(ctx, path, &f, &pe, &code, &scan, &xs))
        return re_err_exit_code(ctx->err->code);
    re_prep_names(ctx, path, NULL, &code, &scan, NULL);
    size_t n = re_algo_scan(&code, &scan, &xs, ctx->arena, &hits), algos = 0, shown = 0;
    re_jw_t w;
    re_jw_init(&w, ctx->arena);
    re_envelope(&w, "algos", f.whole, &pe);
    re_jw_key(&w, "algorithms");
    re_jw_arr(&w);
    for (size_t i = 0; i < n;) {
        const re_algo_hit_t *first = RE_VEC_PTR(&hits, re_algo_hit_t, i);
        size_t end = i;
        while (end < n &&
               re_str_eq_cstr(re_str(first->algo), RE_VEC_PTR(&hits, re_algo_hit_t, end)->algo))
            end++;
        if (wanted(first, word)) {
            re_jw_obj(&w);
            re_jw_kcstr(&w, "algo", first->algo);
            re_jw_kcstr(&w, "kind", first->kind);
            re_jw_key(&w, "evidence");
            re_jw_arr(&w);
            for (size_t k = i; k < end && shown < ctx->limit; k++, shown++)
                evidence(&w, RE_VEC_PTR(&hits, re_algo_hit_t, k), &code, &scan);
            re_jw_arr_end(&w);
            re_jw_ku64(&w, "total", end - i);
            re_jw_obj_end(&w);
            algos++;
        }
        i = end;
    }
    re_jw_arr_end(&w);
    re_jw_ku64(&w, "count", algos);
    re_jw_ku64(&w, "shown", shown);
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
    re_file_close(&f);
    return 0;
}
