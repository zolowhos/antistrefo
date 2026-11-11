// re_tc_cmd.c - print toolchain facts for one file.
// Module: cli (C11).
// Owns: the JSON envelope. The scan lives in re_tc.
// Depends: re_tc.h. One object on stdout. Errors stay in ctx->err.
#include "cli/cmds/edit/re_tc_cmd.h"

#include "features/toolchain/re_tc.h"
#include "utils/json/re_json.h"
#include "utils/mem/re_buf.h"

static const char *kind_name(uint8_t kind) {
    if (kind == RE_TC_RICH)
        return "rich";
    if (kind == RE_TC_COMMENT)
        return "comment";
    if (kind == RE_TC_SECTION)
        return "section";
    if (kind == RE_TC_STARTUP)
        return "startup";
    return "other";
}

int re_cmd_toolchain(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    re_file_t f;
    re_vec_t facts;
    re_jw_t w;
    re_err_code_t e;
    (void)argc;
    (void)argv;
    e = re_file_open(path, ctx->arena, &f);
    if (e != RE_OK) {
        RE_ERR_SET(ctx->err, e, "toolchain open failed");
        return re_err_exit_code(e);
    }
    e = re_tc_scan(f.whole, ctx->arena, &facts);
    if (e != RE_OK) {
        re_file_close(&f);
        RE_ERR_SET(ctx->err, e, "no toolchain evidence");
        return re_err_exit_code(e);
    }
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", "toolchain");
    re_jw_key(&w, "facts");
    re_jw_arr(&w);
    for (size_t i = 0; i < RE_VEC_LEN(&facts); i++) {
        const re_tc_fact_t *t = RE_VEC_PTR(&facts, re_tc_fact_t, i);
        re_jw_obj(&w);
        re_jw_kcstr(&w, "kind", kind_name(t->kind));
        if (t->kind == RE_TC_RICH) {
            re_jw_ku64(&w, "product", t->prod);
            re_jw_ku64(&w, "build", t->build);
            re_jw_ku64(&w, "count", t->count);
        } else if (t->text.p) {
            re_jw_kstr(&w, "text", t->text);
        }
        re_jw_obj_end(&w);
    }
    re_jw_arr_end(&w);
    re_jw_ku64(&w, "count", RE_VEC_LEN(&facts));
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
    re_file_close(&f);
    return 0;
}
