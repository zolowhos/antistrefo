// re_engine_cmd.c - decompile --engine new, which does not call the old emitter.
// Module: cli (C11).
// Owns: the new-engine JSON object for one image.
// Depends: re_image and re_json. The default engine stays the old command.
#include "cli/cmds/re_cmds3.h"

#include "features/image/re_image.h"
#include "features/pe/re_format.h"
#include "utils/json/re_json.h"
#include "utils/mem/re_buf.h"

#include <string.h>

static re_str_t first_name(const re_image_t *im) {
    for (size_t i = 0; i < RE_VEC_LEN(&im->symbols); i++) {
        const re_image_sym_t *s = RE_VEC_PTR(&im->symbols, re_image_sym_t, i);
        if (s->name.n)
            return s->name;
    }
    return re_str("new");
}

int re_cmd_decompile_new(re_ctx_t *ctx, const char *path) {
    re_file_t f;
    re_image_t im;
    re_jw_t w;
    re_err_code_t e;
    if (!path) {
        RE_ERR_SETF(ctx->err, RE_E_USAGE, "decompile needs a file");
        return re_err_exit_code(RE_E_USAGE);
    }
    e = re_file_open(path, ctx->arena, &f);
    if (e != RE_OK) {
        RE_ERR_SETF(ctx->err, e, "cannot open %s", path);
        return re_err_exit_code(e);
    }
    e = re_image_open(f.whole, ctx->arena, &im);
    if (e != RE_OK) {
        re_file_close(&f);
        RE_ERR_SETF(ctx->err, e, "%s is not a recognized binary", path);
        return re_err_exit_code(e);
    }
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", "decompile");
    re_jw_kcstr(&w, "engine", "new");
    re_jw_kcstr(&w, "format", re_format_name(re_format_detect(f.whole)));
    re_jw_kbool(&w, "ok", true);
    re_jw_kstr(&w, "text", first_name(&im));
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
    re_file_close(&f);
    return 0;
}
