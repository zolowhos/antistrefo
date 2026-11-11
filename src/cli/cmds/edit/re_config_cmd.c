// re_config_cmd.c - get, set, and list the user config file.
// Module: cli (C11).
// Owns: the JSON envelope for the config command.
// Depends: re_config. Stdout is one object. Errors stay in ctx->err.
#include "cli/cmds/edit/re_config_cmd.h"

#include "utils/json/re_json.h"
#include "utils/sys/re_config.h"
#include "utils/sys/re_fsave.h"
#include "utils/text/re_str.h"

static int fail(re_ctx_t *ctx, re_err_code_t code, const char *msg) {
    RE_ERR_SET(ctx->err, code, msg);
    return re_err_exit_code(code);
}

static bool open_cfg(re_ctx_t *ctx, re_config_t *c, char *path, size_t n) {
    re_err_code_t e;
    if (!re_config_default_path(path, n))
        return false;
    e = re_config_load(c, path, ctx->arena);
    if (e == RE_OK)
        return true;
    RE_ERR_SET(ctx->err, e,
               e == RE_E_MALFORMED ? "config.json is malformed" : "config read failed");
    return false;
}

static void emit_value(re_jw_t *w, const re_config_t *c, const char *key) {
    re_jw_key(w, "value");
    if (re_str_eq_cstr(re_str(key), "show_checks")) {
        re_jw_bool(w, c->show_checks);
        return;
    }
    if (re_str_eq_cstr(re_str(key), "pdb.ask")) {
        re_jw_bool(w, c->pdb_ask);
        return;
    }
    re_jw_arr(w);
    for (size_t i = 0; i < RE_VEC_LEN(&c->search_paths); i++)
        re_jw_str(w, RE_VEC_AT(&c->search_paths, re_str_t, i));
    re_jw_arr_end(w);
}

static int emit_one(re_ctx_t *ctx, const re_config_t *c, const char *op, const char *key) {
    re_jw_t w;
    if (!re_str_eq_cstr(re_str(key), "show_checks") && !re_str_eq_cstr(re_str(key), "pdb.ask") &&
        !re_str_eq_cstr(re_str(key), "pdb.search_paths"))
        return fail(ctx, RE_E_NOTFOUND, "unknown config key");
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", "config");
    re_jw_kcstr(&w, "op", op);
    re_jw_kcstr(&w, "key", key);
    emit_value(&w, c, key);
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
    return 0;
}

static int do_list(re_ctx_t *ctx, const re_config_t *c, const char *path) {
    re_jw_t w;
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", "config");
    re_jw_kcstr(&w, "op", "list");
    re_jw_kcstr(&w, "path", path);
    re_jw_key(&w, "config");
    re_config_emit(c, &w);
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
    return 0;
}

int re_cmd_config(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    re_config_t c;
    char file[RE_FSAVE_PATH];
    const char *op;
    (void)path;
    if (argc < 1)
        return fail(ctx, RE_E_USAGE, "usage: config list|get|set");
    op = argv[0];
    if (!open_cfg(ctx, &c, file, sizeof(file)))
        return ctx->err->code == RE_OK ? fail(ctx, RE_E_IO, "config path is unset")
                                       : re_err_exit_code(ctx->err->code);
    if (re_str_eq_cstr(re_str(op), "list"))
        return do_list(ctx, &c, file);
    if (re_str_eq_cstr(re_str(op), "get")) {
        if (argc < 2)
            return fail(ctx, RE_E_USAGE, "usage: config get <key>");
        return emit_one(ctx, &c, "get", argv[1]);
    }
    if (re_str_eq_cstr(re_str(op), "set")) {
        re_err_code_t e;
        if (argc < 3)
            return fail(ctx, RE_E_USAGE, "usage: config set <key> <value>");
        if (!re_config_set(&c, ctx->arena, argv[1], argv[2]))
            return fail(ctx, RE_E_USAGE, "unknown config key or value");
        e = re_config_save(&c, file, ctx->arena);
        if (e != RE_OK)
            return fail(ctx, e, "config write failed");
        return emit_one(ctx, &c, "set", argv[1]);
    }
    return fail(ctx, RE_E_USAGE, "usage: config list|get|set");
}
