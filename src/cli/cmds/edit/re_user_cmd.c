// re_user_cmd.c - retype, proto, and struct against the .asdb user section.
// Module: cli (C11).
// Owns: define, edit, list, and delete for those three records.
// Depends: re_user_set, re_cdecl, re_db_user. No sidecar means an error.
#include "cli/cmds/edit/re_user_cmd.h"

#include "features/analysis/re_alt.h"
#include "features/db/re_db.h"
#include "features/type/re_cdecl.h"
#include "utils/json/re_json.h"
#include "utils/mem/re_buf.h"
#include "utils/sys/re_err.h"
#include "utils/text/re_hex.h"
#include "utils/text/re_str.h"

#include <string.h>

static bool parse_rva(const char *s, uint32_t *out) {
    uint64_t v = 0;
    size_t i = 0;
    if (!s || !s[0])
        return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
        i = 2;
    if (!s[i])
        return false;
    for (; s[i]; i++) {
        int d = re_hex_val(s[i]);
        if (d < 0)
            return false;
        v = (v << 4) | (uint64_t)d;
        if (v > 0xffffffffull)
            return false;
    }
    *out = (uint32_t)v;
    return true;
}

static uint32_t name_aux(const char *s) {
    uint32_t h = 2166136261u;
    size_t i;
    for (i = 0; s[i]; i++)
        h = (h ^ (uint8_t)s[i]) * 16777619u;
    return h ? h : 1u;
}

static bool load_user(re_ctx_t *ctx, const char *path, re_alt_t *m, char **side) {
    re_db_t db;
    re_file_t src;
    re_err_t err;
    bool bad = false;
    *side = re_db_path(ctx->arena, path);
    re_alt_init(m, ctx->arena);
    memset(&err, 0, sizeof(err));
    if (!*side || re_file_open(path, ctx->arena, &src) != RE_OK)
        return false;
    if (!re_db_open(&db, *side, src.whole, ctx->arena, &err)) {
        re_file_close(&src);
        return false;
    }
    if (!re_db_user_load(&db, m, &bad) || bad) {
        re_db_close(&db);
        re_file_close(&src);
        return false;
    }
    re_db_close(&db);
    re_file_close(&src);
    return true;
}

static void emit_list(re_ctx_t *ctx, const re_alt_t *m, uint8_t kind, const char *tool) {
    re_jw_t w;
    size_t n = 0;
    size_t i;
    re_jw_init(&w, ctx->arena);
    re_jw_obj(&w);
    re_jw_kcstr(&w, "schema", "antistrefo/1");
    re_jw_kcstr(&w, "tool", tool);
    re_jw_key(&w, "items");
    re_jw_arr(&w);
    for (i = 0; i < RE_VEC_LEN(&m->ents); i++) {
        const re_alt_ent_t *e = RE_VEC_PTR(&m->ents, re_alt_ent_t, i);
        if (e->kind != kind)
            continue;
        re_jw_obj(&w);
        re_jw_ku64(&w, "rva", e->rva);
        re_jw_ku64(&w, "aux", e->aux);
        re_jw_kstr(&w, "name", e->name);
        re_jw_kstr(&w, "extra", e->extra);
        re_jw_obj_end(&w);
        n++;
    }
    re_jw_arr_end(&w);
    re_jw_ku64(&w, "count", n);
    re_jw_kbool(&w, "truncated", false);
    re_jw_obj_end(&w);
    re_jw_flush(&w, re_ctx_out(ctx));
}

static int edit_kind(re_ctx_t *ctx, const char *path, int argc, char **argv, uint8_t kind,
                     const char *tool, bool by_name) {
    const char *action = re_cmd_positional(argc, argv, 1);
    const char *key = re_cmd_positional(argc, argv, 2);
    const char *text = re_cmd_positional(argc, argv, 3);
    re_alt_t m;
    char *side = NULL;
    uint32_t rva = 0;
    uint32_t aux = 0;
    bool list = !action || re_str_eq_cstr(re_str(action), "list");
    bool del = action && re_str_eq_cstr(re_str(action), "delete");
    bool put = action &&
               (re_str_eq_cstr(re_str(action), "define") || re_str_eq_cstr(re_str(action), "edit"));
    if (!list && !del && !put) {
        RE_ERR_SETF(ctx->err, RE_E_USAGE, "%s <file> <define|edit|list|delete> ...", tool);
        return re_err_exit_code(ctx->err->code);
    }
    if (!load_user(ctx, path, &m, &side)) {
        RE_ERR_SET(ctx->err, RE_E_IO, "no .asdb sidecar for this file");
        return re_err_exit_code(ctx->err->code);
    }
    if (list) {
        emit_list(ctx, &m, kind, tool);
        return 0;
    }
    if (!key || (!del && !text)) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "missing key or type text");
        return re_err_exit_code(ctx->err->code);
    }
    if (by_name)
        aux = name_aux(key);
    else if (!parse_rva(key, &rva)) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "rva is not hex");
        return re_err_exit_code(ctx->err->code);
    }
    if (!del && !re_cdecl_ok(re_str(by_name ? text : text))) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "not a C declaration");
        return re_err_exit_code(ctx->err->code);
    }
    if (by_name && !del && !re_cdecl_ok(re_str(key))) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "not a C declaration");
        return re_err_exit_code(ctx->err->code);
    }
    if (!re_user_set(&m, kind, rva, aux, re_str(del ? "" : (by_name ? key : text)),
                     re_str((!del && by_name) ? text : ""))) {
        RE_ERR_SET(ctx->err, RE_E_USAGE, "record rejected");
        return re_err_exit_code(ctx->err->code);
    }
    if (!re_db_user_save(side, &m, ctx->arena)) {
        RE_ERR_SET(ctx->err, RE_E_IO, "cannot write the user section");
        return re_err_exit_code(ctx->err->code);
    }
    emit_list(ctx, &m, kind, tool);
    return 0;
}

int re_cmd_retype(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return edit_kind(ctx, path, argc, argv, RE_USER_VARTYPE, "retype", false);
}

int re_cmd_proto(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return edit_kind(ctx, path, argc, argv, RE_USER_PROTO, "proto", false);
}

int re_cmd_struct(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return edit_kind(ctx, path, argc, argv, RE_USER_STRUCT, "struct", true);
}

int re_cmd_set_function_prototype(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_proto(ctx, path, argc, argv);
}

int re_cmd_set_local_variable_type(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_retype(ctx, path, argc, argv);
}

int re_cmd_declare_c_type(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}

int re_cmd_get_defined_structures(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}

int re_cmd_analyze_struct_detailed(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}

int re_cmd_get_struct_at_address(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}

int re_cmd_get_struct_info_simple(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}

int re_cmd_search_structures(re_ctx_t *ctx, const char *path, int argc, char **argv) {
    return re_cmd_struct(ctx, path, argc, argv);
}
