// re_config.c - load and save the user config without dropping unknown keys.
// Module: util (C11).
// Owns: the default path, the known fields, and the replay of every other key.
// Depends: re_config.h, re_fsave, re_file. A missing file is defaults, not an error.
#include "utils/sys/re_config.h"

#include "utils/mem/re_buf.h"
#include "utils/sys/re_fsave.h"
#include "utils/text/re_str.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#    include <windows.h>
#else
#    include <errno.h>
#    include <sys/stat.h>
#endif

void re_config_init(re_config_t *c) {
    memset(c, 0, sizeof(*c));
    re_vec_init(&c->search_paths, sizeof(re_str_t));
}

static bool push(char *dst, size_t n, size_t *used, const char *s, bool sep) {
    size_t k = re_str(s).n;
    size_t add = k + (sep ? 1u : 0u);
    if (*used + add + 1u > n)
        return false;
    if (sep)
        dst[(*used)++] = '/';
    memcpy(dst + *used, s, k);
    *used += k;
    dst[*used] = '\0';
    return true;
}

bool re_config_default_path(char *dst, size_t n) {
    size_t used = 0;
    const char *root;
    if (!dst || n == 0)
        return false;
    dst[0] = '\0';
#if defined(_WIN32)
    root = getenv("APPDATA");
    if (!root || !root[0])
        return false;
    return push(dst, n, &used, root, false) && push(dst, n, &used, "antistrefo", true) &&
           push(dst, n, &used, "config.json", true);
#else
    root = getenv("XDG_CONFIG_HOME");
    if (root && root[0]) {
        return push(dst, n, &used, root, false) && push(dst, n, &used, "antistrefo", true) &&
               push(dst, n, &used, "config.json", true);
    }
    root = getenv("HOME");
    if (!root || !root[0])
        return false;
    return push(dst, n, &used, root, false) && push(dst, n, &used, ".config", true) &&
           push(dst, n, &used, "antistrefo", true) && push(dst, n, &used, "config.json", true);
#endif
}

static bool missing(const char *path) {
#if defined(_WIN32)
    return GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
#else
    struct stat st;
    return stat(path, &st) != 0;
#endif
}

static bool take_paths(re_config_t *c, re_arena_t *a, const re_jr_t *arr) {
    re_vec_init(&c->search_paths, sizeof(re_str_t));
    if (!arr || arr->kind != RE_JR_ARR)
        return true;
    for (size_t i = 0; i < arr->count; i++) {
        re_str_t s;
        const re_jr_t *it = &arr->items[i];
        if (it->kind != RE_JR_STR)
            continue;
        s = re_strn(re_arena_strndup(a, it->str.p, it->str.n), it->str.n);
        if (!s.p || !RE_VEC_PUSH(&c->search_paths, a, s))
            return false;
    }
    return true;
}

static re_err_code_t apply_doc(re_config_t *c, re_arena_t *a, re_jr_t *root) {
    const re_jr_t *pdb;
    re_jr_t *kept;
    if (root->kind != RE_JR_OBJ)
        return RE_E_MALFORMED;
    c->show_checks = re_jr_bool(re_jr_get(root, "show_checks"), false);
    pdb = re_jr_get(root, "pdb");
    if (pdb && pdb->kind == RE_JR_OBJ) {
        c->pdb_ask = re_jr_bool(re_jr_get(pdb, "ask"), false);
        if (!take_paths(c, a, re_jr_get(pdb, "search_paths")))
            return RE_E_NOMEM;
    }
    kept = (re_jr_t *)re_arena_alloc(a, sizeof(*kept));
    if (!kept)
        return RE_E_NOMEM;
    *kept = *root;
    c->doc = kept;
    return RE_OK;
}

re_err_code_t re_config_load(re_config_t *c, const char *path, re_arena_t *a) {
    re_file_t f;
    re_jr_t root;
    re_err_code_t e;
    re_config_init(c);
    if (!path || missing(path))
        return RE_OK;
    e = re_file_open(path, a, &f);
    if (e != RE_OK)
        return e;
    if (!f.whole.p || !re_jr_parse(a, (const char *)f.whole.p, f.whole.n, &root)) {
        re_file_close(&f);
        return RE_E_MALFORMED;
    }
    e = apply_doc(c, a, &root);
    re_file_close(&f);
    return e;
}

static void emit_num(re_jw_t *w, const re_jr_t *v) {
    bool flt = false;
    for (uint32_t i = 0; i < v->raw.n; i++) {
        char ch = v->raw.p[i];
        if (ch == '.' || ch == 'e' || ch == 'E')
            flt = true;
    }
    if (flt)
        re_jw_f64(w, v->num);
    else
        re_jw_i64(w, re_jr_i64(v, 0));
}

static void emit_value(re_jw_t *w, const re_jr_t *v) {
    if (!v || v->kind == RE_JR_NULL || v->kind == RE_JR_BAD) {
        re_jw_null(w);
        return;
    }
    if (v->kind == RE_JR_BOOL) {
        re_jw_bool(w, v->boolean);
        return;
    }
    if (v->kind == RE_JR_NUM) {
        emit_num(w, v);
        return;
    }
    if (v->kind == RE_JR_STR) {
        re_jw_str(w, v->str);
        return;
    }
    if (v->kind == RE_JR_ARR) {
        re_jw_arr(w);
        for (size_t i = 0; i < v->count; i++)
            emit_value(w, &v->items[i]);
        re_jw_arr_end(w);
        return;
    }
    re_jw_obj(w);
    for (size_t i = 0; i < v->count; i++) {
        re_jw_key_re_str(w, v->keys[i]);
        emit_value(w, &v->items[i]);
    }
    re_jw_obj_end(w);
}

static bool skip_key(re_str_t key, bool pdb) {
    if (pdb)
        return re_str_eq_cstr(key, "ask") || re_str_eq_cstr(key, "search_paths");
    return re_str_eq_cstr(key, "show_checks") || re_str_eq_cstr(key, "pdb");
}

static void emit_unknown(re_jw_t *w, const re_jr_t *obj, bool pdb) {
    if (!obj || obj->kind != RE_JR_OBJ)
        return;
    for (size_t i = 0; i < obj->count; i++) {
        if (skip_key(obj->keys[i], pdb))
            continue;
        re_jw_key_re_str(w, obj->keys[i]);
        emit_value(w, &obj->items[i]);
    }
}

static void emit_paths(re_jw_t *w, const re_config_t *c) {
    re_jw_arr(w);
    for (size_t i = 0; i < RE_VEC_LEN(&c->search_paths); i++)
        re_jw_str(w, RE_VEC_AT(&c->search_paths, re_str_t, i));
    re_jw_arr_end(w);
}

void re_config_emit(const re_config_t *c, re_jw_t *w) {
    const re_jr_t *pdb = c->doc ? re_jr_get(c->doc, "pdb") : NULL;
    re_jw_obj(w);
    re_jw_kbool(w, "show_checks", c->show_checks);
    emit_unknown(w, c->doc, false);
    re_jw_key(w, "pdb");
    re_jw_obj(w);
    re_jw_kbool(w, "ask", c->pdb_ask);
    re_jw_key(w, "search_paths");
    emit_paths(w, c);
    emit_unknown(w, pdb, true);
    re_jw_obj_end(w);
    re_jw_obj_end(w);
}

static bool parent_of(const char *path, char *dst, size_t n) {
    re_str_t s = re_str(path);
    size_t cut = 0;
    bool any = false;
    for (size_t i = 0; i < s.n; i++) {
        if (s.p[i] == '/' || s.p[i] == '\\') {
            cut = i;
            any = true;
        }
    }
    if (!any || cut == 0 || cut >= n)
        return false;
    memcpy(dst, s.p, cut);
    dst[cut] = '\0';
    return true;
}

static bool ensure_parent(const char *path) {
    char dir[RE_FSAVE_PATH];
    if (!parent_of(path, dir, sizeof(dir)))
        return true;
#if defined(_WIN32)
    if (CreateDirectoryA(dir, NULL))
        return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
#else
    if (mkdir(dir, 0755) == 0)
        return true;
    return errno == EEXIST;
#endif
}

re_err_code_t re_config_save(const re_config_t *c, const char *path, re_arena_t *a) {
    re_jw_t w;
    re_fsave_t s;
    if (!ensure_parent(path))
        return RE_E_IO;
    re_jw_init(&w, a);
    re_config_emit(c, &w);
    re_strbuf_putc(&w.buf, '\n');
    if (!re_jw_ok(&w) || !w.buf.p)
        return RE_E_NOMEM;
    if (!re_fsave_open(&s, path))
        return RE_E_IO;
    if (!re_fsave_write(&s, w.buf.p, w.buf.len) || !re_fsave_commit(&s)) {
        re_fsave_abort(&s);
        return RE_E_IO;
    }
    return RE_OK;
}

static bool parse_bool(const char *v, bool *out) {
    re_str_t s = re_str(v);
    if (re_str_eq_cstr(s, "true") || re_str_eq_cstr(s, "1")) {
        *out = true;
        return true;
    }
    if (re_str_eq_cstr(s, "false") || re_str_eq_cstr(s, "0")) {
        *out = false;
        return true;
    }
    return false;
}

static bool set_paths(re_config_t *c, re_arena_t *a, const char *value) {
    re_str_t v = re_str(value);
    re_str_t one;
    if (v.n && v.p[0] == '[') {
        re_jr_t doc;
        if (!re_jr_parse(a, v.p, v.n, &doc) || doc.kind != RE_JR_ARR)
            return false;
        return take_paths(c, a, &doc);
    }
    re_vec_init(&c->search_paths, sizeof(re_str_t));
    one = re_strn(re_arena_strndup(a, v.p, v.n), v.n);
    return one.p && RE_VEC_PUSH(&c->search_paths, a, one);
}

bool re_config_set(re_config_t *c, re_arena_t *a, const char *key, const char *value) {
    if (!key || !value)
        return false;
    if (re_str_eq_cstr(re_str(key), "show_checks"))
        return parse_bool(value, &c->show_checks);
    if (re_str_eq_cstr(re_str(key), "pdb.ask"))
        return parse_bool(value, &c->pdb_ask);
    if (re_str_eq_cstr(re_str(key), "pdb.search_paths"))
        return set_paths(c, a, value);
    return false;
}
