// re_config.h - the user config file, with unknown keys kept for later plans.
// Module: util (C11).
// Owns: path resolution, load, set, and an atomic save of config.json.
// Depends: re_jr, re_json, re_vec, re_err. No stdout. The command renders.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>

#include "utils/json/re_jr.h"
#include "utils/json/re_json.h"
#include "utils/mem/re_vec.h"
#include "utils/sys/re_err.h"

typedef struct {
    bool show_checks;
    bool pdb_ask;
    re_vec_t search_paths; // re_str_t
    const re_jr_t *doc;    // original object, so unknown keys survive a save
} re_config_t;

void re_config_init(re_config_t *c);

// %APPDATA%\antistrefo\config.json, or $XDG_CONFIG_HOME/antistrefo/config.json.
bool re_config_default_path(char *dst, size_t n);

// A missing file is defaults and RE_OK. Malformed JSON is RE_E_MALFORMED.
re_err_code_t re_config_load(re_config_t *c, const char *path, re_arena_t *a);
re_err_code_t re_config_save(const re_config_t *c, const char *path, re_arena_t *a);

// Emit the object. Known fields come from the struct. Other members come from doc.
void re_config_emit(const re_config_t *c, re_jw_t *w);

// Keys: show_checks, pdb.ask, pdb.search_paths. A path value replaces the list.
// A value that starts with '[' is a JSON array of strings.
bool re_config_set(re_config_t *c, re_arena_t *a, const char *key, const char *value);
#ifdef __cplusplus
}
#endif
