// re_pdb.h - read an MSF 7.0 PDB and refuse a GUID that does not match.
// Module: feature (C11).
// Owns: publics, procedures, locals, and the TPI and IPI types those records name.
// Depends: re_image, re_config, re_buf. A torn page adds nothing and does not crash.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/image/re_image.h"
#include "utils/json/re_json.h"
#include "utils/sys/re_config.h"

typedef enum {
    RE_PDB_NONE = 0,
    RE_PDB_OK,
    RE_PDB_NOT_FOUND,
    RE_PDB_MISMATCH,
    RE_PDB_BAD,
    RE_PDB_ASK,
} re_pdb_status_t;

typedef struct {
    uint16_t section;
    uint32_t offset;
    uint32_t size;
    uint64_t va;
    re_str_t name;
} re_pdb_pub_t;

typedef struct {
    uint16_t section;
    uint32_t offset;
    uint32_t size;
    uint32_t frame;
    uint32_t type_index;
    uint64_t va;
    re_str_t name;
} re_pdb_proc_t;

typedef struct {
    int32_t offset;
    uint16_t reg;
    uint32_t type_index;
    uint32_t proc_offset;
    re_str_t name;
} re_pdb_local_t;

typedef struct {
    uint16_t stream;
    uint32_t sym_bytes;
    re_str_t name;
    re_str_t obj;
} re_pdb_mod_t;

typedef struct {
    uint16_t section;
    uint32_t offset;
    uint32_t size;
    uint16_t module;
} re_pdb_contrib_t;

typedef struct {
    uint32_t index;
    uint16_t leaf;
    uint32_t ref;
    uint16_t count;
    uint32_t size;
    re_str_t name;
} re_pdb_type_t;

typedef struct {
    uint32_t owner;
    int32_t offset;
    uint32_t type_index;
    re_str_t name;
} re_pdb_field_t;

typedef struct {
    re_pdb_status_t status;
    uint8_t guid[16];
    uint32_t age;
    uint32_t dbi_age;
    uint16_t machine;
    uint16_t rec_stream;
    bool moved;
    bool names_only;
    re_vec_t publics;
    re_vec_t procs;
    re_vec_t locals;
    re_vec_t globals;
    re_vec_t mods;
    re_vec_t contribs;
    re_vec_t types;
    re_vec_t fields;
} re_pdb_t;

typedef struct {
    const char *explicit_path;
    const char *binary_path;
    const re_config_t *cfg;
    bool force;
    bool interactive;
    bool names_only;
} re_pdb_where_t;

void re_pdb_init(re_pdb_t *p);

const char *re_pdb_status_name(re_pdb_status_t status);

// expect_guid is NULL when the caller has no RSDS record to check.
// check_id compares guid and age. force keeps the records anyway.
re_err_code_t re_pdb_read(re_span_t bytes, const uint8_t *expect_guid, uint32_t expect_age,
                          bool check_id, bool force, re_image_t *im, re_arena_t *a, re_pdb_t *out);

re_err_code_t re_pdb_read_names(re_span_t bytes, const uint8_t *expect_guid, uint32_t expect_age,
                                bool check_id, bool force, re_image_t *im, re_arena_t *a,
                                re_pdb_t *out);

// explicit_path, then the RSDS path, then beside the binary, then pdb.search_paths and the
// local symbol stores. A path the image states is opened only when it is on this machine.
// interactive with pdb.ask yields RE_PDB_ASK. This function never prompts.
re_err_code_t re_pdb_load(const re_pdb_where_t *where, re_image_t *im, re_arena_t *a,
                          re_pdb_t *out);

void re_pdb_emit(re_jw_t *w, const re_pdb_t *p);
#ifdef __cplusplus
}
#endif
