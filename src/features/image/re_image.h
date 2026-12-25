// re_image.h - one address space for a PE or an ELF64 file.
// Module: feature (C11).
// Owns: the image record, VA translation, and the queries both formats share.
// Depends: re_pe, re_buf, re_vec. ELF is filled by re_elf; callers do not walk it.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/mem/re_vec.h"
#include "utils/sys/re_err.h"
#include "utils/text/re_str.h"

#define RE_IMAGE_EXEC 0x1u
#define RE_IMAGE_CODE 0x2u
#define RE_IMAGE_WRITE 0x4u
#define RE_IMAGE_READ 0x8u

typedef enum {
    RE_IMAGE_NONE = 0,
    RE_IMAGE_PE,
    RE_IMAGE_ELF64,
} re_image_kind_t;

typedef struct {
    char name[16];
    uint64_t va;
    uint64_t virt_n;
    uint64_t raw_n;
    uint64_t off;
    uint32_t flags;
} re_image_sec_t;

typedef struct {
    uint64_t slot;
    re_str_t dll;
    re_str_t name;
    uint32_t ordinal;
    bool by_ordinal;
} re_image_imp_t;

typedef struct {
    uint64_t va;
    re_str_t name;
    uint32_t ordinal;
} re_image_exp_t;

typedef struct {
    uint64_t va;
    uint64_t size;
    re_str_t name;
    uint8_t kind; // 1 function, 2 object
} re_image_sym_t;

typedef struct {
    uint64_t va;
    uint64_t end;
    uint64_t reach; // the highest end up to here, set by re_image_index_bounds
} re_image_bound_t;

typedef struct {
    bool present;
    uint8_t guid[16];
    uint32_t age;
    re_str_t path;
} re_image_pdb_t;

typedef struct re_image {
    re_image_kind_t kind;
    re_span_t bytes;
    re_err_t err;
    uint64_t base;
    uint64_t entry_va;
    uint32_t entry_rva;
    uint16_t machine; // PE machine constant, including for ELF
    bool is_dll;
    bool pe32plus;
    const re_pe_t *pe;
    re_pe_t pe_store;
    re_vec_t sections; // re_image_sec_t
    re_vec_t imports;  // re_image_imp_t
    re_vec_t exports;  // re_image_exp_t
    re_vec_t symbols;  // re_image_sym_t
    re_vec_t bounds;   // re_image_bound_t
    uint64_t entries[8];
    uint8_t n_entry;
    re_image_pdb_t pdb;
} re_image_t;

// Parse PE or ELF64. On failure *out is empty and the code is the reason.
// A partial image is never returned.
re_err_code_t re_image_open(re_span_t img, re_arena_t *a, re_image_t *out);

// Borrow an already parsed PE. Used by callers that built the PE themselves.
bool re_image_bind_pe(re_image_t *out, re_span_t img, const re_pe_t *pe, re_arena_t *a);

const re_pe_t *re_image_pe(const re_image_t *im);

// Fill the header record reports read for a file that has none: the machine, and where the
// image lies up to end. valid stays false, so nothing mistakes it for a real PE.
void re_image_fill_pe(const re_image_t *im, uint64_t end, re_pe_t *pe);

bool re_image_va2off(const re_image_t *im, uint64_t va, uint64_t *off);
bool re_image_off2va(const re_image_t *im, uint64_t off, uint64_t *va);

uint16_t re_image_n_sec(const re_image_t *im);
const re_image_sec_t *re_image_sec(const re_image_t *im, uint16_t i);
bool re_image_exec_range(const re_image_t *im, uint16_t index, uint64_t *va, uint64_t *len);
bool re_image_sec_bytes(const re_image_t *im, const char *name, re_span_t *out);

const re_image_imp_t *re_image_import_slot(const re_image_t *im, uint64_t slot_va);
const re_image_exp_t *re_image_export_at(const re_image_t *im, uint64_t va);
const re_image_sym_t *re_image_symbol_at(const re_image_t *im, uint64_t va);

// The bound around va that starts closest to it, the shortest when several do. Bounds are searched
// in address order, so whoever adds some calls re_image_index_bounds afterwards; opening an image
// already has.
bool re_image_bound_covering(const re_image_t *im, uint64_t va, re_image_bound_t *out);
void re_image_index_bounds(re_image_t *im);

uint8_t re_image_n_entry(const re_image_t *im);
uint64_t re_image_entry(const re_image_t *im, uint8_t i);
#ifdef __cplusplus
}
#endif
