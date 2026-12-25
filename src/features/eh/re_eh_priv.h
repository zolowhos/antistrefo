// re_eh_priv.h - shared readers for the exception-table parsers.
// Module: feature (C11).
// Owns: uleb, the FH4 compressed int, and the scope record pushed to the vec.
// Depends: re_eh.h. Callers roll a failed table back to the length they marked.
#pragma once

#include "features/eh/re_eh.h"

typedef enum {
    RE_EH_NO = 0,
    RE_EH_YES = 1,
    RE_EH_OOM = 2,
} re_eh_st_t;

typedef struct {
    uint64_t ip;
    int32_t state;
} re_eh_ip_t;

bool re_eh_uleb(re_span_t s, uint64_t *at, uint64_t end, uint64_t *out);
bool re_eh_i32(re_span_t s, uint64_t *at, int32_t *out);
bool re_eh_u32(re_span_t s, uint64_t *at, uint32_t *out);
bool re_eh_net(re_span_t s, uint64_t *at, uint32_t *out);
bool re_eh_off(const re_image_t *im, uint64_t va, uint64_t *off);

bool re_eh_add(re_arena_t *a, re_vec_t *out, uint64_t begin, uint64_t end, uint64_t handler,
               uint64_t parent, uint32_t filter, uint8_t kind, uint8_t fmt);

// ips are absolute VAs, ascending. A state outside [lo, hi] is not a scope.
bool re_eh_from_ips(const re_vec_t *ips, uint64_t func_va, uint64_t func_end, int32_t lo,
                    int32_t hi, uint64_t handler, uint64_t parent, uint8_t kind, uint8_t fmt,
                    re_arena_t *a, re_vec_t *out);

re_eh_st_t re_eh_seh(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t off,
                     re_arena_t *a, re_vec_t *out);
re_eh_st_t re_eh_fh3(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t info_va,
                     re_arena_t *a, re_vec_t *out);
re_eh_st_t re_eh_fh4(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t info_va,
                     re_arena_t *a, re_vec_t *out);
re_eh_st_t re_eh_lsda(const re_image_t *im, uint64_t func_va, uint64_t func_end, uint64_t off,
                      re_arena_t *a, re_vec_t *out);
re_eh_st_t re_eh_pe(const re_image_t *im, re_arena_t *a, re_vec_t *out);

// The file offset of the data an unwind record leaves for its language handler. False
// for a record without a handler and for one chained to another.
bool re_eh_pe_data(const re_image_t *im, uint32_t unwind, uint64_t *out);
re_eh_st_t re_eh_elf(const re_image_t *im, re_arena_t *a, re_vec_t *out);
