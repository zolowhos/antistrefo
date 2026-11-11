// re_msf.h - page-level reads of an MSF 7.0 stream.
// Module: feature (C11).
// Owns: the superblock, the stream directory, and byte reads that stop at a torn page.
// Depends: re_buf, re_arena. Callers never index the file themselves.
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/text/re_str.h"

typedef struct {
    re_span_t bytes;
    uint32_t page_size;
    uint32_t page_count;
    uint32_t dir_size;
    uint32_t block_map;
} re_msf_t;

typedef struct {
    uint32_t size;
    uint32_t npage;
    uint32_t *pages;
} re_msf_stream_t;

bool re_msf_open(re_span_t bytes, re_msf_t *out);
bool re_msf_streams(const re_msf_t *m, re_arena_t *a, re_msf_stream_t **out, uint32_t *n);

bool re_msf_u8(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint8_t *o);
bool re_msf_u16(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint16_t *o);
bool re_msf_u32(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t *o);
bool re_msf_name(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t max,
                 re_arena_t *a, re_str_t *out, uint32_t *used);
