// re_golay.h - pclntab layouts from Go 1.2 through the 1.20 header.
// Module: feature (C11).
// Owns: the version table, the header probe, and the _func field map.
// Depends: re_buf. Offsets live in the table. A magic alone is not a table.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stdint.h>

#include "utils/mem/re_buf.h"

#define RE_GO_ABSENT 0xffffu
#define RE_GO_WORD_NONE 255u

// Flat images subtract base. A PE passes va2off from re_image_va2off. NULL va2off
// with a base is the synthesized-fixture mapping, not a guess about a real PE.
typedef struct {
    bool (*va2off)(const void *ctx, uint64_t va, uint64_t *off);
    bool (*off2va)(const void *ctx, uint64_t off, uint64_t *va);
    const void *ctx;
    uint64_t base;
} re_go_map_t;

typedef struct {
    uint32_t magic;
    uint32_t ver;
    uint32_t ptr;
    uint32_t quantum;
    uint32_t nfunc;
    uint32_t nfiles;
    uint32_t field;
    uint32_t entry_size;
    uint64_t at;
    uint64_t functab;
    uint64_t func_base;
    uint64_t names;
    uint64_t cutab;
    uint64_t filetab;
    uint64_t pctab;
    uint64_t text_hdr;
    bool entry_off;
    bool names_only;
} re_go_head_t;

typedef struct {
    uint16_t name, args, deferr, pcsp, pcfile, pcln, npc;
    uint16_t cu, line, id, flag, nfd, end;
    uint8_t entry;
    uint8_t nfd_u32;
} re_go_floc_t;

bool re_golay_u(re_span_t img, uint64_t off, uint32_t width, uint64_t *out);
bool re_golay_find(re_span_t img, re_go_head_t *out);
bool re_golay_floc(const re_go_head_t *h, re_go_floc_t *out);
bool re_golay_row(re_span_t img, const re_go_head_t *h, uint32_t i, uint64_t *entry,
                  uint64_t *foff);
bool re_golay_off(re_span_t img, const re_go_map_t *m, uint64_t va, uint64_t *off);
bool re_golay_uvar(re_span_t img, uint64_t *off, uint64_t end, uint32_t *out);
#ifdef __cplusplus
}
#endif
