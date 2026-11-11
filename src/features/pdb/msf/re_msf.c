// re_msf.c - MSF 7.0 superblock and paged stream reads.
// Module: feature (C11).
// Owns: directory parsing and the one place a PDB byte is loaded.
// Depends: re_msf.h, re_bits. A short page returns false instead of a partial value.
#include "features/pdb/msf/re_msf.h"

#include "utils/mem/re_bits.h"

#include <string.h>

static bool magic_ok(re_span_t bytes) {
    static const char kMagic[] = "Microsoft C/C++ MSF 7.00\r\n\032DS";
    uint32_t i;
    if (bytes.n < 56)
        return false;
    for (i = 0; i < 29; i++) {
        uint8_t b = 0;
        if (!re_rd8(bytes, i, &b) || b != (uint8_t)kMagic[i])
            return false;
    }
    for (i = 29; i < 32; i++) {
        uint8_t b = 1;
        if (!re_rd8(bytes, i, &b) || b != 0)
            return false;
    }
    return true;
}

static bool read_super(re_span_t bytes, re_msf_t *out) {
    uint32_t reserved = 0;
    uint32_t free_map = 0;
    if (!re_rd32(bytes, 32, &out->page_size) || !re_rd32(bytes, 36, &free_map))
        return false;
    if (!re_rd32(bytes, 40, &out->page_count) || !re_rd32(bytes, 44, &out->dir_size))
        return false;
    if (!re_rd32(bytes, 48, &reserved) || !re_rd32(bytes, 52, &out->block_map))
        return false;
    (void)reserved;
    (void)free_map;
    if (re_bits_popcount(out->page_size) != 1 || out->page_size < 512u)
        return false;
    if (out->page_size > 65536u || out->page_count < 3u || out->dir_size < 4u)
        return false;
    if (out->block_map >= out->page_count)
        return false;
    if ((uint64_t)out->block_map * out->page_size >= bytes.n)
        return false;
    return true;
}

bool re_msf_open(re_span_t bytes, re_msf_t *out) {
    memset(out, 0, sizeof(*out));
    out->bytes = bytes;
    if (!magic_ok(bytes) || !read_super(bytes, out))
        return false;
    return true;
}

bool re_msf_u8(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint8_t *o) {
    uint32_t pi;
    uint32_t po;
    uint64_t file_off;
    if (!m || !s || !o || m->page_size == 0 || off >= s->size)
        return false;
    pi = off / m->page_size;
    po = off % m->page_size;
    if (pi >= s->npage || !s->pages)
        return false;
    if (s->pages[pi] >= m->page_count)
        return false;
    file_off = (uint64_t)s->pages[pi] * m->page_size + po;
    if (file_off >= m->bytes.n)
        return false;
    return re_rd8(m->bytes, file_off, o);
}

bool re_msf_u16(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint16_t *o) {
    uint8_t a = 0;
    uint8_t b = 0;
    if (!o || off + 1u < off)
        return false;
    if (!re_msf_u8(m, s, off, &a) || !re_msf_u8(m, s, off + 1u, &b))
        return false;
    *o = (uint16_t)((uint16_t)a | ((uint16_t)b << 8));
    return true;
}

bool re_msf_u32(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t *o) {
    uint16_t a = 0;
    uint16_t b = 0;
    if (!o || off + 3u < off)
        return false;
    if (!re_msf_u16(m, s, off, &a) || !re_msf_u16(m, s, off + 2u, &b))
        return false;
    *o = (uint32_t)a | ((uint32_t)b << 16);
    return true;
}

bool re_msf_name(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t max,
                 re_arena_t *a, re_str_t *out, uint32_t *used) {
    char tmp[256];
    uint32_t i = 0;
    uint32_t cap = max < 255u ? max : 255u;
    if (!out)
        return false;
    while (i < cap) {
        uint8_t b = 0;
        if (off + i < off || !re_msf_u8(m, s, off + i, &b))
            return false;
        if (b == 0) {
            char *p = re_arena_strndup(a, tmp, i);
            if (!p)
                return false;
            *out = re_strn(p, i);
            if (used)
                *used = i + 1u;
            return true;
        }
        tmp[i++] = (char)b;
    }
    return false;
}

static bool dir_stream(const re_msf_t *m, re_arena_t *a, re_msf_stream_t *dir) {
    uint32_t n;
    uint32_t i;
    uint64_t base;
    memset(dir, 0, sizeof(*dir));
    n = (m->dir_size + m->page_size - 1u) / m->page_size;
    if (n == 0 || n > 64u)
        return false;
    dir->pages = (uint32_t *)re_arena_calloc(a, n, sizeof(uint32_t));
    if (!dir->pages)
        return false;
    base = (uint64_t)m->block_map * m->page_size;
    for (i = 0; i < n; i++) {
        if (!re_rd32(m->bytes, base + (uint64_t)i * 4u, &dir->pages[i]))
            return false;
        if (dir->pages[i] >= m->page_count)
            return false;
    }
    dir->npage = n;
    dir->size = m->dir_size;
    return true;
}

static bool take_pages(const re_msf_t *m, const re_msf_stream_t *dir, uint32_t *at, uint32_t n,
                       re_arena_t *a, uint32_t **out) {
    uint32_t i;
    if (n == 0) {
        *out = NULL;
        return true;
    }
    if (n > m->page_count)
        return false;
    *out = (uint32_t *)re_arena_calloc(a, n, sizeof(uint32_t));
    if (!*out)
        return false;
    for (i = 0; i < n; i++) {
        if (!re_msf_u32(m, dir, *at, &(*out)[i]) || (*out)[i] >= m->page_count)
            return false;
        *at += 4u;
    }
    return true;
}

bool re_msf_streams(const re_msf_t *m, re_arena_t *a, re_msf_stream_t **out, uint32_t *n) {
    re_msf_stream_t dir;
    uint32_t count = 0;
    uint32_t at;
    uint32_t i;
    if (!out || !n || !dir_stream(m, a, &dir))
        return false;
    if (!re_msf_u32(m, &dir, 0, &count) || count == 0 || count > 4096u)
        return false;
    *out = (re_msf_stream_t *)re_arena_calloc(a, count, sizeof(re_msf_stream_t));
    if (!*out)
        return false;
    for (i = 0; i < count; i++) {
        uint32_t sz = 0;
        if (!re_msf_u32(m, &dir, 4u + i * 4u, &sz))
            return false;
        if (sz == 0xFFFFFFFFu)
            sz = 0;
        (*out)[i].size = sz;
    }
    at = 4u + count * 4u;
    for (i = 0; i < count; i++) {
        uint32_t sz = (*out)[i].size;
        uint32_t np = 0;
        if (sz != 0) {
            if (sz / m->page_size > m->page_count)
                return false;
            np = (sz + m->page_size - 1u) / m->page_size;
        }
        (*out)[i].npage = np;
        if (!take_pages(m, &dir, &at, np, a, &(*out)[i].pages))
            return false;
    }
    *n = count;
    return true;
}
