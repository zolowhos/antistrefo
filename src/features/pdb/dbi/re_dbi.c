// re_dbi.c - walk the DBI header, module list, and section contributions.
// Module: feature (C11).
// Owns: stream indexes for publics and globals, plus one record per module.
// Depends: re_dbi.h. A module name that does not fit ends the walk.
#include "features/pdb/dbi/re_dbi.h"

#include <string.h>

static bool push_mod(const re_msf_t *m, const re_msf_stream_t *s, uint32_t base, uint32_t room,
                     re_arena_t *a, re_pdb_t *out, uint32_t *step) {
    uint16_t stream = 0;
    uint32_t syms = 0;
    uint32_t nu = 0;
    uint32_t ou = 0;
    uint32_t next;
    re_str_t name;
    re_str_t obj;
    re_pdb_mod_t mod;
    if (room < 64u || !re_msf_u16(m, s, base + 34u, &stream) ||
        !re_msf_u32(m, s, base + 36u, &syms))
        return false;
    if (!re_msf_name(m, s, base + 64u, room - 64u, a, &name, &nu))
        return false;
    if (nu >= room - 64u || !re_msf_name(m, s, base + 64u + nu, room - 64u - nu, a, &obj, &ou))
        return false;
    memset(&mod, 0, sizeof(mod));
    mod.stream = stream;
    mod.sym_bytes = syms;
    mod.name = name;
    mod.obj = obj;
    if (!RE_VEC_PUSH(&out->mods, a, mod))
        return false;
    next = 64u + nu + ou;
    next = (next + 3u) & ~3u;
    if (next > room)
        return false;
    *step = next;
    return true;
}

static void read_mods(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t size,
                      re_arena_t *a, re_pdb_t *out) {
    uint32_t at = 0;
    while (at + 64u <= size) {
        uint32_t step = 0;
        if (!push_mod(m, s, off + at, size - at, a, out, &step) || step == 0)
            return;
        at += step;
    }
}

static void push_contrib(const re_msf_t *m, const re_msf_stream_t *s, uint32_t base, re_arena_t *a,
                         re_pdb_t *out) {
    uint16_t section = 0;
    uint16_t module = 0;
    uint32_t offset = 0;
    uint32_t size = 0;
    re_pdb_contrib_t c;
    if (!re_msf_u16(m, s, base, &section) || !re_msf_u32(m, s, base + 4u, &offset))
        return;
    if (!re_msf_u32(m, s, base + 8u, &size) || !re_msf_u16(m, s, base + 16u, &module))
        return;
    memset(&c, 0, sizeof(c));
    c.section = section;
    c.offset = offset;
    c.size = size;
    c.module = module;
    RE_VEC_PUSH(&out->contribs, a, c);
}

static void read_contribs(const re_msf_t *m, const re_msf_stream_t *s, uint32_t off, uint32_t size,
                          re_arena_t *a, re_pdb_t *out) {
    uint32_t ver = 0;
    uint32_t at = 0;
    uint32_t ent = 28u;
    uint32_t v60 = 0xEFFE0000u + 19970605u;
    uint32_t v2 = 0xEFFE0000u + 20140516u;
    if (size < 4u || !re_msf_u32(m, s, off, &ver))
        return;
    if (ver == v60 || ver == v2)
        at = 4u;
    if (ver == v2)
        ent = 32u;
    while (at + ent <= size) {
        push_contrib(m, s, off + at, a, out);
        at += ent;
    }
}

static uint32_t clamp_span(uint32_t stream_size, uint32_t off, uint32_t want) {
    if (off >= stream_size)
        return 0;
    if (want > stream_size - off)
        return stream_size - off;
    return want;
}

bool re_dbi_read(const re_msf_t *m, const re_msf_stream_t *s, re_arena_t *a, re_pdb_t *out) {
    uint16_t glob = 0;
    uint16_t pub = 0;
    uint16_t machine = 0;
    uint32_t mod_size = 0;
    uint32_t sc_size = 0;
    if (!s || s->size < 64u)
        return true;
    if (!re_msf_u16(m, s, 12, &glob) || !re_msf_u16(m, s, 16, &pub))
        return true;
    if (!re_msf_u32(m, s, 24, &mod_size) || !re_msf_u32(m, s, 28, &sc_size))
        return true;
    if (!re_msf_u16(m, s, 58, &machine))
        return true;
    out->glob_stream = glob;
    out->pub_stream = pub;
    out->machine = machine;
    mod_size = clamp_span(s->size, 64u, mod_size);
    read_mods(m, s, 64u, mod_size, a, out);
    sc_size = clamp_span(s->size, 64u + mod_size, sc_size);
    read_contribs(m, s, 64u + mod_size, sc_size, a, out);
    return true;
}
