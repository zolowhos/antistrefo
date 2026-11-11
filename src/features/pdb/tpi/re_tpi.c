// re_tpi.c - type records and the field list a struct points at.
// Module: feature (C11).
// Owns: one interned type per record that fits, and the members of a field list.
// Depends: re_tpi.h, re_cv.h. The record length, not a guessed size, advances the cursor.
#include "features/pdb/tpi/re_tpi.h"

#include "features/pdb/re_cv.h"

#include <string.h>

typedef struct {
    const re_msf_t *m;
    const re_msf_stream_t *s;
    uint32_t base;
    uint32_t len;
    uint32_t i;
} cur_t;

static bool c_u8(cur_t *c, uint8_t *o) {
    if (c->i >= c->len || !re_msf_u8(c->m, c->s, c->base + c->i, o))
        return false;
    c->i++;
    return true;
}

static bool c_u16(cur_t *c, uint16_t *o) {
    uint8_t a = 0;
    uint8_t b = 0;
    if (!c_u8(c, &a) || !c_u8(c, &b))
        return false;
    *o = (uint16_t)((uint16_t)a | ((uint16_t)b << 8));
    return true;
}

static bool c_u32(cur_t *c, uint32_t *o) {
    uint16_t a = 0;
    uint16_t b = 0;
    if (!c_u16(c, &a) || !c_u16(c, &b))
        return false;
    *o = (uint32_t)a | ((uint32_t)b << 16);
    return true;
}

static bool c_num(cur_t *c, int32_t *o) {
    uint16_t leaf = 0;
    uint8_t b = 0;
    uint16_t w = 0;
    uint32_t d = 0;
    if (!c_u16(c, &leaf))
        return false;
    if (leaf < 0x8000u) {
        *o = (int32_t)leaf;
        return true;
    }
    if (leaf == RE_CV_LF_CHAR) {
        if (!c_u8(c, &b))
            return false;
        *o = (int8_t)b;
        return true;
    }
    if (leaf == RE_CV_LF_SHORT || leaf == RE_CV_LF_USHORT) {
        if (!c_u16(c, &w))
            return false;
        *o = leaf == RE_CV_LF_SHORT ? (int16_t)w : (int32_t)w;
        return true;
    }
    if (leaf == RE_CV_LF_LONG || leaf == RE_CV_LF_ULONG) {
        if (!c_u32(c, &d))
            return false;
        *o = (int32_t)d;
        return true;
    }
    return false;
}

static bool c_name(cur_t *c, re_arena_t *a, re_str_t *out) {
    char tmp[256];
    uint32_t n = 0;
    uint8_t b = 0;
    while (n < 255u && c->i < c->len) {
        if (!c_u8(c, &b))
            return false;
        if (b == 0) {
            char *p = re_arena_strndup(a, tmp, n);
            if (!p)
                return false;
            *out = re_strn(p, n);
            return true;
        }
        tmp[n++] = (char)b;
    }
    return false;
}

static re_pdb_type_t *add_type(re_arena_t *a, re_pdb_t *out, uint32_t index, uint16_t leaf) {
    re_pdb_type_t t;
    memset(&t, 0, sizeof(t));
    t.index = index;
    t.leaf = leaf;
    if (!RE_VEC_PUSH(&out->types, a, t))
        return NULL;
    return RE_VEC_PTR(&out->types, re_pdb_type_t, RE_VEC_LEN(&out->types) - 1u);
}

static void fill_udt(cur_t *c, re_pdb_type_t *t, re_arena_t *a) {
    uint16_t count = 0;
    uint16_t prop = 0;
    uint32_t field = 0;
    uint32_t derived = 0;
    uint32_t vshape = 0;
    int32_t size = 0;
    re_str_t name;
    if (!t || !c_u16(c, &count) || !c_u16(c, &prop) || !c_u32(c, &field))
        return;
    if (!c_u32(c, &derived) || !c_u32(c, &vshape) || !c_num(c, &size))
        return;
    if (!c_name(c, a, &name))
        return;
    t->count = count;
    t->ref = field;
    t->size = (uint32_t)size;
    t->name = name;
    (void)prop;
}

static void fill_enum(cur_t *c, re_pdb_type_t *t, re_arena_t *a) {
    uint16_t count = 0;
    uint16_t prop = 0;
    uint32_t ut = 0;
    uint32_t field = 0;
    re_str_t name;
    if (!t || !c_u16(c, &count) || !c_u16(c, &prop) || !c_u32(c, &ut) || !c_u32(c, &field))
        return;
    if (!c_name(c, a, &name))
        return;
    t->count = count;
    t->ref = field;
    t->size = ut;
    t->name = name;
    (void)prop;
}

static void add_member(cur_t *c, uint32_t owner, re_arena_t *a, re_pdb_t *out) {
    uint16_t attr = 0;
    uint32_t type = 0;
    int32_t disp = 0;
    re_str_t name;
    re_pdb_field_t f;
    if (!c_u16(c, &attr) || !c_u32(c, &type) || !c_num(c, &disp))
        return;
    if (!c_name(c, a, &name) || name.n == 0)
        return;
    memset(&f, 0, sizeof(f));
    f.owner = owner;
    f.offset = disp;
    f.type_index = type;
    f.name = name;
    RE_VEC_PUSH(&out->fields, a, f);
    (void)attr;
}

static void align4(cur_t *c) {
    uint32_t n = (c->i + 3u) & ~3u;
    if (n > c->len)
        n = c->len;
    c->i = n;
}

static void skip_pad(cur_t *c) {
    while (c->i < c->len) {
        uint8_t b = 0;
        if (!re_msf_u8(c->m, c->s, c->base + c->i, &b) || b < 0xF0u)
            return;
        c->i++;
    }
}

static void read_fields(cur_t *c, uint32_t owner, re_arena_t *a, re_pdb_t *out) {
    while (c->i + 2u <= c->len) {
        uint16_t leaf = 0;
        skip_pad(c);
        if (c->i + 2u > c->len || !c_u16(c, &leaf))
            return;
        if (leaf == RE_CV_LF_MEMBER)
            add_member(c, owner, a, out);
        else
            return;
        align4(c);
    }
}

static void enrich(cur_t *c, re_pdb_type_t *t, uint32_t index, re_arena_t *a, re_pdb_t *out) {
    uint32_t a0 = 0;
    uint32_t a1 = 0;
    if (!t)
        return;
    if (t->leaf == RE_CV_LF_STRUCTURE || t->leaf == RE_CV_LF_CLASS || t->leaf == RE_CV_LF_UNION) {
        fill_udt(c, t, a);
        return;
    }
    if (t->leaf == RE_CV_LF_ENUM) {
        fill_enum(c, t, a);
        return;
    }
    if (t->leaf == RE_CV_LF_FIELDLIST) {
        read_fields(c, index, a, out);
        return;
    }
    if (t->leaf == RE_CV_LF_POINTER || t->leaf == RE_CV_LF_MODIFIER ||
        t->leaf == RE_CV_LF_BITFIELD || t->leaf == RE_CV_LF_PROCEDURE ||
        t->leaf == RE_CV_LF_MFUNCTION || t->leaf == RE_CV_LF_ARRAY) {
        if (c_u32(c, &a0))
            t->ref = a0;
        if (c_u32(c, &a1))
            t->size = a1;
        (void)a;
    }
}

static void one_record(const re_msf_t *m, const re_msf_stream_t *s, uint32_t data, uint32_t len,
                       uint16_t kind, uint32_t index, re_arena_t *a, re_pdb_t *out) {
    cur_t c;
    re_pdb_type_t *t = add_type(a, out, index, kind);
    memset(&c, 0, sizeof(c));
    c.m = m;
    c.s = s;
    c.base = data;
    c.len = len;
    enrich(&c, t, index, a, out);
}

bool re_tpi_read(const re_msf_t *m, const re_msf_stream_t *s, re_arena_t *a, re_pdb_t *out) {
    uint32_t hsz = 0;
    uint32_t begin = 0;
    uint32_t end = 0;
    uint32_t nbytes = 0;
    uint32_t at;
    uint32_t stop;
    if (!s || s->size < 56u)
        return true;
    if (!re_msf_u32(m, s, 4, &hsz) || !re_msf_u32(m, s, 8, &begin) || !re_msf_u32(m, s, 12, &end))
        return true;
    if (!re_msf_u32(m, s, 16, &nbytes) || hsz < 56u || hsz > s->size || end < begin)
        return true;
    if (nbytes > s->size - hsz)
        nbytes = s->size - hsz;
    at = hsz;
    stop = hsz + nbytes;
    while (at + 4u <= stop) {
        uint16_t len = 0;
        uint16_t kind = 0;
        if (!re_msf_u16(m, s, at, &len) || !re_msf_u16(m, s, at + 2u, &kind))
            return true;
        if (len < 2u || at + 2u + len > stop)
            return true;
        one_record(m, s, at + 4u, len - 2u, kind, begin, a, out);
        begin++;
        at += 2u + len;
    }
    return true;
}
