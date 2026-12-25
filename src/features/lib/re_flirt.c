// re_flirt.c - byte pattern library matching over the start of a function.
// Module: feature (C11).
// Owns: the compiler, the comparison, the first byte index, and the native loader.
// Depends: re_flirt.h. Patterns are compiled once and compared literally, and a
//           pattern that runs off the end of the code is a miss rather than a
//           partial hit.
#include "features/lib/re_flirt.h"

#include "features/lib/re_flirt_data.h"
#include "utils/algo/re_crc.h"
#include "utils/algo/re_sort.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_buf.h"
#include "utils/sys/re_err.h"
#include "utils/text/re_hex.h"

// One byte of pattern text, as the two characters that spell it. Every kind the
// matcher understands is produced here and nowhere else, so a new kind cannot be
// half added: if it is not in this switch it cannot be compiled and cannot match.
static bool sig_pair(char hi, char lo, uint8_t *kind, uint8_t *want) {
    int h = re_hex_val(hi);
    int l = re_hex_val(lo);
    if (hi == '?' && lo == '?') {
        *kind = RE_SIGK_ANY;
        *want = 0;
        return true;
    }
    if (hi == '?' && l >= 0) {
        *kind = RE_SIGK_LO;
        *want = (uint8_t)l;
        return true;
    }
    if (lo == '?' && h >= 0) {
        *kind = RE_SIGK_HI;
        *want = (uint8_t)(h << 4);
        return true;
    }
    if (h >= 0 && l >= 0) {
        *kind = RE_SIGK_EXACT;
        *want = (uint8_t)((h << 4) | l);
        return true;
    }
    return false;
}

// Read one token from the front of p. Returns how many pattern bytes it contributes,
// 0 at the end of the text, and -1 for a token that is not well formed. The three
// cases are distinct because a token that quietly contributed nothing would shift
// every byte after it and match the wrong place.
static int sig_token(const char *p, size_t n, size_t *used, uint8_t *kind, uint8_t *want) {
    *used = 0;
    if (n == 0)
        return 0;
    if (p[0] == '@') { // a relative displacement: four bytes the pattern makes no claim about
        for (int i = 0; i < 4; i++) {
            kind[i] = RE_SIGK_ANY;
            want[i] = 0;
        }
        *used = 1;
        return 4;
    }
    if (p[0] == '!') {
        int h;
        int l;
        if (n < 3)
            return -1;
        h = re_hex_val(p[1]);
        l = re_hex_val(p[2]);
        if (h < 0 || l < 0)
            return -1;
        kind[0] = RE_SIGK_NOT;
        want[0] = (uint8_t)((h << 4) | l);
        *used = 3;
        return 1;
    }
    if (n < 2 || !sig_pair(p[0], p[1], &kind[0], &want[0]))
        return -1;
    *used = 2;
    return 1;
}

// The bytes of one pattern while its length is still unknown.
typedef struct {
    size_t n;
    uint8_t kind[RE_SIG_MAX];
    uint8_t want[RE_SIG_MAX];
} sig_buf_t;

static bool sig_append(sig_buf_t *b, const uint8_t *k, const uint8_t *w, size_t got) {
    if (b->n + got > RE_SIG_MAX)
        return false;
    memcpy(b->kind + b->n, k, got);
    memcpy(b->want + b->n, w, got);
    b->n += got;
    return true;
}

bool re_sig_compile(re_arena_t *a, re_sig_t *sig) {
    sig_buf_t b;
    uint8_t *mem;
    size_t i = 0;
    if (!sig)
        return false;
    sig->n = 0;
    b.n = 0;
    while (i < sig->pattern.n) {
        uint8_t k[4];
        uint8_t w[4];
        size_t used = 0;
        int got;
        if (sig->pattern.p[i] == ' ' || sig->pattern.p[i] == '\t') {
            i++;
            continue;
        }
        got = sig_token(sig->pattern.p + i, sig->pattern.n - i, &used, k, w);
        if (got < 0 || used == 0 || !sig_append(&b, k, w, (size_t)got))
            return false;
        i += used;
    }
    // A pattern that claims no bytes, or that leaves every one of them to slack, can
    // never match. Refusing is the honest answer: counted, it would report coverage
    // that cannot fire, which reads exactly like a database that found nothing.
    if (b.n == 0 || (size_t)sig->slack >= b.n)
        return false;
    mem = (uint8_t *)re_arena_alloc(a, b.n * 2u);
    if (!mem)
        return false;
    memcpy(mem, b.kind, b.n);
    memcpy(mem + b.n, b.want, b.n);
    sig->kind = mem;
    sig->want = mem + b.n;
    sig->n = (uint16_t)b.n;
    return true;
}

static bool match_bytes(re_span_t b, const re_sig_t *sig) {
    size_t i = 0;
    // Slack is how many trailing bytes the pattern makes no claim about, which is what
    // lets one pattern cover a prologue that ends in an adjustment of unknown size.
    size_t cmp = (size_t)sig->n - (size_t)sig->slack;
    if (cmp == 0 || cmp > RE_SIG_MAX || b.n < cmp)
        return false;
    while (i < cmp) {
        uint8_t v = b.p[i];
        uint8_t k = sig->kind[i];
        if (k == RE_SIGK_EXACT) {
            if (v != sig->want[i])
                return false;
        } else if (k == RE_SIGK_NOT) {
            if (v == sig->want[i])
                return false;
        } else if (k == RE_SIGK_HI) {
            if ((v & 0xF0u) != (uint8_t)(sig->want[i] & 0xF0u))
                return false;
        } else if (k == RE_SIGK_LO) {
            if ((v & 0x0Fu) != (uint8_t)(sig->want[i] & 0x0Fu))
                return false;
        }
        i++;
    }
    return true;
}

bool re_sig_match(const re_code_t *c, uint64_t va, const re_sig_t *sig) {
    re_span_t b;
    return c && sig && sig->n != 0 && re_code_at(c, va, &b) && match_bytes(b, sig);
}

// The bucket a signature belongs to. Only an exact first byte can rule a function out
// before reading it, so everything else shares the last bucket, which every function
// consults.
static size_t sig_bucket(const re_sig_t *s) {
    if (s->n == 0 || s->kind[0] != RE_SIGK_EXACT)
        return 256u;
    return s->want[0];
}

// How many opening bytes each level is sorted by, longest first.
static const uint8_t kLead[RE_SIG_LEVELS] = {12, 6, 3};

// The first level whose opening bytes this signature states exactly, or RE_SIG_LEVELS.
static size_t sig_level(const re_sig_t *s) {
    size_t cmp = (size_t)s->n - s->slack;
    size_t lead = 0;
    size_t k = 0;
    while (lead < cmp && lead < kLead[0] && s->kind[lead] == RE_SIGK_EXACT)
        lead++;
    while (k < RE_SIG_LEVELS && lead < kLead[k])
        k++;
    return k;
}

// By opening bytes, then by place in the set, so equal keys keep declaration order
// although the sort itself is not stable.
static int cmp_keyed(const void *a, const void *b, void *ctx) {
    const re_sig_t *x = *(const re_sig_t *const *)a;
    const re_sig_t *y = *(const re_sig_t *const *)b;
    int d = memcmp(x->want, y->want, *(const uint8_t *)ctx);
    return d ? d : (x > y) - (x < y);
}

// The first signature of level k that matches and was declared before `than`.
static const re_sig_t *find_keyed(const re_sigdb_t *db, re_span_t b, size_t k,
                                  const re_sig_t *than) {
    size_t lo = db->level[k];
    size_t hi = db->level[k + 1u];
    size_t end = hi;
    if (b.n < kLead[k])
        return than;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        if (memcmp(db->keyed[mid]->want, b.p, kLead[k]) < 0)
            lo = mid + 1u;
        else
            hi = mid;
    }
    for (; lo < end && memcmp(db->keyed[lo]->want, b.p, kLead[k]) == 0; lo++) {
        if (than && db->keyed[lo] >= than)
            break;
        if (match_bytes(b, db->keyed[lo]))
            return db->keyed[lo];
    }
    return than;
}

// The first signature in bucket k that matches and was declared before `than`.
static const re_sig_t *find_bucket(const re_sigdb_t *db, re_span_t b, size_t k,
                                   const re_sig_t *than) {
    for (size_t j = db->off[k]; j < db->off[k + 1] && (!than || db->order[j] < than); j++) {
        if (match_bytes(b, db->order[j]))
            return db->order[j];
    }
    return than;
}

void re_sigdb_build(re_arena_t *a, const re_vec_t *sigs, re_sigdb_t *out) {
    size_t n = sigs ? RE_VEC_LEN(sigs) : 0;
    size_t cur[257 + RE_SIG_LEVELS];
    memset(out, 0, sizeof(*out));
    if (n == 0)
        return;
    out->sigs = (const re_sig_t *)sigs->base;
    out->order = (const re_sig_t **)re_arena_alloc(a, n * sizeof(*out->order));
    out->keyed = (const re_sig_t **)re_arena_alloc(a, n * sizeof(*out->keyed));
    if (!out->order || !out->keyed)
        return;
    for (size_t i = 0; i < n; i++) {
        size_t k = sig_level(&out->sigs[i]);
        if (k < RE_SIG_LEVELS)
            out->level[k + 1u]++;
        else
            out->off[sig_bucket(&out->sigs[i]) + 1u]++;
    }
    for (size_t b = 0; b < 257; b++)
        out->off[b + 1u] += out->off[b];
    for (size_t k = 0; k < RE_SIG_LEVELS; k++)
        out->level[k + 1u] += out->level[k];
    memcpy(cur, out->off, 257u * sizeof(cur[0]));
    memcpy(cur + 257u, out->level, RE_SIG_LEVELS * sizeof(cur[0]));
    // Scattered into place while keeping declaration order inside a bucket, so the same
    // set always answers with the same signature.
    for (size_t i = 0; i < n; i++) {
        size_t k = sig_level(&out->sigs[i]);
        if (k < RE_SIG_LEVELS)
            out->keyed[cur[257u + k]++] = &out->sigs[i];
        else
            out->order[cur[sig_bucket(&out->sigs[i])]++] = &out->sigs[i];
    }
    for (size_t k = 0; k < RE_SIG_LEVELS; k++) {
        uint8_t lead = kLead[k];
        re_sort_((void *)(out->keyed + out->level[k]), out->level[k + 1u] - out->level[k],
                 sizeof(*out->keyed), cmp_keyed, &lead);
    }
    out->n = n;
}

bool re_sigdb_name(const re_sigdb_t *db, const re_code_t *c, const re_func_t *f, re_str_t *name,
                   re_str_t *module) {
    re_span_t b;
    const re_sig_t *s;
    if (!db || !f || db->n == 0 || !db->order || !re_code_at(c, f->va, &b) || b.n == 0)
        return false;
    s = NULL;
    for (size_t k = 0; k < RE_SIG_LEVELS; k++)
        s = find_keyed(db, b, k, s);
    s = find_bucket(db, b, b.p[0], s);
    if (!s)
        s = find_bucket(db, b, 256u, NULL);
    if (!s)
        return false;
    if (name)
        *name = s->name;
    if (module)
        *module = s->module;
    return true;
}

// Structural idioms the compiler emits on every x64 build, then library functions
// recovered from a build whose every symbol address is stated in a linker map. An
// idiom is named for what it is rather than for a library it may have come from; a
// library entry exists only after its bytes were matched at the address the map
// named. Provenance, verification and the limits of each entry are in
// docs/flirt-signatures.md. Nothing here was written from memory.
static const char *const kBuiltIn[] = {
    // mov rax, [rip+__security_cookie]; sub rax, rbp; xor ebp, ebp
    "gs_cookie_init:msvc:488b05????????4883c8????33c5",
    // mov rcx, [rip+__security_cookie]; xor eax, eax
    "_get_printf_count_output:ucrt:488b0d????????33c04883c90148390d????????0f94c0c3",
    // lea r11, [rip+disp] ; test r11, r11 ; je ...  the guard dispatch prologue
    "guard_dispatch_icall:msvc:4c8d1d????????4985ff7405",
    // The /GS failure check: compare rcx with the cookie, rotate and test the high
    // half, return when it is clear, otherwise jump to the failure report. Both the
    // cookie displacement and the jump target are link time, so both are open.
    "__security_check_cookie:vcrt:483b0d@751048c1c11066f7c1ffff7501c348c1c910e9@",
    // Win64 stack probe: reserves the page, reads gs:[0x10] as the stack limit and
    // touches each page in turn. Emitted for any frame over a page.
    ("__chkstk:vcrt:4883ec104c8914244c895c24084d33db4c8d5424184c2bd04d0f42d365"
     "4c8b1c2510000000"),
    // The x64 CRT string and memory primitives below are the implementations from
    // the static runtime of the toolchain that built this project. They are name
    // and address verified, and they are version specific on purpose: a signature
    // that claimed every CRT version would be a guess. A reader with a different
    // runtime loads that runtime's patterns as a file instead.
    "memcpy:vcrt:488bc14c8d15@4983f80f0f87@",
    "memset:vcrt:488bc14c8bc94c8d15@0fb6d249bb01010101010101014c0fafda66490f6ec34983f80f0f87@",
    "memcmp:vcrt:482bd14983f8087222f6c107741466908a013a0411752c48ffc149ffc8f6c10775ee",
    "strlen:vcrt:488bc148f7d948a907000000740f66908a1048ffc084d2745fa80775f349b8",
    "strcat:vcrt:4c8bd9f6c10774128a0184c00f849100000048ffc1f6c10775ee488b014c8bd049b9",
    "strcpy:vcrt:4c8bd9482bcaf6c207741f8a0288040a84c0740a48ffc2f6c20775efeb0c498bc3c3",
    "strcmp:vcrt:482bd1f6c10774140fb6013a040a754f48ffc184c07445f6c10775ec49bb",
};

// Copy a field into the arena. The copy is not optional: a line read out of a mapped
// file points into that mapping, and the mapping is released as soon as the file is
// closed, which would leave every loaded pattern pointing at unmapped memory.
//
// The built in lines are constants of the program, so they pass no arena and are viewed.
static re_str_t field(re_arena_t *a, const char *p, size_t n) {
    re_str_t s = re_str_trim(re_strn(p, n));
    return a ? re_strn(re_arena_strndup(a, s.p, s.n), s.n) : s;
}

// The optional slack field, which is how many trailing bytes the pattern makes no
// claim about. Absent is a slack of zero.
static bool sig_slack(re_str_t t, long sep3, uint8_t *out) {
    re_str_t sv;
    unsigned v = 0;
    if (sep3 < 0)
        return true;
    sv = field(NULL, t.p + sep3 + 1, t.n - (size_t)sep3 - 1u);
    if (sv.n == 0 || sv.n > 3u)
        return false;
    for (size_t i = 0; i < sv.n; i++) {
        if (sv.p[i] < '0' || sv.p[i] > '9')
            return false;
        v = v * 10u + (unsigned)(sv.p[i] - '0');
    }
    if (v > 255u) // three digits can still be past what a byte holds
        return false;
    *out = (uint8_t)v;
    return true;
}

typedef enum {
    SIG_LINE_SKIP = 0, // blank or a comment: not a failure
    SIG_LINE_OK = 1,   // a signature that can match
    SIG_LINE_BAD = 2,  // a line that meant to be one and could not be
} sig_line_t;

// The next colon that separates two fields. A pair of them is the scope operator of a
// C++ name, so it belongs to the field it is in and "ns::cls::f : lib : 48" has three.
static long next_sep(re_str_t t, size_t from) {
    long at = re_str_find_cstr(t, ":", from);
    while (at >= 0 && (size_t)at + 1u < t.n && t.p[at + 1] == ':')
        at = re_str_find_cstr(t, ":", (size_t)at + 2u);
    return at;
}

// Three fields separated by colons, with a space allowed either side of each, and an
// optional fourth. The trimming is not decoration: the documented line puts a space
// around every colon, and without this the pattern arrives as " 488bc453", every
// signature in a valid file loads, is counted, and matches nothing.
static sig_line_t split_line(re_arena_t *a, re_arena_t *text, re_str_t line, re_sig_t *out) {
    re_str_t t = re_str_trim(line);
    long sep1;
    long sep2;
    long sep3;
    size_t pend;
    if (t.n == 0 || t.p[0] == '#')
        return SIG_LINE_SKIP;
    sep1 = next_sep(t, 0);
    if (sep1 < 0)
        return SIG_LINE_BAD;
    sep2 = next_sep(t, (size_t)sep1 + 1u);
    if (sep2 < 0)
        return SIG_LINE_BAD;
    sep3 = next_sep(t, (size_t)sep2 + 1u);
    pend = sep3 < 0 ? t.n : (size_t)sep3;
    out->name = field(text, t.p, (size_t)sep1);
    out->module = field(text, t.p + sep1 + 1, (size_t)(sep2 - sep1 - 1));
    out->pattern = field(text, t.p + sep2 + 1, pend - (size_t)sep2 - 1u);
    out->slack = 0;
    out->crc = 0;
    out->has_crc = false;
    if (out->name.n == 0 || out->pattern.n == 0)
        return SIG_LINE_BAD;
    if (!sig_slack(t, sep3, &out->slack))
        return SIG_LINE_BAD;
    // Compiled here, so the number a load reports is the number that can match.
    return re_sig_compile(a, out) ? SIG_LINE_OK : SIG_LINE_BAD;
}

static void push_lines(re_arena_t *a, const char *const *lines, size_t n, re_vec_t *out) {
    for (size_t i = 0; i < n; i++) {
        re_sig_t s;
        if (split_line(a, NULL, re_str(lines[i]), &s) == SIG_LINE_OK)
            RE_VEC_PUSH(out, a, s);
    }
}

size_t re_flirt_builtin(re_arena_t *a, uint16_t machine, re_vec_t *out) {
    size_t before = RE_VEC_LEN(out);
    size_t own = machine == RE_FLIRT_X64 ? sizeof(kBuiltIn) / sizeof(kBuiltIn[0]) : 0u;
    for (size_t k = 0; k < RE_FLIRT_SETS; k++) {
        const re_flirt_set_t *set = &re_flirt_shipped[k];
        if (set->machine != machine)
            continue;
        // Asked for at once: growing a set this size by doubling would leave every smaller
        // copy of it behind in the arena.
        re_vec_reserve(out, a, before + own + set->count);
        // First declared wins, and a pattern for a whole function says more than an idiom of
        // nine bytes that several functions open with.
        push_lines(a, set->lines, set->count, out);
        push_lines(a, kBuiltIn, own, out);
    }
    return RE_VEC_LEN(out) - before;
}

// Raised when the walk or the naming finds something else in the same file with the same
// signatures, so that a saved analysis made before the change is made again.
#define RE_ANALYSIS_REV 6u

uint32_t re_flirt_builtin_id(void) {
    uint32_t id = re_flirt_shipped_id ^ (RE_ANALYSIS_REV * 0x9E3779B1u);
    re_crc_init();
    for (size_t i = 0; i < sizeof(kBuiltIn) / sizeof(kBuiltIn[0]); i++) {
        re_str_t s = re_str(kBuiltIn[i]);
        id = (id << 5 | id >> 27) ^ re_crc32_ieee_final((const uint8_t *)s.p, s.n);
    }
    return id;
}

// The line containing a byte, without its terminator. Both LF and CRLF are accepted,
// and a file with no final newline still yields its last line.
static re_str_t line_at(re_span_t f, uint64_t off) {
    uint64_t end = off;
    while (end < f.n && f.p[end] != '\n' && f.p[end] != '\r')
        end++;
    return re_strn((const char *)f.p + off, (size_t)(end - off));
}

size_t re_flirt_load_ex(re_arena_t *a, const char *path, re_vec_t *out,
                        re_flirt_load_stat_t *stat) {
    re_file_t f;
    uint64_t off = 0;
    size_t before = out ? RE_VEC_LEN(out) : 0;
    if (stat) {
        stat->before = before;
        stat->loaded = 0;
        stat->rejected = 0;
        stat->skipped = 0;
    }
    if (!out || re_file_open(path, a, &f) != RE_OK)
        return 0;
    while (off < f.whole.n) {
        re_str_t line = line_at(f.whole, off);
        re_sig_t s;
        sig_line_t kind = split_line(a, a, line, &s);
        if (kind == SIG_LINE_OK && RE_VEC_PUSH(out, a, s)) {
            if (stat)
                stat->loaded++;
        } else if (kind == SIG_LINE_BAD) {
            if (stat)
                stat->rejected++;
        } else if (kind == SIG_LINE_SKIP && stat) {
            stat->skipped++;
        }
        off += line.n;
        if (off < f.whole.n && f.whole.p[off] == '\r')
            off++;
        if (off < f.whole.n && f.whole.p[off] == '\n')
            off++;
    }
    re_file_close(&f);
    before = RE_VEC_LEN(out) - before;
    if (stat)
        stat->loaded = before;
    return before;
}

size_t re_flirt_load(re_arena_t *a, const char *path, re_vec_t *out) {
    return re_flirt_load_ex(a, path, out, NULL);
}

size_t re_flirt_name_all(const re_sigdb_t *db, re_code_t *code, re_fscan_t *scan) {
    size_t named = 0;
    if (!db || !code || !scan || db->n == 0)
        return 0;
    for (size_t i = 0; i < RE_VEC_LEN(&scan->funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&scan->funcs, re_func_t, i);
        re_str_t nm = re_str("");
        re_str_t mod = re_str("");
        if (f->name.n) // the image states this one; a pattern only infers
            continue;
        if (!re_sigdb_name(db, code, f, &nm, &mod))
            continue;
        f->name = nm;
        f->module = mod;
        f->flags |= RE_FUNC_FLIRT;
        named++;
    }
    return named;
}
