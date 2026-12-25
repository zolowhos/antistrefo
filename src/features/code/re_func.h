// re_func.h - function discovery by recursive descent over decoded control flow.
// Module: feature (C11).
// Owns: seed selection, the walk, the per function record, and the edge list.
// Depends: re_code, re_disasm, re_vec. Refuses to report a function it did not walk.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/code/re_code.h"
#include "utils/mem/re_arena.h"
#include "utils/mem/re_vec.h"
#include "utils/text/re_str.h"

// What we know about how a function was found. These are reasons, not verdicts:
// a function found by a prologue sniff is weaker evidence than one reached from
// the entry point, and the difference is worth reporting rather than hiding.
#define RE_FUNC_ENTRY 0x0001u    // reachable from the PE entry point
#define RE_FUNC_EXPORT 0x0002u   // has an export directory entry
#define RE_FUNC_PROLOGUE 0x0004u // starts with a recognisable prologue
#define RE_FUNC_FLIRT 0x0008u    // matched a FLIRT signature
#define RE_FUNC_THUNK 0x0010u    // jumps or calls straight through
#define RE_FUNC_NORETURN 0x0020u // no return instruction on any path
#define RE_FUNC_OVERLAP 0x0040u  // overlaps a function found earlier
#define RE_FUNC_EXTERNAL 0x0080u // makes a call that leaves the code section
#define RE_FUNC_JTABLE 0x0100u   // ends in a jump table dispatch
#define RE_FUNC_RET 0x0200u      // a return was seen on at least one path
#define RE_FUNC_UNWIND 0x0400u   // the PE exception table places its bounds
#define RE_FUNC_JUNK 0x0800u     // the walk skipped bytes that do not decode
#define RE_FUNC_TRUNC 0x1000u    // the walk stopped at the instruction ceiling
// Deep tier evidence. Each says the record is less certain than its neighbours.
#define RE_FUNC_SUSPECT 0x2000u      // the walk stopped at packed or encrypted bytes
#define RE_FUNC_OBFUSCATED 0x4000u   // a trick recogniser rewrote part of its control flow
#define RE_FUNC_FLATTENED 0x8000u    // a dispatcher loop drives the body (flattening)
#define RE_FUNC_GAP 0x10000u         // found by the gap sweep, nothing pointed at it
#define RE_FUNC_VIRTUALIZED 0x20000u // the entry of a virtualisation stub

// The per-function walk budget of the entry tier, re_limits_t::insns. Kept as a name
// for passes that bound their own scan of one function the same way.
#define RE_FUNC_MAX_INSNS 4096u

// The evidence tag a seed writes into re_func_t::module. A name inferred from a
// structure in the image is weaker than a name the image states about itself, and
// this is how a later pass tells the two apart before it decides to keep one.
#define RE_SEED_MODULE_DRIVER "driver"
#define RE_SEED_MODULE_IRP "irp"
#define RE_SEED_MODULE_IMPORT "import"
#define RE_SEED_MODULE_TLS "tls"
#define RE_SEED_MODULE_POINTER "pointer"

typedef enum {
    RE_EDGE_NONE = 0,
    RE_EDGE_CALL,
    RE_EDGE_JUMP,
    RE_EDGE_COND,
    RE_EDGE_DATA,
} re_edge_kind_t;

typedef struct {
    uint64_t from;
    uint64_t to;
    uint8_t kind; // re_edge_kind_t
    bool has_to;
    uint32_t func; // rva of the function whose walk met it
} re_edge_t;

typedef struct {
    uint64_t va;
    uint64_t dispatch; // first indirect branch, 0 when there is none
    uint32_t rva;
    uint32_t size;       // bytes from va to the highest address walked
    uint32_t frame_size; // stack bytes reserved, 0 when there is no frame
    uint32_t n_insns;
    uint32_t n_calls;
    uint32_t n_jumps;
    uint32_t junk;       // bytes inside the body that did not decode, skipped
    uint32_t open_edges; // transfers whose destination could not be resolved
    uint32_t flags;
    uint32_t out_edges; // transfers leaving this function, counted once after the scan
    uint32_t outer;     // see re_func_link
    uint32_t stated;    // the same
    re_str_t name;      // from exports or FLIRT, empty otherwise
    re_str_t module;    // the library a signature named, empty when unknown
} re_func_t;

// What the deep tier's extra passes did, zero in the entry tier.
typedef struct {
    size_t pdata_walked;   // unwind entries walked that the entry passes had skipped
    size_t pdata_rejected; // unwind entries refused as implausible
    size_t gap_found;      // functions the gap sweep added
    size_t gap_rounds;     // sweep rounds run before nothing new appeared
    size_t tricks;         // control flow the trick recognisers rewrote
} re_fscan_stat_t;

typedef struct {
    re_vec_t funcs; // re_func_t
    re_vec_t edges; // re_edge_t, the raw control flow the walk saw
    size_t linked;  // how many of funcs re_func_link has seen
    bool truncated; // stopped early when an arena push failed (OOM)
    bool partial;   // a cap, a work budget or the memory ceiling stopped part of the walk
    re_fscan_stat_t stat;
} re_fscan_t;

// Walk the image. Seeds the entry point and the export table, then follows calls
// and jumps, then looks for unmarked prologues so functions only reachable
// through a table are still found. Every record here was actually decoded.
void re_func_scan(re_code_t *c, re_arena_t *a, re_fscan_t *out);

// When the scan missed va, walk from there if it is an executable instruction
// boundary. A mid-instruction or non-code address still returns NULL.
const re_func_t *re_func_ensure(re_code_t *c, re_fscan_t *scan, re_arena_t *a, uint64_t va);

void re_fscan_init(re_fscan_t *s);

// Index of the function that starts at va, or else of the one around it, or -1. In a
// protected image several can be: junk decoded there spans megabytes and lies around and
// inside hundreds of real functions. The one whose extent the image's own unwind table
// states comes first, then the one that starts closest in front.
long re_func_index_of(const re_fscan_t *s, uint64_t va);

// Record for each function, as an index plus one, the nearest in front of it that ends later,
// and the nearest up to itself that has an unwind entry. A lookup that finds va behind the end
// of a function goes straight on to the first of those, since all between end earlier still.
// Call it whenever funcs was filled or sorted: without it the lookup gives the same answer,
// but looks at every function in between.
void re_func_link(re_fscan_t *s);

// Index of the function an edge belongs to, or -1. Exact also where functions overlap, as
// they do in protected images, because the walk that met the edge says so.
long re_func_owner_of(const re_fscan_t *s, const re_edge_t *e);

// The function at index, or NULL past the end.
const re_func_t *re_func_at(const re_fscan_t *s, size_t index);

// How many control flow edges leave this function.
size_t re_func_edge_count(const re_fscan_t *s, const re_func_t *f);
#ifdef __cplusplus
}
#endif
