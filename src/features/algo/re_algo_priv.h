// re_algo_priv.h - the shape of the generated algorithm data.
// Module: feature (C11).
// Owns: the row types re_algo_data.c is written in and re_algo.c reads.
// Depends: re_algo.h. Private to features/algo.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/algo/re_algo.h"

#define RE_ALGO_NO 0xFFu

// A constant table, told by a run of its bytes.
typedef struct {
    const char *algo;
    const char *kind;
    const char *what;
    uint32_t at;   // where the compared bytes start in re_algo_bytes
    uint32_t size; // of the whole table
    uint16_t lead; // bytes of the table that come before the compared ones
    uint8_t n;     // how many are compared
    uint8_t key;   // where in them the four that are looked up first lie
    bool weak;     // a plain series that means little unless the algorithm shows elsewhere
} re_algo_table_t;

// Constants inside the code, told by how many of a set one function holds.
typedef struct {
    const char *algo;
    const char *kind;
    const char *what;
    uint16_t at; // the first value in re_algo_values
    uint8_t n;   // how many there are, at most 63
    uint8_t need;
    uint8_t must; // the one that has to be there, or RE_ALGO_NO
    bool bar;     // one more value follows, and it must not be there
} re_algo_rule_t;

extern const uint8_t re_algo_bytes[];
extern const re_algo_table_t re_algo_known[];
extern const size_t re_algo_n_tables;
extern const uint64_t re_algo_values[];
extern const re_algo_rule_t re_algo_rules[];
extern const size_t re_algo_n_rules;

// One value of one rule, or one instruction of one group, seen at va in function func.
typedef struct {
    uint32_t func;
    uint16_t rule;
    uint8_t value;
    uint8_t len;   // bytes that have to lie inside one instruction
    uint8_t after; // how many bytes of that instruction come before them at least
    uint8_t op;    // the opcode that instruction has to have, 0 when any will do
    uint64_t va;
} re_algo_seen_t;

// By function, then rule, then address.
int re_algo_by_func(const void *x, const void *y, void *ctx);

// The bytes were found by looking, so they may belong to a table that lies between two
// pieces of code, or to the end of one instruction and the start of the next. Decodes the
// function and returns a bit per value that is really there. s is ascending by address, and
// first gets the address of the first instruction that counted.
uint64_t re_algo_decoded(const re_code_t *code, const re_func_t *f, const re_algo_seen_t *s,
                         size_t n, uint64_t *first);

// The parts of re_algo_scan that read code. Each adds re_algo_hit_t with one function.
void re_algo_values_in(const re_code_t *code, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out);
void re_algo_insns_in(const re_code_t *code, const re_fscan_t *scan, re_arena_t *a, re_vec_t *out);

// The bytes of one executable section.
static inline re_span_t re_algo_part(const re_code_t *code, const re_code_part_t *p) {
    uint64_t off = 0;
    return re_code_offset(code, p->va, &off) ? re_span_sub(code->img, off, p->len) : re_span_none();
}

// Add a hit that belongs to one function.
void re_algo_push(re_arena_t *a, re_vec_t *out, re_algo_hit_t hit, uint32_t func);

// Four bytes to look for, and which row of which table asked for them.
typedef struct {
    uint32_t four;
    uint16_t row;
    uint8_t value; // which value of the rule, for the code rules
    uint8_t back;  // how far before the four bytes the compared ones start
    bool wide;     // a 64-bit value
} re_algo_key_t;

typedef struct {
    uint8_t *map; // one bit per hash of four bytes, so that most positions cost one test
    re_algo_key_t *keys;
    size_t n;
} re_algo_index_t;

bool re_algo_index(re_algo_index_t *ix, re_vec_t *keys, re_arena_t *a);

static inline uint32_t re_algo_le32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static inline uint32_t re_algo_hash(uint32_t four) {
    return (four * 0x9E3779B1u) >> 16;
}

static inline bool re_algo_maybe(const re_algo_index_t *ix, uint32_t four) {
    uint32_t h = re_algo_hash(four);
    return ix->map[h >> 3] >> (h & 7) & 1;
}

// The first key that asks for these four bytes, or n. The others follow it.
size_t re_algo_find(const re_algo_index_t *ix, uint32_t four);
