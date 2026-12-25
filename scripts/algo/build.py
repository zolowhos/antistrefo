#!/usr/bin/env python3
# build.py - write src/features/algo/re_algo_data.c from the table definitions.
# Module: tool (Python 3).
# Owns: laying a table out in memory, choosing the bytes to compare, and the C output.
# Depends: ciphers.py, hashes.py, others.py, borrowed.txt. Run it after changing one of them.
from __future__ import annotations

import os
import struct
import sys

import ciphers
import hashes
import others

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "src", "features", "algo", "re_algo_data.c")
CODES = {1: "B", 2: "H", 4: "I", 8: "Q"}
COMPARE = 128  # bytes, unless the row asks for something else
LONGEST = 255

HEADER = """\
// re_algo_data.c - the constants that give an algorithm away. Generated, do not edit.
// Module: feature (C11).
// Owns: the tables of known algorithms and the constants their code carries.
// Depends: re_algo_priv.h. Written by scripts/algo/build.py.
#include "features/algo/re_algo_priv.h"

// clang-format off
"""


def layouts(row):
    """Each way the table can lie in memory: element width, then byte order."""
    values, widths, opts = row[3:]
    for width in widths:
        mask = (1 << 8 * width) - 1
        for order in "<>" if opts.get("be") and width > 1 else "<":
            yield width, struct.pack(f"{order}{len(values)}{CODES[width]}", *(v & mask for v in values))


def key_of(chunk: bytes) -> int:
    """The four neighbouring bytes least likely to turn up elsewhere."""
    def worth(at: int):
        four = chunk[at:at + 4]
        return len(set(four)), sum(b not in (0, 0xFF) for b in four), -at
    return max(range(min(len(chunk) - 3, 200)), key=worth)


def tables():
    """(algorithm, kind, what, whole size, bytes before the compared ones, those bytes, weak)"""
    seen = {}
    for source in (ciphers, hashes, others):
        for row in source.rows():
            for width, raw in layouts(row):
                lead = row[5].get("from", 0) * width
                chunk = raw[lead:lead + min(row[5].get("cmp", COMPARE), LONGEST)]
                seen.setdefault((lead, chunk), row[:3] + (len(raw), lead, chunk, "weak" in row[5]))
    with open(os.path.join(HERE, "borrowed.txt"), encoding="ascii") as fh:
        for line in fh:
            if line[0] != "#":
                algo, kind, what, size, data = line.strip().split(" : ")
                chunk = bytes.fromhex(data)
                seen.setdefault((0, chunk), (algo, kind, what, int(size), 0, chunk, False))
    return sorted(seen.values(), key=lambda r: (r[0].lower(), r[2], r[3], r[5]))


def c_bytes(data: bytes):
    for i in range(0, len(data), 24):
        yield "    " + ",".join(f"{b}" for b in data[i:i + 24]) + ","


def main() -> int:
    pool, rows = b"", []
    for algo, kind, what, size, lead, chunk, weak in tables():
        at = pool.find(chunk)
        if at < 0:
            at = len(pool)
            pool += chunk
        rows.append(f'    {{"{algo}", "{kind}", "{what}", {at}, {size}, {lead}, {len(chunk)}, '
                    f'{key_of(chunk)}, {"true" if weak else "false"}}},')
    values, rules = [], []
    for algo, kind, what, wanted, need, must, bar in hashes.rules():
        wanted = list(wanted)[:63]
        at = len(values)
        values += wanted + ([bar] if bar else [])
        rules.append(f'    {{"{algo}", "{kind}", "{what}", {at}, {len(wanted)}, {need}, '
                     f'{wanted.index(must) if must else "RE_ALGO_NO"}, {"true" if bar else "false"}}},')
    text = [HEADER + "const uint8_t re_algo_bytes[] = {", *c_bytes(pool), "};", "",
            "const re_algo_table_t re_algo_known[] = {", *rows, "};",
            f"const size_t re_algo_n_tables = {len(rows)};", "",
            "const uint64_t re_algo_values[] = {",
            *("    " + " ".join(f"0x{v:X}ull," for v in values[i:i + 4])
              for i in range(0, len(values), 4)), "};", "",
            "const re_algo_rule_t re_algo_rules[] = {", *rules, "};",
            f"const size_t re_algo_n_rules = {len(rules)};", ""]
    with open(OUT, "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(text))
    print(f"{len(rows)} tables in {len(pool)} bytes, {len(rules)} rules over {len(values)} values")
    return 0


if __name__ == "__main__":
    sys.exit(main())
