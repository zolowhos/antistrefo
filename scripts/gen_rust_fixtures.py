#!/usr/bin/env python3
# gen_rust_fixtures.py - panic records and vtables, including ones that must be rejected.
# Module: tool (Python 3).
# Owns: tests/fixtures/rust_blob.bin. Near-miss records are written, not repaired.
# Depends: stdlib only. No rustc. The C test reads the blob this script writes.
"""Write tests/fixtures/rust_blob.bin. Offsets are shared with tests/test_rust.c."""
from __future__ import annotations

import argparse
import os
import struct

BASE = 0x140000000
PATH_OFF = 0x80
CARGO_OFF = 0xD0
PERS_OFF = 0x150
PANIC_OFF = 0x180
BAD_LEN = 0x1A0
BAD_LINE = 0x1C0
BAD_UTF = 0x1E0
UTF_OFF = 0x200
VT_OFF = 0x220
VT_BAD = 0x260
CODE_OFF = 0x2C0
CODE_N = 0x20
VEC_OFF = 0x300
VEC_PAY = 0x320
STR_OFF = 0x340
STR_PAY = 0x360
DYN_OFF = 0x380
BLOB_N = 0x400

PATH = "/rustc/7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c/library/core/src/panic.rs"
CARGO = "/.cargo/registry/src/index.crates.io-6f17d22bba15001f/serde-1.0.152/src/lib.rs"
HASH = "7737e0b5c4103216d6fd8cf941b7ab9bdbaace7c"


def put(buf: bytearray, off: int, data: bytes) -> None:
    buf[off : off + len(data)] = data


def rec(buf: bytearray, off: int, ptr: int, length: int, line: int, col: int) -> None:
    struct.pack_into("<QQII", buf, off, ptr, length, line, col)


def vt(buf: bytearray, off: int, drop: int, size: int, align: int, method: int) -> None:
    struct.pack_into("<QQQQ", buf, off, drop, size, align, method)


def build() -> bytes:
    buf = bytearray(BLOB_N)
    assert PATH_OFF + len(PATH) < CARGO_OFF
    assert CARGO_OFF + len(CARGO) < PERS_OFF
    put(buf, PATH_OFF, PATH.encode("ascii"))
    put(buf, CARGO_OFF, CARGO.encode("ascii"))
    put(buf, PERS_OFF, b"rust_eh_personality")
    put(buf, UTF_OFF, bytes((0xFF, 0xFE, 0xFD, 0xFC)))
    put(buf, VEC_PAY, bytes((0xFF, 0xFE, 0x01, 0x02)))
    put(buf, STR_PAY, b"abcd")
    path_va = BASE + PATH_OFF
    rec(buf, PANIC_OFF, path_va, len(PATH), 42, 0)
    rec(buf, BAD_LEN, path_va, 0xFFFFFFFF, 10, 1)
    rec(buf, BAD_LINE, path_va, len(PATH), 0, 1)
    rec(buf, BAD_UTF, BASE + UTF_OFF, 4, 9, 1)
    code_va = BASE + CODE_OFF
    vt(buf, VT_OFF, code_va, 16, 8, code_va)
    vt(buf, VT_BAD, code_va, 3, 3, code_va)
    struct.pack_into("<Q", buf, CODE_OFF, BASE + PANIC_OFF)
    put(buf, CODE_OFF + 8, bytes((0x48, 0x85, 0xC0, 0x48, 0x83, 0xF8, 0x01)))
    struct.pack_into("<QQQ", buf, VEC_OFF, BASE + VEC_PAY, 4, 2)
    struct.pack_into("<QQQ", buf, STR_OFF, BASE + STR_PAY, 4, 4)
    struct.pack_into("<QQ", buf, DYN_OFF, path_va, BASE + VT_OFF)
    assert HASH in PATH
    return bytes(buf)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=os.path.join("tests", "fixtures", "rust_blob.bin"))
    args = parser.parse_args()
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    data = build()
    with open(args.out, "wb") as f:
        f.write(data)
    print(f"wrote {args.out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
