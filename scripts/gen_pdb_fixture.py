#!/usr/bin/env python3
# gen_pdb_fixture.py - write tests/fixtures/tiny.msf, a PDB the reader can pin.
# Module: script (Python).
# Owns: one MSF 7.0 image with a public, a procedure, and a struct field.
# Depends: struct and pathlib. No compiler and no Windows SDK.

import struct
from pathlib import Path

PAGE = 512
MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
GUID = bytes(range(1, 17))
LF_MODIFIER = 0x1001
LF_POINTER = 0x1002
LF_PROCEDURE = 0x1008
LF_MFUNCTION = 0x1009
LF_BITFIELD = 0x1205
LF_FIELDLIST = 0x1203
LF_ARRAY = 0x1503
LF_CLASS = 0x1504
LF_STRUCTURE = 0x1505
LF_UNION = 0x1506
LF_ENUM = 0x1507
LF_MEMBER = 0x150D
S_END = 0x0006
S_FRAMEPROC = 0x1012
S_GDATA32 = 0x110D
S_PUB32 = 0x110E
S_GPROC32 = 0x1110
S_REGREL32 = 0x1111


def rec(kind, payload):
    data = payload
    while len(data) % 4 != 0:
        data += b"\x00"
    body = struct.pack("<H", kind) + data
    return struct.pack("<H", len(body)) + body


def sym(kind, payload):
    body = struct.pack("<H", kind) + payload
    while (len(body) + 2) % 4 != 0:
        body += b"\x00"
    return struct.pack("<H", len(body)) + body


def tpi_header(nrec, nbytes):
    raw = bytearray(56)
    struct.pack_into("<IIIII", raw, 0, 20040203, 56, 0x1000, 0x1000 + nrec, nbytes)
    struct.pack_into("<HH", raw, 20, 0xFFFF, 0xFFFF)
    return bytes(raw)


def build_types():
    member = struct.pack("<HH", LF_MEMBER, 3) + struct.pack("<IH", 0x74, 8) + b"x\x00"
    field = rec(LF_FIELDLIST, member)
    point = rec(
        LF_STRUCTURE,
        struct.pack("<HHIIIH", 1, 0, 0x1000, 0, 0, 16) + b"Point\x00",
    )
    blob = rec(LF_UNION, struct.pack("<HHIIIH", 0, 0, 0, 0, 0, 4) + b"Blob\x00")
    color = rec(LF_ENUM, struct.pack("<HHII", 0, 0, 0x74, 0) + b"Color\x00")
    pointer = rec(LF_POINTER, struct.pack("<II", 0x1001, 0x100))
    array = rec(LF_ARRAY, struct.pack("<IIH", 0x74, 0x74, 16) + b"\x00")
    proc = rec(LF_PROCEDURE, struct.pack("<IBBHI", 0x74, 0, 0, 0, 0))
    mfun = rec(LF_MFUNCTION, struct.pack("<IIIBBHiI", 0x74, 0x1001, 0x1004, 0, 0, 0, 0, 0))
    bit = rec(LF_BITFIELD, struct.pack("<IBB", 0x74, 3, 1))
    mod = rec(LF_MODIFIER, struct.pack("<IH", 0x74, 1))
    # class uses the same layout as structure, so the walker has both leaves.
    klass = rec(LF_CLASS, struct.pack("<HHIIIH", 0, 0, 0, 0, 0, 0) + b"Base\x00")
    parts = [field, point, blob, color, pointer, array, proc, mfun, bit, mod, klass]
    return b"".join(parts), len(parts)


def build_syms():
    pub = sym(S_PUB32, struct.pack("<IIH", 0, 0x1000, 1) + b"foo\x00")
    proc = sym(
        S_GPROC32,
        struct.pack("<IIIIIIIIHB", 0, 0, 0, 0x20, 0, 0, 0x1006, 0x1000, 1, 0) + b"bar\x00",
    )
    frame = sym(S_FRAMEPROC, struct.pack("<IIIIIHI", 0x28, 0, 0, 0, 0, 0, 0))
    local = sym(S_REGREL32, struct.pack("<IIH", 16, 0x74, 335) + b"local_x\x00")
    end = sym(S_END, b"")
    gdata = sym(S_GDATA32, struct.pack("<IIH", 0x75, 0x2000, 1) + b"g_counter\x00")
    module = struct.pack("<I", 4) + proc + frame + local + end
    return pub, gdata, module


def build_dbi(sym_bytes):
    mod = bytearray(64)
    struct.pack_into("<H", mod, 4, 1)
    struct.pack_into("<i", mod, 8, 0x1000)
    struct.pack_into("<i", mod, 12, 0x20)
    struct.pack_into("<I", mod, 16, 0x60000020)
    struct.pack_into("<H", mod, 34, 6)
    struct.pack_into("<I", mod, 36, sym_bytes)
    struct.pack_into("<I", mod, 44, sym_bytes)
    names = b"mod\x00mod.obj\x00"
    mod = bytes(mod) + names
    v60 = (0xEFFE0000 + 19970605) & 0xFFFFFFFF
    contrib = struct.pack("<I", v60)
    contrib += struct.pack("<HxxiiIHxxII", 1, 0x1000, 0x20, 0x60000020, 0, 0, 0)
    hdr = bytearray(64)
    struct.pack_into("<iI", hdr, 0, -1, 19990903)
    struct.pack_into("<I", hdr, 8, 1)
    struct.pack_into("<HHHHHH", hdr, 12, 5, 0, 7, 0, 8, 0)
    struct.pack_into("<ii", hdr, 24, len(mod), len(contrib))
    struct.pack_into("<H", hdr, 58, 0x8664)
    return bytes(hdr) + mod + contrib


def stream_pages(blobs):
    page = 5
    owned = []
    for blob in blobs:
        n = 0 if not blob else (len(blob) + PAGE - 1) // PAGE
        owned.append(list(range(page, page + n)))
        page += n
    return owned, page


def directory(blobs, owned):
    raw = struct.pack("<I", len(blobs))
    for blob in blobs:
        raw += struct.pack("<I", len(blob))
    for pages in owned:
        for p in pages:
            raw += struct.pack("<I", p)
    if len(raw) > PAGE:
        raise SystemExit("directory does not fit one page")
    return raw


def main():
    if len(MAGIC) != 32:
        raise SystemExit("MSF magic is not 32 bytes")
    types, nrec = build_types()
    pub, gdata, module = build_syms()
    gsi = struct.pack("<IIII", 0xFFFFFFFF, 0xEFFE0000 + 19990810, 0, 0)
    pubs = struct.pack("<IIIIIII", len(gsi), 0, 0, 0, 0, 0, 0) + gsi
    records = pub + gdata
    info = struct.pack("<III", 20000404, 0x12345678, 3) + GUID
    tpi = tpi_header(nrec, len(types)) + types
    ipi = tpi_header(0, 0)
    dbi = build_dbi(len(module))
    blobs = [b"", info, tpi, dbi, ipi, gsi, module, pubs, records]
    owned, page_count = stream_pages(blobs)
    direc = directory(blobs, owned)
    file = bytearray(page_count * PAGE)
    file[0:32] = MAGIC
    struct.pack_into("<IIIIII", file, 32, PAGE, 1, page_count, len(direc), 0, 3)
    struct.pack_into("<I", file, 3 * PAGE, 4)
    file[4 * PAGE : 4 * PAGE + len(direc)] = direc
    for blob, pages in zip(blobs, owned):
        for i, p in enumerate(pages):
            chunk = blob[i * PAGE : (i + 1) * PAGE]
            file[p * PAGE : p * PAGE + len(chunk)] = chunk
    root = Path(__file__).resolve().parents[1]
    dest = root / "tests" / "fixtures" / "tiny.msf"
    dest.write_bytes(file)
    print(f"wrote {dest} ({len(file)} bytes, {nrec} types)")


if __name__ == "__main__":
    main()
