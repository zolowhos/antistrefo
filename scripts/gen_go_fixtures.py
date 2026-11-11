#!/usr/bin/env python3
# gen_go_fixtures.py - synthesize pclntab and moduledata bytes for the Go tests.
# Module: tool (Python 3).
# Owns: one blob per layout version, plus the corrupt blobs the reader must refuse.
# Depends: stdlib only. No Go toolchain and no network. Output is tests/go_fix.h.
"""Write tests/go_fix.h. The test binary includes that header, so ctest needs no Python."""

from __future__ import annotations

import struct
from pathlib import Path

TEXT_HI = 0x40
PCLN_AT = 0x200
STR_AT = 0x90

MAGIC = {12: 0xFFFFFFFB, 16: 0xFFFFFFFA, 18: 0xFFFFFFF0, 20: 0xFFFFFFF1}


def u8(buf: bytearray, v: int) -> None:
    buf.append(v & 0xFF)


def u32(buf: bytearray, v: int) -> None:
    buf.extend(struct.pack("<I", v & 0xFFFFFFFF))


def u64(buf: bytearray, v: int) -> None:
    buf.extend(struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))


def goname(text: str) -> bytes:
    raw = text.encode("ascii")
    return bytes([1, len(raw)]) + raw


def pctab() -> bytes:
    # A leading pad keeps every pcvalue offset nonzero. off 0 means "no table".
    return bytes([
        0x00,
        0x12, 0x20, 0x00,  # sp 8 over 0x20 bytes
        0x00,
        0x02, 0x20, 0x00,  # file index 0
        0x00,
        0x16, 0x20, 0x00,  # line 10
    ])


def names_of(funcs: list[str], extra: list[str]) -> tuple[bytes, list[int]]:
    blob = bytearray()
    blob.extend(b"go:buildid\x00")
    offs = []
    for name in funcs + extra:
        offs.append(len(blob))
        blob.extend(name.encode("ascii") + b"\x00")
    return bytes(blob), offs


def record(ver: int, entry: int, name_off: int, args: int, nfd: int, inl: int) -> bytes:
    sp, file_i, line = 1, 5, 9
    if ver == 16:
        raw = bytearray(40)
        struct.pack_into("<Q", raw, 0, entry)
        struct.pack_into("<I", raw, 8, name_off)
        struct.pack_into("<I", raw, 20, sp)
        struct.pack_into("<I", raw, 24, file_i)
        struct.pack_into("<I", raw, 28, line)
        return bytes(raw)
    if ver == 18:
        raw = bytearray(36)
        struct.pack_into("<I", raw, 0, entry)
        struct.pack_into("<I", raw, 4, name_off)
        struct.pack_into("<I", raw, 16, sp)
        struct.pack_into("<I", raw, 20, file_i)
        struct.pack_into("<I", raw, 24, line)
        return bytes(raw)
    raw = bytearray(44)
    struct.pack_into("<I", raw, 0, entry)
    struct.pack_into("<I", raw, 4, name_off)
    struct.pack_into("<I", raw, 8, args)
    struct.pack_into("<I", raw, 16, sp)
    struct.pack_into("<I", raw, 20, file_i)
    struct.pack_into("<I", raw, 24, line)
    struct.pack_into("<I", raw, 36, 10)
    raw[43] = nfd & 0xFF
    if nfd > 3:
        raw.extend(struct.pack("<IIII", 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, inl))
    return bytes(raw)


def pcln_modern(ver: int, funcs: list[str], entries: list[int], inl_on: int) -> tuple[bytes, list[int]]:
    """Return the pclntab and the blob-relative offset of each _func record."""
    extra = ["main.inner"] if inl_on >= 0 else []
    name_blob, name_offs = names_of(funcs, extra)
    inner = name_offs[-1] if inl_on >= 0 else 0
    filetab = b"main.go\x00"
    cutab = struct.pack("<I", 0)
    pc = pctab()
    nfunc = len(funcs)
    field = 8 if ver == 16 else 4
    ft_bytes = (nfunc * 2 + 1) * field
    recs = []
    for i, name_off in enumerate(name_offs[:nfunc]):
        args = 16 if i == 1 else 0
        nfd = 4 if i == inl_on else 0
        recs.append(record(ver, entries[i], name_off, args, nfd, 0))
    header_n = 8 + (7 if ver == 16 else 8) * 8
    name_rel = header_n
    file_rel = name_rel + len(name_blob)
    cu_rel = file_rel + len(filetab)
    pc_rel = cu_rel + len(cutab)
    ft_rel = pc_rel + len(pc)
    rec_at = ft_rel + ft_bytes
    rec_offs = []
    cursor = rec_at
    for rec in recs:
        rec_offs.append(cursor)
        cursor += len(rec)
    inl_rel = cursor
    built = list(recs)
    if inl_on >= 0:
        fixed = bytearray(built[inl_on])
        struct.pack_into("<I", fixed, len(fixed) - 4, inl_rel)
        built[inl_on] = bytes(fixed)
    out = bytearray()
    u32(out, MAGIC[ver])
    out.extend(bytes([0, 0, 1, 8]))
    words = [nfunc, 1]
    if ver != 16:
        words.append(0)
    words.extend([name_rel, cu_rel, file_rel, pc_rel, ft_rel])
    for word in words:
        u64(out, word)
    if len(out) != header_n:
        raise SystemExit(f"header {len(out)} != {header_n}")
    out.extend(name_blob)
    out.extend(filetab)
    out.extend(cutab)
    out.extend(pc)
    ft = bytearray(ft_bytes)
    for i, entry in enumerate(entries):
        funcoff = rec_offs[i] - ft_rel
        if field == 8:
            struct.pack_into("<QQ", ft, i * 16, entry, funcoff)
        else:
            struct.pack_into("<II", ft, i * 8, entry, funcoff)
    out.extend(ft)
    for rec in built:
        out.extend(rec)
    if inl_on >= 0:
        node = bytearray(32)
        struct.pack_into("<I", node, 4, inner)
        struct.pack_into("<I", node, 8, 4)
        struct.pack_into("<I", node, 12, 11)
        for i in range(16, 32):
            node[i] = 0xFF
        out.extend(node)
    return bytes(out), rec_offs


def pcln_v12(entries: list[int]) -> bytes:
    """Go 1.2: functab is inline, func offsets are from the pclntab start."""
    out = bytearray()
    u32(out, MAGIC[12])
    out.extend(bytes([0, 0, 1, 8]))
    u64(out, len(entries))
    ft = len(out)
    out.extend(b"\x00" * ((len(entries) * 2 + 1) * 8))
    fileoff_at = len(out)
    u32(out, 0)
    name_at = len(out)
    out.extend(b"go:buildid\x00main.main\x00main.add\x00")
    main_off = name_at + len(b"go:buildid\x00")
    add_off = main_off + len(b"main.main\x00")
    file_at = len(out)
    out.extend(b"main.go\x00")
    sp_at = len(out)
    out.extend(bytes([0x12, 0x20, 0x00]))
    file_pc = len(out)
    out.extend(bytes([0x04, 0x20, 0x00]))  # file index 1, the 1.2 numbering
    line_at = len(out)
    out.extend(bytes([0x16, 0x20, 0x00]))
    ft_at = len(out)
    u32(out, 2)
    u32(out, 0)
    u32(out, file_at)
    struct.pack_into("<I", out, fileoff_at, ft_at)
    name_offs = [main_off, add_off]
    for i, entry in enumerate(entries):
        rec_at = len(out)
        rec = bytearray(40)
        struct.pack_into("<Q", rec, 0, entry)
        struct.pack_into("<I", rec, 8, name_offs[i])
        struct.pack_into("<I", rec, 20, sp_at)
        struct.pack_into("<I", rec, 24, file_pc)
        struct.pack_into("<I", rec, 28, line_at)
        out.extend(rec)
        struct.pack_into("<QQ", out, ft + i * 16, entry, rec_at)
    return bytes(out)


def prefix(n: int = PCLN_AT) -> bytearray:
    return bytearray(n)


def with_text(blob: bytes) -> bytes:
    img = prefix()
    img.extend(blob)
    return bytes(img)


def common(size: int, kind: int, tflag: int, name_off: int) -> bytes:
    raw = bytearray(48)
    struct.pack_into("<Q", raw, 0, size)
    struct.pack_into("<I", raw, 16, 1)
    raw[20] = tflag
    raw[21] = 8
    raw[22] = 8
    raw[23] = kind
    struct.pack_into("<I", raw, 40, name_off)
    return bytes(raw)


def align8(buf: bytearray) -> None:
    while len(buf) % 8:
        buf.append(0)


def build_v20() -> bytes:
    funcs = ["main.main", "main.add", "type..eq.main.T", "HsoIu7ab"]
    entries = [0x00, 0x10, 0x20, 0x30]
    pcln, _recs = pcln_modern(20, funcs, entries, 1)
    img = prefix()
    bi = bytearray(32)
    bi[0:14] = b"\xff Go buildinf:"
    bi[14] = 8
    bi[15] = 2
    img[0x40:0x60] = bi
    img[0x60:0x69] = bytes([8]) + b"go1.20.0"
    img[0x80:0x82] = b"hi"
    struct.pack_into("<QQ", img, STR_AT, 0x80, 2)
    img.extend(pcln)
    align8(img)
    types_at = len(img)
    ty = bytearray()
    ty.append(0)  # nameOff 0 is unnamed, so every real name starts later
    align8(ty)
    name_int = len(ty)
    ty.extend(goname("int"))
    align8(ty)
    name_str = len(ty)
    ty.extend(goname("string"))
    align8(ty)
    name_point = len(ty)
    ty.extend(goname("Point"))
    align8(ty)
    name_iface = len(ty)
    ty.extend(goname("iface"))
    align8(ty)
    name_field = len(ty)
    ty.extend(goname("X"))
    align8(ty)
    name_method = len(ty)
    ty.extend(goname("Method"))
    align8(ty)
    name_map = len(ty)
    ty.extend(goname("M"))
    align8(ty)
    off_int = len(ty)
    ty.extend(common(8, 2, 0, name_int))
    off_str = len(ty)
    ty.extend(common(16, 24, 0, name_str))
    off_field = len(ty)
    ty.extend(struct.pack("<QQQ", types_at + name_field, types_at + off_int, 0))
    off_struct = len(ty)
    ty.extend(common(8, 25, 1, name_point))
    ty.extend(struct.pack("<QQQQ", 0, types_at + off_field, 1, 1))
    ty.extend(struct.pack("<IHHII", 0, 1, 1, 16, 0))
    ty.extend(struct.pack("<IIII", name_method, 0, 0, 0x10))
    off_im = len(ty)
    ty.extend(struct.pack("<II", name_method, 0))
    align8(ty)
    off_iface = len(ty)
    ty.extend(common(16, 20, 0, name_iface))
    ty.extend(struct.pack("<QQQQ", 0, types_at + off_im, 1, 1))
    off_map = len(ty)
    ty.extend(common(8, 21, 0, name_map))
    ty.extend(struct.pack("<QQ", types_at + off_int, types_at + off_int))
    img.extend(ty)
    etypes = len(img)
    links = struct.pack("<IIIII", off_int, off_str, off_struct, off_iface, off_map)
    link_at = len(img)
    img.extend(links)
    align8(img)
    itab_at = len(img)
    img.extend(struct.pack("<QQIIQ", types_at + off_iface, types_at + off_struct, 1, 0, 0x10))
    align8(img)
    itab_link = len(img)
    u64(img, itab_at)
    align8(img)
    md = len(img)
    slots = [0] * 50
    slots[0] = PCLN_AT
    slots[13] = PCLN_AT
    slots[14] = len(pcln)
    slots[22] = 0
    slots[23] = TEXT_HI
    slots[26] = 0x40
    slots[27] = 0x40
    slots[37] = types_at
    slots[38] = etypes
    slots[44] = link_at
    slots[45] = 5
    slots[47] = itab_link
    slots[48] = 1
    for slot in slots:
        u64(img, slot)
    if md % 8:
        raise SystemExit("moduledata is not aligned")
    return bytes(img)


def bad_echo() -> bytes:
    blob, recs = pcln_modern(20, ["main.main", "main.add"], [0, 0x10], -1)
    img = bytearray(with_text(blob))
    struct.pack_into("<I", img, PCLN_AT + recs[1], 0x99)
    return bytes(img)


def bad_order() -> bytes:
    return with_text(pcln_v12([0x20, 0x10]))


def truncated() -> bytes:
    out = bytearray()
    u32(out, MAGIC[20])
    out.extend(bytes([0, 0, 1, 8]))
    u64(out, 2)
    u64(out, 1)
    u64(out, 0)
    u64(out, 0x10)
    u64(out, 0x10)
    u64(out, 0x10)
    u64(out, 0x10)
    u64(out, 0x1000)
    return bytes(out)


def magic_in_data() -> bytes:
    raw = bytearray([0x11] * 64)
    struct.pack_into("<I", raw, 0, MAGIC[20])
    struct.pack_into("<I", raw, 16, MAGIC[20])
    raw[22] = 0  # quantum, not 1, 2, or 4
    raw[23] = 8
    return bytes(raw)


def future() -> bytes:
    blob, _recs = pcln_modern(20, ["main.main", "main.add"], [0, 0x10], -1)
    img = bytearray(with_text(blob))
    struct.pack_into("<I", img, PCLN_AT, 0xFFFFFFF2)
    return bytes(img)


def c_array(name: str, data: bytes) -> str:
    lines = [f"static const unsigned char {name}[] = {{"]
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        body = ",".join(f"0x{b:02x}" for b in chunk)
        tail = "," if i + 16 < len(data) else ""
        lines.append(f"    {body}{tail}")
    lines.append("};")
    lines.append(f"static const size_t {name}_n = sizeof({name});")
    return "\n".join(lines)


def main() -> None:
    blobs = [
        ("go_fix_v12", with_text(pcln_v12([0, 0x10]))),
        ("go_fix_v16", with_text(pcln_modern(16, ["main.main", "main.add"], [0, 0x10], -1)[0])),
        ("go_fix_v18", with_text(pcln_modern(18, ["main.main", "main.add"], [0, 0x10], -1)[0])),
        ("go_fix_v20", build_v20()),
        ("go_fix_bad_echo", bad_echo()),
        ("go_fix_bad_order", bad_order()),
        ("go_fix_trunc", truncated()),
        ("go_fix_magic", magic_in_data()),
        ("go_fix_future", future()),
    ]
    root = Path(__file__).resolve().parents[1]
    out = root / "tests" / "go_fix.h"
    parts = [
        "// go_fix.h - synthesized Go pclntab blobs, one layout and each refusal.",
        "// Module: test (C11).",
        "// Owns: the bytes ctest links. Regenerated by scripts/gen_go_fixtures.py.",
        "// Depends: stdint. No Go toolchain is required to build the test.",
        "#pragma once",
        "",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "#define GO_FIX_TEXT_LO 0u",
        "#define GO_FIX_TEXT_HI 0x40u",
        "#define GO_FIX_ENTRY 0u",
        "#define GO_FIX_ORDER_ENTRY 0x20u",
        "#define GO_FIX20_STR 0x90u",
        "#define GO_FIX_PCLN 0x200u",
        "",
    ]
    for name, data in blobs:
        parts.append(c_array(name, data))
        parts.append("")
    text = "\n".join(parts)
    if not text.endswith("\n"):
        text += "\n"
    out.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {out} ({text.count(chr(10))} lines)")


if __name__ == "__main__":
    main()
