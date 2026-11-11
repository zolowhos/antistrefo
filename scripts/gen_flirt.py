#!/usr/bin/env python3
# gen_flirt.py - hash CRT function bytes into a signature file.
# Module: tool (Python 3).
# Owns: the library search, the skip list, and the pattern lines.
# Depends: stdlib only. A missing library is listed and skipped.
"""Read installed CRT archives and write only patterns whose bytes are unique."""
from __future__ import annotations

import os
import sys

# Names worth a pattern. A symbol not in this list is not guessed into one.
ALLOW = {
    "memcpy",
    "memset",
    "memcmp",
    "memmove",
    "strlen",
    "strcmp",
    "strcpy",
    "strcat",
    "__chkstk_ms",
    "___chkstk_ms",
    "_chkstk",
    "__chkstk",
    "cabs",
    "cabsf",
}

# (label, module tag, candidate paths). The first path that exists is read.
CANDIDATES = [
    (
        "msvc-vcruntime",
        "vcrt",
        [
            r"C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\lib\x64\libvcruntime.lib",
        ],
    ),
    (
        "ucrt",
        "ucrt",
        [
            r"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.28000.0\ucrt\x64\libucrt.lib",
        ],
    ),
    (
        "mingw-crt",
        "mingw",
        [
            r"C:\Users\xyz\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\x86_64-w64-mingw32\lib\libmsvcrt.a",
        ],
    ),
    (
        "mingw-ex",
        "mingw",
        [
            r"C:\Users\xyz\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\x86_64-w64-mingw32\lib\libmingwex.a",
        ],
    ),
    (
        "mingw-libgcc",
        "mingw",
        [
            r"C:\Users\xyz\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\lib\gcc\x86_64-w64-mingw32\15.2.0\libgcc.a",
        ],
    ),
    ("glibc", "glibc", [r"/usr/lib/x86_64-linux-gnu/libc.a", r"/usr/lib/libc.a"]),
]


def archive_members(data: bytes) -> list[tuple[str, bytes]]:
    if not data.startswith(b"!<arch>\n"):
        return []
    off = 8
    strs = b""
    raw = []
    while off + 60 <= len(data):
        hdr = data[off : off + 60]
        if hdr[58:60] != b"\x60\n":
            break
        name = hdr[:16].decode("ascii", "replace").strip()
        try:
            size = int(hdr[48:58].decode().strip() or "0")
        except ValueError:
            break
        body = off + 60
        payload = data[body : body + size]
        if name == "//":
            strs = payload
        raw.append((name, payload))
        off = body + size
        if off % 2:
            off += 1
    out = []
    for name, payload in raw:
        if name.startswith("#1/"):
            ln = int(name[3:])
            name = payload[:ln].split(b"\0", 1)[0].decode("ascii", "replace")
            payload = payload[ln:]
        elif name.startswith("/") and name[1:].isdigit() and strs:
            at = int(name[1:])
            end = strs.find(b"\n", at)
            if end < 0:
                end = strs.find(b"\0", at)
            name = strs[at:end].decode("ascii", "replace").strip()
        out.append((name, payload))
    return out


def text_of(obj: bytes, value: int) -> tuple[bytes, list[int]] | None:
    if len(obj) < 20:
        return None
    nsec = int.from_bytes(obj[2:4], "little")
    opt = int.from_bytes(obj[16:18], "little")
    if nsec > 80 or opt > 1024:
        return None
    sec = 20 + opt
    for i in range(nsec):
        sh = obj[sec + i * 40 : sec + (i + 1) * 40]
        if len(sh) < 40:
            return None
        sname = sh[:8].split(b"\0", 1)[0]
        if not sname.startswith(b".text"):
            continue
        rawsz = int.from_bytes(sh[16:20], "little")
        rawp = int.from_bytes(sh[20:24], "little")
        nrel = int.from_bytes(sh[32:34], "little")
        relp = int.from_bytes(sh[24:28], "little")
        if value < 0 or rawp + value >= len(obj) or rawsz <= value:
            continue
        take = min(24, rawsz - value, len(obj) - (rawp + value))
        if take < 12:
            continue
        blob = obj[rawp + value : rawp + value + take]
        relocs = []
        for r in range(nrel):
            rh = obj[relp + r * 10 : relp + r * 10 + 10]
            if len(rh) < 10:
                break
            at = int.from_bytes(rh[0:4], "little") - value
            if 0 <= at <= take - 4:
                relocs.append(at)
        return blob, relocs
    return None


def symbols(obj: bytes) -> list[tuple[str, int]]:
    if len(obj) < 20:
        return []
    symptr = int.from_bytes(obj[8:12], "little")
    nsym = int.from_bytes(obj[12:16], "little")
    if symptr == 0 or nsym == 0 or symptr >= len(obj):
        return []
    strtab = symptr + nsym * 18
    strsz = 0
    if strtab + 4 <= len(obj):
        strsz = int.from_bytes(obj[strtab : strtab + 4], "little")
    found = []
    i = 0
    while i < nsym:
        at = symptr + i * 18
        if at + 18 > len(obj):
            break
        raw = obj[at : at + 8]
        value = int.from_bytes(obj[at + 8 : at + 12], "little")
        sec = int.from_bytes(obj[at + 12 : at + 14], "little")
        typ = int.from_bytes(obj[at + 14 : at + 16], "little")
        klass = obj[at + 16]
        naux = obj[at + 17]
        if raw[:4] == b"\0\0\0\0":
            off = int.from_bytes(raw[4:8], "little")
            name = b""
            if 4 <= off < strsz:
                end = obj.find(b"\0", strtab + off, strtab + strsz)
                if end < 0:
                    end = strtab + strsz
                name = obj[strtab + off : end]
        else:
            name = raw.split(b"\0", 1)[0]
        text = name.decode("ascii", "replace")
        # GAS marks a real function as an external with type 0. The name list
        # is what keeps a data export from being read as code.
        if sec > 0 and klass == 2 and text in ALLOW:
            found.append((text, value))
        i += 1 + naux
    return found


def to_pat(blob: bytes, relocs: list[int]) -> str:
    marks = set(relocs)
    out = []
    i = 0
    while i < len(blob):
        if i in marks:
            out.append("@")
            i += 4
            continue
        out.append(f"{blob[i]:02x}")
        i += 1
    return "".join(out)


def harvest(path: str, module: str) -> tuple[list[str], list[str]]:
    data = open(path, "rb").read()
    rows = []
    notes = []
    seen: dict[str, list[str]] = {}
    for name, obj in archive_members(data):
        # x64 COFF machine is 0x8664, stored little endian.
        if len(obj) < 2 or obj[:2] != b"\x64\x86":
            continue
        for sym, value in symbols(obj):
            got = text_of(obj, value)
            if not got:
                notes.append(f"skip {module} {sym}: no function bytes in {os.path.basename(path)}")
                continue
            pat = to_pat(got[0], got[1])
            seen.setdefault(pat, []).append(sym)
            rows.append((sym, pat))
    lines = []
    for sym, pat in rows:
        owners = seen[pat]
        if len(set(owners)) > 1:
            notes.append(
                f"skip {module} {sym}: bytes shared with {', '.join(sorted(set(owners)))}"
            )
            continue
        lines.append(f"{sym} : {module} : {pat}")
    return lines, notes


def main() -> int:
    out_path = sys.argv[1] if len(sys.argv) > 1 else ""
    lines = [
        "# crt.sig - patterns hashed from CRT archives that are installed.",
        "# A library that is not on this machine is listed as a skip, not filled in.",
    ]
    for label, module, paths in CANDIDATES:
        found = next((p for p in paths if os.path.isfile(p)), "")
        if not found:
            print(f"skip {label}: not installed")
            lines.append(f"# skip {label}: not installed")
            continue
        got, notes = harvest(found, module)
        for note in notes:
            print(note)
            lines.append("# " + note)
        if not got:
            print(f"skip {label}: no unique function body in {found}")
            lines.append(f"# skip {label}: no unique function body")
            continue
        print(f"use {label}: {len(got)} from {found}")
        lines.extend(got)
    text = "\n".join(lines) + "\n"
    if out_path:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
