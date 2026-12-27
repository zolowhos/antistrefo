#!/usr/bin/env python3
# archive.py - read the objects inside a static library, .lib or .a.
# Module: tool (Python 3).
# Owns: the ar container and finding the runtime libraries a toolchain installs.
# Depends: coff.py. Members that are import records or resources hold no code.
"""A linker copies functions out of these files unchanged, so what is read here is not a
sample of what a runtime looks like when compiled: it is the code that ends up in programs.
"""
from __future__ import annotations

import glob
import os
import struct

import coff

MSVC = r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*\lib"
SDK = r"C:\Program Files (x86)\Windows Kits\10\Lib\*\ucrt"
WDK = r"C:\Program Files (x86)\Windows Kits\10\Lib"
MSYS = r"C:\msys64"
ENVS = {"x64": ("ucrt64", "mingw64"), "x86": ("mingw32",)}
MACHINE = {0x8664: "x64", 0x14C: "x86"}


def members(path: str):
    """The name and the bytes of each member, long names resolved."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:8] != b"!<arch>\n":  # a lone object, such as crt2.o
        yield os.path.basename(path), data
        return
    at, long = 8, b""
    while at + 60 <= len(data):
        name = data[at:at + 16].decode("latin-1").rstrip()
        size = int(data[at + 48:at + 58])
        body = data[at + 60:at + 60 + size]
        at += 60 + size + (size & 1)
        if name == "//":
            long = body
        elif name[0] == "/" and name[1:].isdigit():
            start = int(name[1:])
            ends = [e for e in (long.find(b"\0", start), long.find(b"\n", start)) if e >= 0]
            yield long[start:min(ends, default=len(long))].decode("latin-1").rstrip("/"), body
        elif name[0] != "/":
            yield name.rstrip("/"), body


def functions(path: str) -> list[coff.Func]:
    out = []
    for _, body in members(path):
        if len(body) > 20 and struct.unpack_from("<H", body)[0] in MACHINE:
            out += coff.functions(body)
    return out


def find(files: tuple[str, ...], arch: str, work: str) -> list[str]:
    """Every installed copy: vc:<lib>, sdk:<lib>, km:<lib> and kmdf:<lib> of the WDK, or
    gcc:<file> under an MSYS2 prefix. A toolset unpacked under <work>/vc/<any name>/lib is
    read like an installed one."""
    out = []
    for spec in files:
        kind, _, name = spec.partition(":")
        if kind == "vc":
            pats = [rf"{root}\{arch}\{name}.lib" for root in (MSVC, rf"{work}\vc\*\lib")]
        elif kind == "sdk":
            pats = [rf"{SDK}\{arch}\{name}.lib"]
        elif kind == "km":
            pats = [rf"{WDK}\*\km\{arch}\{name}.lib"]
        elif kind == "kmdf":
            pats = [rf"{WDK}\wdf\kmdf\{arch}\*\{name}.lib"]
        else:
            pats = [rf"{MSYS}\{e}\lib\{name}" for e in ENVS[arch]]
        for pat in pats:
            out += sorted(glob.glob(pat))
    return out
