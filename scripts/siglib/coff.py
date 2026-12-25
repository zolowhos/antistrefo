#!/usr/bin/env python3
# coff.py - read functions, their relocations and their names out of COFF objects.
# Module: tool (Python 3).
# Owns: the COFF object reader and turning a linker symbol into a readable name.
# Depends: stdlib only, dbghelp.dll for MSVC names and c++filt for GCC ones.
"""A byte the linker fills in is not evidence, so every relocated byte is a wildcard."""
from __future__ import annotations

import ctypes
import re
import struct
import subprocess
import threading
from dataclasses import dataclass

WILD = 0x100  # a token: any byte
DISP = 0x101  # a token: the first of four bytes of a relative displacement
REL32 = {0x8664: set(range(4, 10)), 0x14C: {0x14}}
WIDTH = {0x8664: {1: 8, 2: 4, 3: 4, 0xA: 2, 0xB: 4}, 0x14C: {6: 4, 7: 4, 0xA: 2, 0xB: 4}}
CODE = 0x20
DBGHELP = threading.Lock()  # one caller at a time is all the library allows
MAX = 256  # RE_SIG_MAX: a pattern never compares more


@dataclass(frozen=True)
class Func:
    symbol: str
    tokens: tuple[int, ...]  # the opening bytes, at most MAX
    size: int  # of the whole function
    public: bool = True  # false for a static one


def _name(data: bytes, raw: bytes, strtab: int) -> str:
    if raw[:4] == b"\0\0\0\0":
        at = strtab + struct.unpack_from("<I", raw, 4)[0]
        raw = data[at:data.index(b"\0", at)]
    return raw.split(b"\0", 1)[0].decode("latin-1")


def _plain(sym: tuple[str, bool]):
    """Which of several names for one address to keep: a public one, the least decorated."""
    name, public = sym
    return not public, len(name) - len(name.lstrip("_")), len(name), name


def _relocs(data: bytes, ptr: int, n: int, flags: int):
    if n == 0xFFFF and flags & 0x01000000:  # the real count did not fit the header
        n = struct.unpack_from("<I", data, ptr)[0]
    return [struct.unpack_from("<IIH", data, ptr + i * 10) for i in range(n)]


def _tokens(body: bytes, relocs, start: int, machine: int) -> tuple[int, ...]:
    out = list(body[:MAX])
    for at, _, kind in relocs:
        at -= start
        width = 4 if kind in REL32[machine] else WIDTH[machine].get(kind, 0)
        for i in range(max(at, 0), min(at + width, len(out))):
            out[i] = WILD
        if kind in REL32[machine] and 0 <= at and at + 4 <= len(out):
            out[at] = DISP
    return tuple(out)


def _ends(data: bytes, secs, syms) -> dict[tuple[int, int], int]:
    """Where .pdata says each function ends, which leaves out the padding after it."""
    ends = {}
    for name, ptr, _, relocs in secs:
        if not name.startswith(".pdata"):
            continue
        by = {at: sym for at, sym, _ in relocs}
        for at, sym in by.items():
            if at % 12 or at + 4 not in by or sym not in syms or by[at + 4] not in syms:
                continue
            (s0, v0), (s1, v1) = syms[sym], syms[by[at + 4]]
            lo, hi = struct.unpack_from("<II", data, ptr + at)
            if s0 == s1:
                ends[s0, v0 + lo] = v1 + hi
    return ends


def machine(data: bytes) -> int:
    """The processor an object is for. A /GL object says so in a header of another form."""
    first, second = struct.unpack_from("<HH", data)
    return struct.unpack_from("<H", data, 6)[0] if (first, second) == (0, 0xFFFF) else first


def functions(data: bytes) -> list[Func]:
    """Every function an object defines. An LTCG object holds none and answers with none."""
    machine, nsec, _, symptr, nsym, opt, _ = struct.unpack_from("<HHIIIHH", data)
    if machine not in REL32:
        return []
    strtab = symptr + nsym * 18
    secs = []
    for i in range(nsec):
        sh = data[20 + opt + i * 40:60 + opt + i * 40]
        size, ptr, rptr, _, nrel, _, flags = struct.unpack_from("<IIIIHHI", sh, 16)
        name = sh[:8].rstrip(b"\0").decode("latin-1")
        if name.startswith("/"):
            at = strtab + int(name[1:])
            name = data[at:data.index(b"\0", at)].decode("latin-1")
        secs.append((name, ptr, size if flags & CODE else 0, _relocs(data, rptr, nrel, flags)))
    syms, starts, i = {}, {}, 0
    while i < nsym:
        raw, value, sec, kind, klass, naux = struct.unpack_from("<8sIhHBB", data, symptr + i * 18)
        if sec > 0:
            syms[i] = (sec, value)
            if kind == 0x20 and klass in (2, 3) and secs[sec - 1][2]:
                mine = (_name(data, raw, strtab), klass == 2)
                here = starts.setdefault(sec, {})
                here[value] = min(mine, here.get(value, mine), key=_plain)
        i += 1 + naux
    ends, out = _ends(data, secs, syms), []
    for sec, at in starts.items():
        _, ptr, size, relocs = secs[sec - 1]
        order = sorted(at) + [size]
        for lo, nxt in zip(order, order[1:]):
            hi = min(ends.get((sec, lo), nxt), nxt)
            if hi > lo:
                body = data[ptr + lo:ptr + hi]
                out.append(Func(at[lo][0], _tokens(body, relocs, lo, machine), hi - lo, at[lo][1]))
    return out


def _undecorate(symbol: str) -> str:
    buf = ctypes.create_string_buffer(4096)
    with DBGHELP:
        n = ctypes.WinDLL("dbghelp").UnDecorateSymbolName(symbol.encode(), buf, 4096, 0x1000)
    return buf.value.decode("latin-1") if n else symbol


def readable(symbols: set[str], x86: bool, cxxfilt: str = "") -> dict[str, str]:
    """Each linker symbol as the name a person would call it by, without its arguments."""
    out = {}
    itanium = sorted(s for s in symbols if s.startswith("__Z" if x86 else "_Z"))
    if itanium and cxxfilt:
        text = subprocess.run([cxxfilt, "-p"], input="\n".join(s[x86:] for s in itanium),
                              capture_output=True, text=True, check=True).stdout
        out.update(zip(itanium, text.splitlines()))
    for s in symbols - out.keys():
        if s.startswith("?"):
            out[s] = _undecorate(s).replace("`anonymous namespace'", "(anonymous namespace)")
        elif x86:
            out[s] = re.sub(r"^[_@]|@{1,2}\d+$", "", s)
        else:
            out[s] = re.sub(r"@@\d+$", "", s)  # __vectorcall is the one that is decorated
    # GCC names a specialised copy after the original, and it is still that function.
    return {k: re.sub(r"\.(constprop|isra|lto_priv)\.\d+", "", v) for k, v in out.items()}
