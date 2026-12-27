#!/usr/bin/env python3
# harvest.py - turn compiled libraries into signature files.
# Module: tool (Python 3).
# Owns: how long a pattern is, which ones are dropped, and the .sig files.
# Depends: coff.py, archive.py, forward.py, libs.py, and the objects build.py wrote.
"""python scripts/siglib/harvest.py <work dir> [--out scripts/flirt] [--drop file]

A pattern is kept when it is long enough to be evidence and no function with another
name, in any library here, opens with the same bytes. drop.txt lists patterns that
verify.py saw name something else anyway.
"""
from __future__ import annotations

import argparse
import bisect
import glob
import os
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, replace

import archive
import build
import coff
import cryptolibs
import forward
import kernel
import libs

MIN_FIXED = 40  # bytes a cut pattern must fix


@dataclass(frozen=True)
class Rule:
    """How much of a function is enough to name it."""

    # Where a pattern may be cut. Measured on settings the set had not seen: a first cut at
    # 48 gives 202 wrong names beside 24,000 right ones, 96 gives 47, and 128 gives 35 while
    # losing more right names than it saves.
    steps: tuple[int, ...] = (96, 128, 160, 192, 224, 256)
    whole: int = 32  # bytes a pattern that covers its whole function must fix
    body: int = 28  # of those, bytes that are not saving registers and making a frame


# A library that comes compiled is linked as it is, so less of it says as much. How short a
# whole function may be was measured on released programs with symbols: at 20 the runtimes
# gain a tenth more names, at 12 the extra names are wrong as often as right.
COMPILED = Rule()
LINKED = Rule(steps=(64, *COMPILED.steps))
RUNTIME = Rule(steps=LINKED.steps, whole=20, body=14)

FRAME = re.compile(
    rb"(?:\x48\x89[\x5c\x6c\x74\x7c\x4c\x54\x44]\x24.|\x4c\x89[\x44\x4c]\x24."
    rb"|\x89[\x4c\x54\x5c\x44]\x24.|\x44\x89[\x44\x4c]\x24.|\x48\x89[\x58\x68\x70\x78\x48\x50]."
    rb"|\x4c\x89[\x40\x48\x60\x68\x70\x78].|[\x40\x41]?[\x50-\x57]|\x48\x83\xec."
    rb"|\x48\x81\xec....|\x48\x8b[\xc4\xec]|\x4c\x8b\xdc|\x48\x8d[\x6c\x68].?."
    rb"|\x48\x8d\xac\x24....|\x48\x89\xe5|\x8b\xec|\x89\xe5|\x83\xec.|\x81\xec....|\x6a."
    rb"|\x68....|\x64\xa1....|\xb8....\xe8....\x48\x2b\xe0|\x44?\x0f\x29.\x24."
    rb"|\x44?\x0f\x29[\x40-\x7f].|\x44?\x0f\x29[\x80-\xbf]....|\x48\x8d\xa8....)*", re.S)
KERNEL = {**kernel.WDK, **kernel.DRIVERS}
SETS = (("runtime", "C and C++ runtimes", {**libs.RUNTIME, **libs.TEMPLATES}),
        ("hooks", "hooking and injection libraries", libs.HOOKS),
        ("libs", "libraries often built into the same programs", libs.COMMON),
        ("crypto", "cryptography, compression and big numbers",
         {**libs.CRYPTO, **cryptolibs.CODECS}),
        ("kernel", "Windows Driver Kit and kernel mode libraries", KERNEL))
LINKED_TABLE = {**libs.RUNTIME, **libs.CRYPTO, **kernel.WDK}
INSTALLED = "@installed"  # marks a row that was read out of a library file
CXXFILT = next((p for p in (r"C:\msys64\ucrt64\bin\c++filt.exe",) if os.path.isfile(p)), "")


def fixed(tokens) -> int:
    return sum(t < coff.WILD for t in tokens)


def body_fixed(tokens) -> int:
    raw = bytes(t if t < coff.WILD else 0 for t in tokens)
    return fixed(tokens[FRAME.match(raw).end():])


def text(tokens) -> str:
    out, i = [], 0
    while i < len(tokens):
        if tokens[i] == coff.DISP:
            out.append("@")
            i += 4
            continue
        out.append("??" if tokens[i] == coff.WILD else f"{tokens[i]:02x}")
        i += 1
    return "".join(out)


def read_dir(path: str):
    seen, arch = set(), path.split("/")[-1].split("-")[0]
    for obj in sorted(glob.glob(path + "/*.obj")):
        with open(obj, "rb") as fh:
            data = fh.read()
        if archive.MACHINE.get(coff.machine(data)) != arch:
            sys.exit(f"{obj} is not {arch} code; delete it and run build.py again")
        seen.update(coff.functions(data))
    return path, seen


def load(work: str):
    """Every function in every harvested setting, as (library, name, tokens, whole)."""
    table = build.TABLE
    dirs = []
    for d in glob.glob(f"{work}/obj/*/*"):
        d = d.replace("\\", "/")
        full, (arch, cfg) = d.split("/")[-2], d.split("/")[-1].split("-")
        lib = table[full.split("@")[0]]
        if full in lib.variants(full.split("@")[0]) and cfg in lib.settings(arch) + lib.gcfgs:
            dirs.append(d)
    raw = {}
    with ProcessPoolExecutor(8) as pool:
        for path, funcs in pool.map(read_dir, dirs):
            raw[path] = funcs
    names = {}
    for x86 in (False, True):
        mine = {f.symbol for p, fs in raw.items() if ("/x86-" in p) == x86 for f in fs}
        names[x86] = coff.readable(mine, x86, CXXFILT)
    rows = set()
    for path, funcs in raw.items():
        lib, arch = path.split("/")[-2], path.split("/")[-1].split("-")[0]
        table = names[arch == "x86"]
        rows.update((lib, tidy(table[f.symbol]), f.tokens, f.size <= coff.MAX, arch)
                    for f in funcs)
    return rows


def load_linked(work: str, filt: str):
    """The same for the libraries that come compiled."""
    rows = set()
    with ProcessPoolExecutor(8) as pool:
        for arch in ("x64", "x86"):
            for module, lib in LINKED_TABLE.items():
                paths = archive.find(lib.files, arch, work)
                funcs = {f for fs in pool.map(archive.functions, paths) for f in fs}
                table = coff.readable({f.symbol for f in funcs}, arch == "x86", filt)
                rows.update((module + INSTALLED, tidy(table[f.symbol]), f.tokens, f.size <= coff.MAX, arch)
                            for f in funcs)
    return rows


# vector<int> and vector<float> are the same code, so a pattern cannot tell which it saw.
# The streams and the locale parts exist for two character types only, and those differ.
STD = re.compile(r"(std|stdext|__gnu_cxx)::")
TEXT = re.compile(r"char_traits|[io]streambuf|num_[gp][eu]t|punct|codecvt|collate|ctype"
                  r"|time_[gp][eu]t|money_|messages")


def tidy(name: str) -> str:
    """A C++ name as it is written, not as the template machinery spells it out."""
    if name == "_alloca_probe":  # one address, and everybody knows it by the other name
        return "__chkstk"
    for char, short in (("char", "string"), ("wchar_t", "wstring")):
        name = re.sub(rf"\bbasic_string<{char}, ?std::char_traits<{char}>, ?"
                      rf"std::allocator<{char}> ?>", short, name)
        name = re.sub(rf"\bbasic_(\w+)<{char}, ?std::char_traits<{char}> ?>",
                      rf"{'w' if short[0] == 'w' else ''}\1", name)
    name = name.replace("std::__cxx11::", "std::")
    if len(name) <= 100 and (not STD.match(name) or TEXT.search(name)):
        return name
    while re.search(r"<[^<>]+>", name):  # the arguments go, and what is left is still true
        name = re.sub(r"<[^<>]+>", "\1", name)
    return name.replace("\1", "<>")


class Openings:
    """Which names open with a given run of bytes. Sorted, those that do are neighbours."""

    def __init__(self, rows):
        self.by = {arch: sorted({(r[2], r[1]) for r in rows if r[4] == arch})
                   for arch in {r[4] for r in rows}}

    def only(self, arch: str, head, name: str) -> bool:
        """True when no function with another name starts like this."""
        rows = self.by[arch]
        at = bisect.bisect_left(rows, (head,))
        while at < len(rows) and rows[at][0][:len(head)] == head:
            if rows[at][1] != name:
                return False
            at += 1
        return True


def cut(row, rule: Rule, openings: Openings):
    """The shortest opening that is evidence and belongs to one name, or why not."""
    _, name, tokens, whole, arch = row
    steps = [n for n in rule.steps if n < len(tokens)] + [len(tokens)]
    why = "short"
    for n in steps:
        head = tokens[:n]
        need = rule.whole if whole and n == len(tokens) else MIN_FIXED
        if whole and constructs(name):
            need = MIN_FIXED  # storing a vtable and a few zeros is what they all do
        if fixed(head) < need or body_fixed(head) < min(rule.body, need):
            continue
        if forward.forwards(head, arch == "x86"):
            why = "only a call"
            continue
        if openings.only(arch, head, name):
            return head, ""
        why = "shared"
    return None, why


def constructs(name: str) -> bool:
    plain = re.sub(r"<.*?>", "", name).split("::")
    return len(plain) > 1 and plain[-1] == plain[-2]


def twins(rows) -> set[str]:
    """The UCRT and the vcruntime each have their own copy of a few helpers. In one version
    the copies differ by a byte or two, and in the next it is the other way round."""
    names = {r[1] for r in rows}
    both = {n[7:] for n in names if n.startswith("__acrt_") and "__vcrt_" + n[7:] in names}
    return {p + n for p in ("__acrt_", "__vcrt_") for n in both}


def usable(name: str) -> bool:
    """A destructor or an assignment is what its members make it, and the same members in
    another program make the same bytes, so neither says whose code it is."""
    if "~" in name or "operator=" in name:
        return False
    return len(name) <= 120 and not re.search(r"[`'#]|^fallbackMethod$|\.(cold|part)|<lambda|\$|(?<!:):(?!:)", name)


def order(row):
    module = row[0].split("@")[0]
    return module in KERNEL, module, row[1], row[2]


def write(path: str, title: str, table: dict, got: dict[str, set]) -> None:
    lines = [f"# {os.path.basename(path)} - {title}",
             "# Module: data (text).",
             "# Owns: opening bytes of functions, read out of real object files.",
             "# Depends: scripts/siglib. Provenance and limits are in docs/flirt-signatures.md."]
    for module, lib in table.items():
        label = lib.root if module in kernel.DRIVERS else module
        for name, pat in sorted(got.get(module, ())):
            lines.append(f"{name} : {label} : {pat}")
    with open(path, "w", newline="\n", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("work")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(__file__), "..", "flirt"))
    ap.add_argument("--drop", default=os.path.join(os.path.dirname(__file__), "drop.txt"))
    args = ap.parse_args()
    drop = set()
    if os.path.isfile(args.drop):
        with open(args.drop, encoding="ascii") as fh:
            drop = {ln.split("#")[0].strip() for ln in fh} - {""}
    work = args.work.replace("\\", "/")
    rows = load(work) | load_linked(work, CXXFILT)
    openings, same = Openings(rows), twins(rows)
    got, tally, taken = {a: defaultdict(set) for a in ("x64", "x86")}, defaultdict(Counter), {}
    for row in sorted(rows, key=order):
        lib, name, tokens, _, arch = row
        module = lib.split("@")[0]
        ready = lib.endswith(INSTALLED)
        source = (LINKED_TABLE if ready else build.TABLE)[module]
        if not re.fullmatch(source.own, name):
            tally[module]["not its own"] += 1
            continue
        if not usable(name) or name in same:
            tally[module]["unusable name"] += 1
            continue
        rule = COMPILED if not ready else RUNTIME if module in libs.RUNTIME else LINKED
        if ready and source.whole:
            rule = replace(COMPILED, whole=source.whole)
        head, why = cut(row, rule, openings)
        pat = text(head) if head else ""
        if pat in drop:
            head, why = None, "fired elsewhere"
        if not head:
            tally[module][why] += 1
        elif taken.setdefault((arch, pat), module) == module:
            got[arch][module].add((name, pat))
    for module in {**LINKED_TABLE, **build.TABLE}:
        both = [got[a][module] for a in got]
        print(f"{module:11} {len({n for g in both for n, _ in g}):5} names, patterns "
              f"x64 {len(both[0]):6} x86 {len(both[1]):6}; left out: "
              + ", ".join(f"{k} {v}" for k, v in tally[module].most_common()))
    for arch, mine in got.items():
        for file, title, part in SETS:
            write(f"{args.out}/{file}-{arch}.sig", f"{title}, {arch}.", part, mine)
    return 0


if __name__ == "__main__":
    sys.exit(main())
