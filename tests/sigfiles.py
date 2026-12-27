#!/usr/bin/env python3
# sigfiles.py - the shipped signature files keep the promises the docs make about them.
# Module: tests (Python 3).
# Owns: the check that a pattern is evidence, and hand read cases for forward.py.
# Depends: scripts/siglib/forward.py, scripts/flirt.
"""python tests/sigfiles.py <repository root>"""
from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1])
sys.path.insert(0, os.path.join(ROOT, "scripts", "siglib"))

import coff  # noqa: E402
import forward  # noqa: E402

# Each is the opening of a function that was given the name of another library's. The last one
# only saves registers.
EMPTY = (
    ("x64", "4883ec38498b004889442420418b40084c8d44242089442428e8@4883c438c3"),
    ("x64", "4883ec28488b0d@e8@488325@008325@004883c428c3"),
    ("x64", "40534883ec40488b05@4833c44889442430488bd9488d4c2420e8@488d542420488bcbe8@"
            "488b4c24304833cce8@4883c4405bc3"),
    ("x64", "4c8bdc49895b08574883ec50488b8424a0000000498bd9498943f0488bfa488b8424980000004a8d1409"
            "498943e84d8bc8488b8424900000004533c0498943e0488b842488000000498943d8488b842480000000"
            "498943d049895bc8e8@"),
    ("x86", "ff7424248b442408ff742424ff7424ffff7004e8@83c424c3"),
    ("x64", "4157415641554154555756534881ece80400000f11b424400400000f11bc2450040000440f1184246004"
            "0000440f118c2470040000440f11942480040000440f119c2490040000440f11a424a0040000"),
)
# These say something: FNV-1a, a structure being filled, and __except_handler4 of 32 bit code.
FULL = (
    ("x64", "4533c949b825232284e49cf2cb4885d2741e410fb6040949bab3010000000100004c33c049ffc14d0faf"
            "c24c3bca72e2498bc0c3"),
    ("x64", "48895c2408574883ec20488bda488bf9e8@488d05@4889078b83980000008987980000008b839c000000"
            "89879c0000008b83a0000000488b5c24308987a0000000488bc74883c4205fc3"),
    ("x86", "558bec8b45088b0851e8@83c4048b550889028b4514508b4d10518b550c528b45085068????????68????"
            "????e8@83c4185dc3"),
)
LINE = re.compile(r"\S.* : \w+ : (?:@|\?\?|[0-9a-f]{2})+")


def tokens(pattern: str) -> tuple[int, ...]:
    out: list[int] = []
    for part in re.findall(r"@|\?\?|[0-9a-f]{2}", pattern):
        out += [coff.DISP] * 4 if part == "@" else [coff.WILD if part == "??" else int(part, 16)]
    return tuple(out)


def problems(path: str) -> list[str]:
    """What is wrong with one file: a line nobody can read, no evidence, or two answers."""
    bad, names = [], {}
    x86 = path.endswith("-x86.sig")
    with open(path, encoding="ascii") as fh:
        for line in (ln.rstrip("\n") for ln in fh if ln[0] != "#"):
            name, _, pattern = line.rsplit(" : ", 2) if LINE.fullmatch(line) else ("", "", "")
            if not name:
                bad.append(f"not a signature: {line[:80]}")
            elif forward.forwards(tokens(pattern), x86):
                bad.append(f"{name} only calls something else")
            elif names.setdefault(pattern, name) != name:
                bad.append(f"{name} has the pattern of {names[pattern]}")
    return [f"{os.path.basename(path)}: {b}" for b in bad] or ([] if names else [path + ": empty"])


def main() -> int:
    bad = [f"{p[:40]} is not seen through" for arch, p in EMPTY
           if not forward.forwards(tokens(p), arch == "x86")]
    bad += [f"{p[:40]} is taken for a go-between" for arch, p in FULL
            if forward.forwards(tokens(p), arch == "x86")]
    files = sorted(glob.glob(os.path.join(ROOT, "scripts", "flirt", "*-x??.sig")))
    for path in files:
        bad += problems(path)
    for line in bad[:20]:
        print(line)
    print(f"{len(files)} files, {len(bad)} problems")
    return 1 if bad or len(files) != 10 else 0


if __name__ == "__main__":
    sys.exit(main())
