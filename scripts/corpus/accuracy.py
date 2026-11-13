#!/usr/bin/env python3
# accuracy.py - score decompilation against the source facts in ground/.
# Module: tool (Python 3).
# Owns: name, expression, and call checks. A missing symbol is a skip, not a hit.
# Depends: antistrefo and llvm-nm. Addresses come from the binary's own symbols.
"""Score --engine old and --engine new against scripts/corpus/ground.

  python scripts/corpus/accuracy.py
  python scripts/corpus/accuracy.py --antistrefo build/clang-release/bin/antistrefo.exe

Each fact is something the source states: the function's name, an expression it
must still contain, a call it must make, and the absence of goto. The address
is the symbol the compiler wrote, read with llvm-nm.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
GROUND = os.path.join(os.path.dirname(__file__), "ground")
ENGINES = ("old", "new")
NAME_AT = re.compile(r"^//\s+(\S+)\s+@")
CALL = re.compile(r"([A-Za-z_.][\w:.]*)\s*\(")


def load_case(path: str) -> dict:
    text = open(path, encoding="utf-8").read()
    body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
    return json.loads(body)


def find_exe(given: str) -> str | None:
    if given and os.path.isfile(given):
        return given
    for rel in (
        "build/clang-release/bin/antistrefo.exe",
        "build/gcc-debug/bin/antistrefo.exe",
    ):
        path = os.path.join(ROOT, rel)
        if os.path.isfile(path):
            return path
    return shutil.which("antistrefo")


def symbol_va(binary: str, name: str) -> int | None:
    nm = shutil.which("llvm-nm")
    if not nm:
        guess = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "LLVM", "bin", "llvm-nm.exe")
        nm = guess if os.path.isfile(guess) else None
    if not nm:
        return None
    proc = subprocess.run([nm, "--defined-only", binary], capture_output=True, text=True)
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-1] == name and parts[-2] in ("T", "t"):
            return int(parts[0], 16)
    return None


def demangle(exe: str, name: str) -> str:
    if not name.startswith("_Z"):
        return name
    proc = subprocess.run([exe, "demangle", name], capture_output=True, text=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        return name
    try:
        blob = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return name
    got = blob.get("demangled") if blob.get("ok") else None
    return got or name


def shown_name(blob: dict, text: str) -> str:
    if isinstance(blob.get("name"), str) and blob["name"]:
        return blob["name"]
    for line in text.splitlines():
        match = NAME_AT.match(line.strip())
        if match:
            return match.group(1)
    return ""


def decompile(exe: str, binary: str, va: int, engine: str) -> tuple[dict | None, str]:
    proc = subprocess.run(
        [exe, "decompile", binary, f"0x{va:x}", "--engine", engine],
        capture_output=True,
        text=True,
    )
    if not proc.stdout.strip():
        return None, ""
    try:
        blob = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None, ""
    text = blob.get("source") if isinstance(blob.get("source"), str) else blob.get("text") or ""
    return blob, text


def name_hit(exe: str, got: str, want: str) -> bool:
    if not got:
        return False
    plain = demangle(exe, got)
    return plain == want or plain.startswith(want + "(") or plain.startswith(want + "::")


def call_hit(exe: str, text: str, want: str) -> bool:
    for raw in CALL.findall(text):
        if name_hit(exe, raw, want):
            return True
    return False


def score_fn(exe: str, binary: str, spec: dict, engine: str) -> tuple[int, int, list[str]]:
    va = symbol_va(binary, spec["symbol"])
    if va is None:
        return 0, 0, [f"skip {spec['symbol']}: symbol not in the binary"]
    blob, text = decompile(exe, binary, va, engine)
    notes: list[str] = []
    hit = 0
    total = 0
    if blob is None or blob.get("error"):
        notes.append(f"{spec['symbol']}: decompile failed")
        return 0, 1, notes
    got = shown_name(blob, text)
    total += 1
    if name_hit(exe, got, spec["name"]):
        hit += 1
    else:
        notes.append(f"{spec['symbol']}: name {got or '(none)'}, want {spec['name']}")
    for piece in spec.get("contains", []):
        total += 1
        if piece in text:
            hit += 1
        else:
            notes.append(f"{spec['symbol']}: missing {piece!r}")
    for piece in spec.get("absent", []):
        total += 1
        if piece not in text:
            hit += 1
        else:
            notes.append(f"{spec['symbol']}: unexpected {piece!r}")
    for callee in spec.get("calls", []):
        total += 1
        if call_hit(exe, text, callee):
            hit += 1
        else:
            notes.append(f"{spec['symbol']}: call {callee} not recovered")
    return hit, total, notes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--antistrefo", default="")
    args = parser.parse_args()
    exe = find_exe(args.antistrefo)
    if not exe:
        print("skip missing antistrefo")
        return 1
    print(f"antistrefo {exe}")
    grand = {eng: [0, 0] for eng in ENGINES}
    for name in sorted(os.listdir(GROUND)):
        if not name.endswith(".json"):
            continue
        case = load_case(os.path.join(GROUND, name))
        for item in case["cases"]:
            for rel in item["binaries"]:
                binary = os.path.join(ROOT, rel.replace("/", os.sep))
                label = os.path.basename(rel)
                if not os.path.isfile(binary):
                    print(f"skip missing {label}")
                    continue
                print(f"\n{item['name']}  {label}  source {item['source']}")
                for engine in ENGINES:
                    hit = 0
                    total = 0
                    notes: list[str] = []
                    for spec in item["functions"]:
                        h, n, why = score_fn(exe, binary, spec, engine)
                        hit += h
                        total += n
                        notes.extend(why)
                    grand[engine][0] += hit
                    grand[engine][1] += total
                    acc = (hit / total) if total else 0.0
                    print(f"  {engine:<4} {hit}/{total}  {acc:.0%}")
                    for line in notes:
                        print(f"       {line}")
    print()
    for engine in ENGINES:
        hit, total = grand[engine]
        acc = (hit / total) if total else 0.0
        print(f"{engine}: {hit}/{total} facts  {acc:.0%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
