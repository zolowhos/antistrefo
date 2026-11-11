#!/usr/bin/env python3
# runner.py - build the corpus parts with whatever compilers are already installed.
# Module: tool (Python 3).
# Owns: the matrix in scripts/corpus/parts and the skip list for a missing tool.
# Depends: stdlib only. Does not install a compiler. A missing directory is skipped.
"""Build every scripts/corpus/parts/*.json. Missing compilers and headers are listed."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PARTS = os.path.join(ROOT, "scripts", "corpus", "parts")
OUT = os.path.join(ROOT, "scripts", "corpus", "out")

GNU = {"gcc", "g++", "clang", "clang++"}
MSVC = {"cl", "clang-cl"}
CPP_CC = {"g++", "clang++", "cl", "clang-cl"}
C_CC = {"gcc", "clang", "cl", "clang-cl"}


def which(name: str) -> str | None:
    return shutil.which(name)


def load_parts() -> list[dict]:
    if not os.path.isdir(PARTS):
        print(f"skip missing directory {PARTS}")
        return []
    found = []
    for name in sorted(os.listdir(PARTS)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(PARTS, name)
        text = open(path, encoding="utf-8").read()
        body = "\n".join(line for line in text.splitlines() if not line.startswith("#"))
        found.append(json.loads(body))
    return found


def cells(part: dict, cc: str) -> list[tuple[str, list[str]]]:
    style = "msvc" if cc in MSVC else "gnu"
    out = []
    for flag in part["flags"]:
        for var in part["variants"]:
            for strip in part["strip"]:
                args = list(flag[style]) + list(var[style])
                if strip == "unstripped":
                    args += ["/Z7"] if cc in MSVC else ["-g"]
                elif cc not in MSVC:
                    args += ["-s"]
                tag = f"{flag['name']}_{var['name']}_{strip}"
                out.append((tag, args))
    return out


def compile_one(cc: str, src: str, dst: str, args: list[str]) -> str | None:
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if cc in MSVC:
        cmd = [cc, "/nologo", *args, src, f"/Fe:{dst}"]
    else:
        cmd = [cc, *args, src, "-o", dst]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "compile failed").strip().splitlines()
        return err[0] if err else "compile failed"
    return None


def run_part(part: dict, have: dict[str, str | None]) -> tuple[int, int]:
    built = 0
    skipped = 0
    for sample in part["samples"]:
        src = os.path.join(ROOT, sample["src"].replace("/", os.sep))
        if not os.path.isfile(src):
            print(f"skip missing source {sample['src']}")
            skipped += 1
            continue
        ccs = CPP_CC if sample["lang"] == "cpp" else C_CC
        for cc in sorted(ccs):
            if not have[cc]:
                continue
            for tag, args in cells(part, cc):
                var_name = tag[tag.find("_") + 1 : tag.rfind("_")]
                var = next(v for v in part["variants"] if v["name"] == var_name)
                if var.get("lang") == "cpp" and sample["lang"] != "cpp":
                    continue
                dst = os.path.join(OUT, part["name"], f"{sample['name']}_{cc}_{tag}.exe")
                err = compile_one(cc, src, dst, args)
                if err:
                    print(f"skip {os.path.basename(dst)}: {err}")
                    skipped += 1
                else:
                    built += 1
    return built, skipped


def main() -> int:
    argparse.ArgumentParser(description=__doc__).parse_args()
    parts = load_parts()
    names = sorted(C_CC | CPP_CC)
    have = {n: which(n) for n in names}
    for name in names:
        if not have[name]:
            print(f"skip missing compiler {name}")
    built = 0
    skipped = 0
    for part in parts:
        b, s = run_part(part, have)
        built += b
        skipped += s
    print(f"corpus built {built}, skipped {skipped}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
