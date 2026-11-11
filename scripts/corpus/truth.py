#!/usr/bin/env python3
# truth.py - pull ranges and names from llvm tools when they are installed.
# Module: tool (Python 3).
# Owns: the skip line for a missing llvm-pdbutil, llvm-readobj, or llvm-dwarfdump.
# Depends: those tools if present. Does not install them and does not invent a record.
"""Print compiler-truth records for one binary. Missing tools are listed and skipped."""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

TOOLS = ("llvm-pdbutil", "llvm-readobj", "llvm-dwarfdump")


def dump(tool: str, path: str) -> None:
    exe = shutil.which(tool)
    if not exe:
        print(f"skip missing tool {tool}")
        return
    if tool == "llvm-pdbutil":
        cmd = [exe, "dump", "--symbols", path]
    elif tool == "llvm-readobj":
        cmd = [exe, "--syms", "--unwind", path]
    else:
        cmd = [exe, "--debug-info", path]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        err = (proc.stderr or "tool failed").strip().splitlines()
        print(f"skip {tool}: {err[0] if err else 'tool failed'}")
        return
    sys.stdout.write(proc.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    args = ap.parse_args()
    if not os.path.isfile(args.binary):
        print(f"skip missing file {args.binary}")
        return 0
    for tool in TOOLS:
        dump(tool, args.binary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
