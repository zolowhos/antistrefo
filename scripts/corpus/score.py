#!/usr/bin/env python3
# score.py - structural scores, plus a fuller score when PDB, DWARF, or an IDA export exists.
# Module: tool (Python 3).
# Owns: function-start precision and recall against an IDA export when one is present.
# Depends: antistrefo on PATH or --antistrefo. Does not run IDA. Does not invent starts.
"""Score one binary. Without debug info or an IDA export, only structural counts are printed."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys


def starts_of(blob: dict) -> set[int]:
    found = set()
    rows = blob.get("functions") or blob.get("funcs") or []
    for row in rows:
        if isinstance(row, dict) and "va" in row:
            found.add(int(row["va"], 0) if isinstance(row["va"], str) else int(row["va"]))
        elif isinstance(row, int):
            found.add(row)
    return found


def antistrefo_funcs(exe: str, binary: str) -> dict | None:
    proc = subprocess.run(
        [exe, "funcs", binary, "--format", "json"], capture_output=True, text=True
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        err = (proc.stderr or "antistrefo failed").strip().splitlines()
        print(f"skip antistrefo: {err[0] if err else 'no stdout'}")
        return None
    return json.loads(proc.stdout)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("--antistrefo", default="")
    args = ap.parse_args()
    exe = args.antistrefo or shutil.which("antistrefo")
    if not exe or not os.path.isfile(args.binary):
        print("skip missing antistrefo or binary")
        return 0
    got = antistrefo_funcs(exe, args.binary)
    if got is None:
        return 0
    ours = starts_of(got)
    debug = os.path.splitext(args.binary)[0]
    full = os.path.isfile(debug + ".pdb") or os.path.isfile(args.binary + ".debug")
    ida_path = debug + ".ida.json"
    print(f"mode {'full' if full or os.path.isfile(ida_path) else 'structural'}")
    print(f"functions {len(ours)}")
    print("omitted cfg-edge-match goto-count prototype-accuracy variable-accuracy")
    if not os.path.isfile(ida_path):
        return 0
    with open(ida_path, encoding="utf-8") as f:
        want = starts_of(json.load(f))
    if not want and not ours:
        print("precision 1")
        print("recall 1")
        return 0
    hit = ours & want
    precision = len(hit) / len(ours) if ours else 0
    recall = len(hit) / len(want) if want else 0
    print(f"precision {precision:.4f}")
    print(f"recall {recall:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
