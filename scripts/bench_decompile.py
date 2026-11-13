#!/usr/bin/env python3
# bench_decompile.py - wall time and body quality for the old and new decompilers.
# Module: tool (Python 3).
# Owns: one table of both engines on the corpus and the fixtures. A missing file is skipped.
# Depends: a built antistrefo. Does not install a compiler. A name with no body is not a win.
"""Time decompile --engine old and --engine new, and count what the text contains.

  python scripts/bench_decompile.py
  python scripts/bench_decompile.py --antistrefo build/clang-release/bin/antistrefo.exe

The old engine prints one function. The new engine prints one symbol name and no
function body. Goto and call counts are left blank when there is no body, because
a missing body is not a perfect control-flow score.
"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ENGINES = ("old", "new")

SAMPLES = [
    "scripts/corpus/out/cpp/tiny_c_gcc_O0_plain_unstripped.exe",
    "scripts/corpus/out/cpp/tiny_c_gcc_O2_plain_unstripped.exe",
    "scripts/corpus/out/cpp/tiny_cpp_g++_O0_plain_unstripped.exe",
    "scripts/corpus/out/cpp/tiny_cpp_g++_O2_rtti_exc_unstripped.exe",
    "tests/fixtures/elf_syms.bin",
    "tests/fixtures/eh_fh3.bin",
    "tests/fixtures/packed_pe.bin",
]


def find_exe(given: str) -> str | None:
    if given and os.path.isfile(given):
        return given
    for rel in (
        "build/clang-release/bin/antistrefo.exe",
        "build/clang-release/bin/antistrefo",
        "build/gcc-debug/bin/antistrefo.exe",
        "build/gcc-debug/bin/antistrefo",
    ):
        path = os.path.join(ROOT, rel)
        if os.path.isfile(path):
            return path
    return None


def text_of(blob: dict) -> str:
    raw = blob.get("source")
    if raw is None:
        raw = blob.get("text")
    return raw if isinstance(raw, str) else ""


def is_body(text: str) -> bool:
    return "{" in text or "return" in text or "goto" in text or "\nif " in text


def calls_of(text: str) -> int:
    n = 0
    for line in text.splitlines():
        stripped = line.strip()
        if "(" in stripped and not stripped.startswith("//"):
            n += 1
    return n


def once(exe: str, binary: str, engine: str) -> tuple[float, dict | None, str]:
    start = time.perf_counter()
    proc = subprocess.run(
        [exe, "decompile", binary, "--engine", engine],
        capture_output=True,
        text=True,
    )
    elapsed = (time.perf_counter() - start) * 1000.0
    out = proc.stdout.strip()
    if not out:
        err = (proc.stderr or "no stdout").strip().splitlines()
        return elapsed, None, err[0] if err else "no stdout"
    try:
        return elapsed, json.loads(out), ""
    except json.JSONDecodeError:
        return elapsed, None, "stdout was not one JSON object"


def measure(exe: str, binary: str, engine: str, repeats: int) -> dict:
    times: list[float] = []
    blob: dict | None = None
    err = ""
    for _ in range(repeats):
        elapsed, parsed, note = once(exe, binary, engine)
        times.append(elapsed)
        blob = parsed
        err = note
    row = {
        "ok": False,
        "ms": statistics.median(times),
        "body": False,
        "lines": 0,
        "gotos": None,
        "calls": None,
        "note": err,
    }
    if not blob or blob.get("error"):
        if blob and isinstance(blob.get("error"), dict):
            row["note"] = str(blob["error"].get("message") or blob["error"])
        return row
    text = text_of(blob)
    row["ok"] = blob.get("ok") is True or proc_ok(blob)
    row["lines"] = len(text.splitlines()) if text else 0
    row["body"] = is_body(text)
    if row["body"]:
        row["gotos"] = text.count("goto")
        row["calls"] = calls_of(text)
    elif text:
        row["note"] = "name only"
    return row


def proc_ok(blob: dict) -> bool:
    return blob.get("ok") is True


def cell(value: object, width: int) -> str:
    text = "-" if value is None else str(value)
    return text.ljust(width)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--antistrefo", default="")
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    exe = find_exe(args.antistrefo)
    if not exe:
        print("skip missing antistrefo")
        return 1
    if args.repeats < 1:
        print("repeats must be at least 1")
        return 1
    print(f"antistrefo {exe}")
    print(f"repeats {args.repeats}  time is the median wall time of the process")
    header = (
        f"{'file':<42} {'engine':<6} {'ok':<4} {'ms':>8} {'body':<5} "
        f"{'lines':>5} {'gotos':>5} {'calls':>5}"
    )
    print(header)
    print("-" * len(header))
    totals = {name: {"ok": 0, "n": 0, "ms": [], "bodies": 0, "gotos": []} for name in ENGINES}
    for rel in SAMPLES:
        path = os.path.join(ROOT, rel.replace("/", os.sep))
        name = os.path.basename(rel)
        if not os.path.isfile(path):
            print(f"{name:<42} skip missing file")
            continue
        for engine in ENGINES:
            row = measure(exe, path, engine, args.repeats)
            totals[engine]["n"] += 1
            totals[engine]["ms"].append(row["ms"])
            if row["ok"]:
                totals[engine]["ok"] += 1
            if row["body"]:
                totals[engine]["bodies"] += 1
                totals[engine]["gotos"].append(row["gotos"])
            print(
                f"{name:<42} {engine:<6} {cell('yes' if row['ok'] else 'no', 4)} "
                f"{row['ms']:8.1f} {cell('yes' if row['body'] else 'no', 5)} "
                f"{row['lines']:5d} {cell(row['gotos'], 5)} {cell(row['calls'], 5)}"
            )
    print()
    for engine in ENGINES:
        bucket = totals[engine]
        med = statistics.median(bucket["ms"]) if bucket["ms"] else 0.0
        gotos = statistics.mean(bucket["gotos"]) if bucket["gotos"] else None
        goto_text = f"{gotos:.1f}" if gotos is not None else "-"
        print(
            f"{engine}: accepted {bucket['ok']}/{bucket['n']}, "
            f"median {med:.1f} ms, bodies {bucket['bodies']}, "
            f"mean gotos in a body {goto_text}"
        )
    print("A row with body=no produced no function text. Its goto count is not a quality score.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
