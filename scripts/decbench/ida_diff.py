#!/usr/bin/env python3
# ida_diff.py - rank development-set functions where IDA is GED 0 and we are not.
# Module: tool (Python 3).
# Owns: the IDA-vs-antistrefo GED gap list used to order CFG work.
# Depends: official function_results.json and local score-tree results. No network.
"""Print development-set functions IDA got perfect on GED and we did not.

  python scripts/decbench/ida_diff.py

Small distances (10 or less) are the next wins. Held-out projects are excluded.
IDA rows are not expected output.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPLIT = Path(__file__).resolve().parent / "split.json"
OFFICIAL = ROOT / "scripts/decbench/out/function_results.json"
LOCAL = ROOT / "scripts/decbench/out/score-tree/function_results.json"


def load_held() -> set[str]:
    if not SPLIT.is_file():
        return set()
    lines = SPLIT.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines) and lines[i].lstrip().startswith("#"):
        i += 1
    data = json.loads("\n".join(lines[i:]) + "\n")
    return set(data.get("held_out") or [])


def index_local(path: Path) -> dict[tuple, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    out = {}
    for g in data.get("groups") or []:
        project = g.get("project")
        opt = g.get("opt_level") or g.get("opt")
        for fn in g.get("functions") or []:
            name = fn.get("function") or fn.get("name")
            key = (project, opt, name)
            out[key] = fn
    return out


def ged_of(fn: dict, dec: str) -> float | None:
    for key in ("values", "distances", "scores", "metrics"):
        blob = (fn.get(key) or {}).get(dec) or {}
        if isinstance(blob, dict) and blob.get("ged") is not None:
            return float(blob["ged"])
    return None


def perfect_ged(fn: dict, dec: str) -> bool | None:
    perfs = (fn.get("perfects") or {}).get(dec)
    if isinstance(perfs, dict) and "ged" in perfs:
        return bool(perfs["ged"])
    g = ged_of(fn, dec)
    if g is None:
        return None
    return g == 0.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--official", default="", help="official function_results.json")
    ap.add_argument("--local", default="", help="local score-tree function_results.json")
    ap.add_argument("--limit", type=int, default=40, help="rows to print")
    ap.add_argument(
        "--max-ged",
        type=float,
        default=10.0,
        help="also list our GED <= this when IDA is perfect",
    )
    args = ap.parse_args(argv)

    official_path = Path(args.official) if args.official else OFFICIAL
    local_path = Path(args.local) if args.local else LOCAL
    if not official_path.is_file():
        print(f"error: missing {official_path}", file=sys.stderr)
        return 1
    if not local_path.is_file():
        print(f"error: missing {local_path}", file=sys.stderr)
        return 1

    held = load_held()
    local = index_local(local_path)
    official = json.loads(official_path.read_text(encoding="utf-8"))

    gaps = []
    for g in official.get("groups") or []:
        project = g.get("project")
        if project in held:
            continue
        opt = g.get("opt_level") or g.get("opt")
        arch = g.get("arch")
        if arch and arch != "x86-64":
            continue
        for fn in g.get("functions") or []:
            name = fn.get("function") or fn.get("name")
            if not perfect_ged(fn, "ida"):
                continue
            loc = local.get((project, opt, name))
            our_ged = ged_of(loc, "antistrefo") if loc else None
            our_perfect = perfect_ged(loc, "antistrefo") if loc else None
            if our_perfect:
                continue
            gaps.append(
                {
                    "project": project,
                    "opt": opt,
                    "function": name,
                    "our_ged": our_ged,
                    "present": loc is not None,
                }
            )

    def sort_key(row: dict):
        g = row["our_ged"]
        return (0 if g is not None else 1, g if g is not None else 1e9, row["project"], row["function"])

    gaps.sort(key=sort_key)
    near = [r for r in gaps if r["our_ged"] is not None and r["our_ged"] <= args.max_ged]
    print(f"development gaps where IDA GED=0 and we are not: {len(gaps)}")
    print(f"of those with our GED <= {args.max_ged}: {len(near)}")
    print(f"{'GED':>8}  {'opt':<12}  {'project':<20}  function")
    for r in gaps[: args.limit]:
        g = f"{r['our_ged']:.1f}" if r["our_ged"] is not None else ("miss" if not r["present"] else "?")
        print(f"{g:>8}  {str(r['opt'] or ''):<12}  {r['project']:<20}  {r['function']}")

    out = ROOT / "scripts/decbench/out/ida_diff.json"
    out.write_text(json.dumps({"gaps": gaps, "near": near}, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
