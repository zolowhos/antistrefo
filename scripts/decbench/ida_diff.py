#!/usr/bin/env python3
# ida_diff.py - rank pinned official IDA GED perfects against the selected local run.
# Module: tool (Python 3).
# Owns: development-only differences, joined by binary, official name, and resolved VA.
# Depends: pinned official scores and dev_score.py JSON. Does not read bodies.
from __future__ import annotations

import argparse
from pathlib import Path

from dev_score import SCORES
from harness import (
    BENIGN, CACHE, DATASET, KIT_SHA, MANIFEST_SHA, OUT, SCORES_SHA,
    binary_key, download, label, load_held, read_json, target_key, verify, write_json,
)

SCORES_REL = "configs/sample-set/function_results.json"


def official_index(payload: dict) -> dict[tuple, dict]:
    held, index = load_held(), {}
    for group in payload["groups"]:
        project = group["project"]
        if project not in BENIGN or project in held or group["arch"] != "x86-64":
            continue
        prefix = (project, group["opt_level"], group["binary"])
        for fn in group["functions"]:
            key = (*prefix, fn["function"])
            if key in index:
                raise ValueError(f"duplicate official function identity: {key}")
            index[key] = fn
    return index


def perfect_ged(fn: dict) -> bool:
    perfect = fn.get("perfects", {}).get("ida", {}).get("ged")
    if perfect is not None:
        return perfect is True
    return fn.get("values", {}).get("ida", {}).get("ged") == 0


def local_gaps(rows: list[dict], official: dict) -> tuple[list[dict], list[str]]:
    held, seen, gaps, unmatched = load_held(), set(), [], []
    for row in rows:
        if row["project"] not in BENIGN or row["project"] in held:
            raise ValueError("non-development target in local scores")
        key = target_key(row)
        if key in seen:
            raise ValueError(f"duplicate local target: {key}")
        seen.add(key)
        other = official.get((*binary_key(row), row["function"]))
        if other is None:
            unmatched.append(label(row))
            continue
        ged = row["metrics"].get("ged", {})
        if perfect_ged(other) and not ged.get("perfect"):
            gaps.append({k: row[k] for k in ("project", "opt", "binary", "function", "va", "status")}
                        | {"our_ged": ged.get("value"), "error": ged.get("error") or row.get("error")})
    gaps.sort(key=lambda r: (r["our_ged"] is None, r["our_ged"] or 0, target_key(r)))
    return gaps, unmatched


def main() -> None:
    ap = argparse.ArgumentParser(description="Rank development IDA GED perfects missed locally.")
    ap.add_argument("--official", type=Path, help="local copy of the exact official scores")
    ap.add_argument("--local", type=Path, default=SCORES)
    ap.add_argument("--cache", type=Path, default=CACHE)
    ap.add_argument("--out", type=Path, default=OUT / "ida_diff.json")
    ap.add_argument("--limit", type=int, default=40, help="rows printed (JSON always includes all)")
    ap.add_argument("--max-ged", type=float, default=10.0, help="threshold for near misses")
    args = ap.parse_args()
    try:
        local = read_json(args.local)
        if (local.get("schema"), local.get("split"), local.get("dataset_revision"),
            local.get("kit_sha256"), local.get("manifest_sha256")) != (
            "antistrefo/decbench-score/2", "development", DATASET, KIT_SHA, MANIFEST_SHA,
        ) or "ged" not in local.get("metrics", []):
            raise ValueError("expected pinned development GED scores from dev_score.py")
        path = verify(args.official, SCORES_SHA) if args.official else download(
            SCORES_REL, args.cache, SCORES_SHA,
        )
        official = official_index(read_json(path))
        gaps, unmatched = local_gaps(local["functions"], official)
        near = [r for r in gaps if r["our_ged"] is not None and r["our_ged"] <= args.max_ged]
        write_json(args.out, {"official_sha256": SCORES_SHA, "selected": len(local["functions"]),
                              "gaps": gaps, "near": near, "unmatched": unmatched})
    except (OSError, ValueError, KeyError) as e:
        ap.exit(1, f"error: {e}\n")
    print(f"{len(gaps)} gaps ({len(near)} near), {len(unmatched)} unmatched -> {args.out}")
    for row in gaps[:args.limit]:
        value = row["our_ged"]
        print(f"{value if value is not None else 'miss'}  {label(row)}  {row['function']}")


if __name__ == "__main__":
    main()
