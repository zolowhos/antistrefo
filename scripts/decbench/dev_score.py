#!/usr/bin/env python3
# dev_score.py - score every selected benign target with the pinned evaluator.
# Module: tool (Python 3).
# Owns: per-function metrics, explicit denominators, and paired comparisons.
# Depends: materialize_tree.py and the pinned scorer; never invokes antistrefo.
from __future__ import annotations

import argparse
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from harness import OUT, TREE, label, read_json, sha256, target_key, write_json
from scorer import METRICS, score_target, toolchain, tree_targets

SCORES = OUT / "dev_scores.json"
BASELINE = OUT / "dev_baseline.json"


def metrics_summary(rows: list[dict], metrics: tuple[str, ...]) -> dict:
    def metric(row: dict, key: str) -> dict:
        return row["metrics"].get(key, {})

    return {
        "selected": len(rows),
        "engine_bodies": sum(r["status"] == "ok" for r in rows),
        "mapped": sum(r["function"] is not None for r in rows),
        "scorable_union": sum(any(metric(r, m).get("value") is not None for m in metrics)
                              for r in rows),
        "union_perfect": sum(any(metric(r, m).get("perfect") for m in metrics) for r in rows),
        "compilable": sum(bool(metric(r, "byte_match").get("compilable")) for r in rows),
        "compile_attempts": sum(metric(r, "byte_match").get("compilable") is not None for r in rows),
        "metrics": {
            m: {
                "scored": sum(metric(r, m).get("value") is not None for r in rows),
                "perfect": sum(bool(metric(r, m).get("perfect")) for r in rows),
            }
            for m in metrics
        },
    }


def compare(current: dict, baseline: dict) -> dict:
    for field in ("split", "dataset_revision", "kit_sha256", "manifest_sha256", "metrics", "tools"):
        if current[field] != baseline.get(field):
            raise ValueError(f"baseline differs in {field}")
    cur = {target_key(r): r for r in current["functions"]}
    base = {target_key(r): r for r in baseline["functions"]}
    if len(base) != len(baseline["functions"]) or cur.keys() != base.keys():
        raise ValueError("baseline target set differs; compare identical binary/VA targets")

    def perfect(row: dict, metric: str) -> bool:
        if metric == "union":
            return any(v.get("perfect") for v in row["metrics"].values())
        return bool(row["metrics"].get(metric, {}).get("perfect"))

    delta = {m: {"gained": [], "lost": []} for m in (*current["metrics"], "union")}
    for key, row in cur.items():
        old = base[key]
        for field in ("function", "reference_binary_sha256", "reference_cfg_sha256"):
            if old.get(field) != row.get(field):
                raise ValueError(f"baseline differs in {field} at {label(row)}")
        for m, changes in delta.items():
            before, after = perfect(old, m), perfect(row, m)
            if before != after:
                changes["gained" if after else "lost"].append(label(row))
    return delta


def score(args: argparse.Namespace) -> dict:
    data, rows = tree_targets(args.tree, args.allow_held_out)
    tools = toolchain()
    metrics = tuple(m for m in METRICS if m in (args.metric or ["ged"]))
    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        scored = list(pool.map(lambda row: score_target(args.tree, row, metrics), rows))
    payload = {
        "schema": "antistrefo/decbench-score/2",
        **{k: data[k] for k in ("split", "dataset_revision", "kit_sha256", "manifest_sha256",
                               "antistrefo_sha256", "antistrefo_build_compiler")},
        "targets_sha256": sha256(args.tree / "targets.json"),
        "tools": tools, "metrics": list(metrics),
        "summary": metrics_summary(scored, metrics),
        "elapsed_s": round(time.monotonic() - start, 3), "functions": scored,
    }
    return payload


def main() -> None:
    ap = argparse.ArgumentParser(description="Score selected benign DecBench binary/VA targets.")
    ap.add_argument("--tree", type=Path, default=TREE)
    ap.add_argument("--out", type=Path, help="score JSON, defaults to out/dev_scores.json")
    ap.add_argument("--metric", choices=METRICS, action="append", help="repeat; default ged")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--baseline", type=Path, help="compare identical targets; exit 1 if any loss")
    ap.add_argument("--save-baseline", action="store_true", help="also save out/dev_baseline.json")
    ap.add_argument("--allow-held-out", action="store_true")
    args = ap.parse_args()
    if args.jobs < 1:
        ap.error("jobs must be positive")
    if args.allow_held_out and (args.out is None or args.out.resolve() == SCORES.resolve()
                                or args.save_baseline):
        ap.error("held-out needs a separate explicit --out and cannot save the dev baseline")
    args.out = args.out or SCORES
    try:
        payload = score(args)
        if args.baseline:
            payload["paired"] = compare(payload, read_json(args.baseline))
        write_json(args.out, payload)
        if args.save_baseline:
            write_json(BASELINE, payload)
    except (OSError, ValueError, ImportError, KeyError) as e:
        ap.exit(1, f"error: {e}\n")
    print(f"{payload['summary']} -> {args.out}")
    delta = payload.get("paired", {})
    if delta:
        print({m: {k: len(v) for k, v in d.items()} for m, d in delta.items()})
    raise SystemExit(any(changes["lost"] for changes in delta.values()))


if __name__ == "__main__":
    main()
