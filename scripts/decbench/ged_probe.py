#!/usr/bin/env python3
# ged_probe.py - inspect one mapped benign development target and its CFGs.
# Module: tool (Python 3).
# Owns: unambiguous single-function selection and diagnostic output.
# Depends: the pinned scorer and score tree. Never invokes the engine or binaries.
from __future__ import annotations

import argparse
from pathlib import Path

from harness import TREE, label, load_held, parse_addr
from scorer import cfgs_for_target, ged_metric, reference_cfg, target_path, toolchain, tree_targets


def choose(rows: list[dict], args: argparse.Namespace) -> dict:
    va = parse_addr(args.va)
    if args.va and va is None:
        raise ValueError(f"invalid VA: {args.va}")
    if not (args.function or args.va):
        raise ValueError("specify --function or --va")
    matches = [
        r for r in rows if r["project"] == args.project and r["opt"] == args.opt
        and (not args.function or r["function"] == args.function)
        and (not args.binary or r["binary"] == args.binary)
        and (va is None or parse_addr(r["va"]) == va)
    ]
    if len(matches) != 1:
        choices = ", ".join(label(r) for r in matches)
        raise ValueError(f"expected exactly one target; got {len(matches)}"
                         + (f": {choices}; specify --binary and --va" if matches else ""))
    return matches[0]


def print_graph(title: str, graph) -> None:
    ids = {n: i for i, n in enumerate(graph.nodes())}
    print(f"=== {title}: {graph.number_of_nodes()} nodes, {graph.number_of_edges()} edges ===")
    print("edges:", [(ids[a], ids[b]) for a, b in graph.edges()])
    for node, i in ids.items():
        entry = getattr(node, "is_entrypoint", False)
        exit_ = getattr(node, "is_exitpoint", False)
        if entry or exit_:
            print(f"  [{i}] entry={entry} exit={exit_}")


def probe(tree: Path, row: dict) -> int:
    from decbench.models.decompilation import FunctionDecompilation

    print(f"=== {label(row)} {row['function'] or ''} ===")
    if not row.get("body"):
        raise ValueError(row.get("mapping_error") or row.get("artifact_error") or row.get("error")
                         or f"no body (status={row['status']})")
    path = target_path(tree, row)
    source, ours = cfgs_for_target(tree, row, path)
    print_graph("published source CFG", source)
    for key, text in reference_cfg(tree, row).get("labels", {}).items():
        print(f"  [{key}] {str(text).replace(chr(10), ' | ')[:160]}")
    text = path.read_text(encoding="utf-8")
    print("=== decompiled C ===")
    print(text.rstrip())
    if ours is None:
        raise ValueError("pinned Joern did not return this function")
    print_graph("decompiled CFG", ours)
    func = FunctionDecompilation(name=row["function"], address=parse_addr(row["va"]),
                                 decompiled_code=text)
    metric = ged_metric(func, source, ours)
    print(f"GED={metric['value']} perfect={metric['perfect']} error={metric['error']}")
    return 0 if metric["perfect"] else 1


def main() -> None:
    ap = argparse.ArgumentParser(description="Probe one scored DecBench function and its CFGs.")
    ap.add_argument("--tree", type=Path, default=TREE)
    ap.add_argument("--project", required=True)
    ap.add_argument("--opt", required=True, choices=("O0", "O2", "O2-noinline"))
    ap.add_argument("--binary")
    ap.add_argument("--function")
    ap.add_argument("--va", help="exact hexadecimal entry address")
    ap.add_argument("--allow-held-out", action="store_true")
    args = ap.parse_args()
    if args.project in load_held() and not args.allow_held_out:
        ap.error("held-out projects require --allow-held-out")
    try:
        _, rows = tree_targets(args.tree, args.allow_held_out)
        row = choose(rows, args)
        toolchain()
        rc = probe(args.tree, row)
    except (OSError, ValueError, ImportError, KeyError, RuntimeError) as e:
        ap.exit(1, f"error: {e}\n")
    raise SystemExit(rc)


if __name__ == "__main__":
    main()
