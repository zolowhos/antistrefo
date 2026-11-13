#!/usr/bin/env python3
# ged_probe.py - print one function's source CFG against our decompiled CFG.
# Module: tool (Python 3).
# Owns: the per-function probe used to diagnose DecBench GED misses.
# Depends: kit binaries, score-tree source_cfgs, antistrefo, rust_joern via decbench.
"""Compare source and decompiled CFGs for one DecBench sample-set function.

  python scripts/decbench/ged_probe.py --project kmod --opt O0 --function index__checkstring

Refuses held-out projects unless --allow-held-out is passed. Never executes binaries.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "scripts/decbench/out"
TREE = OUT / "score-tree"
KIT = OUT / "kit" / "decbench-evalkit-sample-set"
SPLIT = Path(__file__).resolve().parent / "split.json"
DECBENCH_SRC = OUT / "decbench-src"
RUST_JOERN = OUT / "rust-joern" / "python"
MARKER = re.compile(
    r"(?m)^// Function: (?P<name>[A-Za-z_][\w]*) @ 0x(?P<addr>[0-9A-Fa-f]+)\s*$"
)

# Shared helpers from the kit runner.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_kit import decompile, find_exe, force_name  # noqa: E402


def load_held() -> set[str]:
    if not SPLIT.is_file():
        return set()
    lines = SPLIT.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines) and lines[i].lstrip().startswith("#"):
        i += 1
    data = json.loads("\n".join(lines[i:]) + "\n")
    return set(data.get("held_out") or [])


def ensure_path() -> None:
    for p in (str(DECBENCH_SRC), str(RUST_JOERN)):
        if p not in sys.path:
            sys.path.insert(0, p)


def kit_anon(project: str, opt: str, binary: str) -> str | None:
    path = KIT / "functions.json"
    if not path.is_file():
        return None
    priv = json.loads(path.read_text(encoding="utf-8")).get("private") or {}
    for anon, info in priv.items():
        if (
            info.get("project") == project
            and info.get("opt") == opt
            and info.get("binary") == binary
        ):
            return anon
    return None


def kit_addrs(anon: str) -> list[int]:
    path = KIT / "functions.json"
    public = json.loads(path.read_text(encoding="utf-8")).get("public") or {}
    raw = public.get(anon) or []
    out: list[int] = []
    for item in raw:
        if isinstance(item, int):
            out.append(item)
        elif isinstance(item, str):
            out.append(int(item, 16))
    return out


def addr_from_tree(project: str, opt: str, binary: str, function: str) -> int | None:
    dc = TREE / opt / project / "decompiled" / f"antistrefo_{binary}.c"
    if not dc.is_file():
        return None
    for m in MARKER.finditer(dc.read_text(encoding="utf-8", errors="replace")):
        if m.group("name") == function:
            return int(m.group("addr"), 16)
    return None


def load_source_cfg(project: str, opt: str, binary: str, function: str) -> dict:
    path = TREE / opt / project / "source_cfgs" / f"{binary}.json"
    if not path.is_file():
        raise SystemExit(f"missing source CFG {path}")
    blob = json.loads(path.read_text(encoding="utf-8"))
    fns = blob.get("functions") or {}
    if function not in fns:
        raise SystemExit(f"function {function!r} not in {path}")
    return fns[function]


def source_to_nx(cfg: dict):
    import networkx as nx

    g = nx.DiGraph()
    nodes = cfg.get("nodes") or []
    for n in nodes:
        is_entry = n in (cfg.get("entry") or [])
        is_exit = n in (cfg.get("exit") or [])

        class N:
            def __init__(self, i: int, entry: bool, exit_: bool) -> None:
                self.id = i
                self.is_entrypoint = entry
                self.is_exitpoint = exit_

            def __hash__(self) -> int:
                return hash(self.id)

            def __eq__(self, other: object) -> bool:
                return isinstance(other, N) and other.id == self.id

            def __repr__(self) -> str:
                return f"N{self.id}"

        g.add_node(N(int(n), is_entry, is_exit))
    id_to_node = {n.id: n for n in g.nodes()}
    for a, b in cfg.get("edges") or []:
        if int(a) in id_to_node and int(b) in id_to_node:
            g.add_edge(id_to_node[int(a)], id_to_node[int(b)])
    return g


def print_source(cfg: dict) -> None:
    print("=== source CFG ===")
    print(
        f"nodes={len(cfg.get('nodes') or [])} "
        f"edges={len(cfg.get('edges') or [])} "
        f"entry={cfg.get('entry')} exit={cfg.get('exit')}"
    )
    print(f"edges={cfg.get('edges')}")
    labels = cfg.get("labels") or {}
    for k in sorted(labels, key=lambda x: int(x) if str(x).isdigit() else str(x)):
        text = str(labels[k]).replace("\n", " | ")
        print(f"  [{k}] {text[:160]}")


def print_ours(cfg, text: str) -> None:
    print("=== decompiled C ===")
    print(text.rstrip())
    print("=== decompiled CFG ===")
    nodes = list(cfg.nodes())
    ids = {n: i for i, n in enumerate(nodes)}
    edges = [(ids[a], ids[b]) for a, b in cfg.edges()]
    entry = [ids[n] for n in nodes if getattr(n, "is_entrypoint", False)]
    exit_ = [ids[n] for n in nodes if getattr(n, "is_exitpoint", False)]
    print(
        f"nodes={len(nodes)} edges={len(edges)} "
        f"entry={entry} exit={exit_}"
    )
    print(f"edges={edges}")
    for n, i in ids.items():
        stmts = getattr(n, "statements", None) or []
        bits = []
        for s in stmts[:6]:
            bits.append(f"{type(s).__name__}:{str(s)[:50]}")
        print(f"  [{i}] entry={getattr(n,'is_entrypoint',False)} "
              f"exit={getattr(n,'is_exitpoint',False)} {bits}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--project", required=True)
    ap.add_argument("--opt", required=True, choices=("O0", "O2", "O2-noinline"))
    ap.add_argument("--function", required=True)
    ap.add_argument("--binary", default="", help="binary stem; default from manifest/tree")
    ap.add_argument("--allow-held-out", action="store_true")
    ap.add_argument("--antistrefo", default="")
    ap.add_argument("--use-cached", action="store_true",
                    help="use score-tree decompiled C instead of re-decompiling")
    args = ap.parse_args(argv)

    held = load_held()
    if args.project in held and not args.allow_held_out:
        print(
            f"error: {args.project} is held-out; pass --allow-held-out to override",
            file=sys.stderr,
        )
        return 2

    binary = args.binary
    if not binary:
        man = TREE / "sample_set_manifest.json"
        if man.is_file():
            for e in json.loads(man.read_text(encoding="utf-8")).get("functions") or []:
                if (
                    e.get("project") == args.project
                    and e.get("opt") == args.opt
                    and e.get("function") == args.function
                ):
                    binary = e.get("binary") or ""
                    break
        if not binary:
            # Fall back: first source_cfgs file that holds the function.
            sc_dir = TREE / args.opt / args.project / "source_cfgs"
            if sc_dir.is_dir():
                for p in sorted(sc_dir.glob("*.json")):
                    blob = json.loads(p.read_text(encoding="utf-8"))
                    if args.function in (blob.get("functions") or {}):
                        binary = p.stem
                        break
    if not binary:
        print("error: could not resolve --binary", file=sys.stderr)
        return 1

    src = load_source_cfg(args.project, args.opt, binary, args.function)
    print_source(src)

    if args.use_cached:
        dc = TREE / args.opt / args.project / "decompiled" / f"antistrefo_{binary}.c"
        if not dc.is_file():
            print(f"error: missing cached decompile {dc}", file=sys.stderr)
            return 1
        full = dc.read_text(encoding="utf-8", errors="replace")
        m = re.search(
            r"(?ms)^// Function: "
            + re.escape(args.function)
            + r" @.*?(?=^// Function: |\Z)",
            full,
        )
        text = m.group(0) if m else full
    else:
        anon = kit_anon(args.project, args.opt, binary)
        if not anon:
            print(
                f"error: no kit binary for {args.project}/{args.opt}/{binary}",
                file=sys.stderr,
            )
            return 1
        addrs = kit_addrs(anon)
        addr = addr_from_tree(args.project, args.opt, binary, args.function)
        if addr is None:
            if len(addrs) == 1:
                addr = addrs[0]
            else:
                print("error: could not resolve function address", file=sys.stderr)
                return 1
        exe = find_exe(args.antistrefo)
        if not exe:
            print("error: antistrefo not found; build clang-release first", file=sys.stderr)
            return 1
        bin_path = KIT / "binaries" / anon
        if not bin_path.is_file():
            print(f"error: missing kit binary {bin_path}", file=sys.stderr)
            return 1
        raw, err = decompile(exe, bin_path, addr)
        if not raw:
            print(f"error: decompile failed: {err}", file=sys.stderr)
            return 1
        text = force_name(raw, args.function)

    ensure_path()
    from decbench.metrics.ged import _is_isomorphic
    from decbench.utils.cfg import extract_cfgs_from_source

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".c", delete=False, encoding="utf-8", newline="\n"
    ) as f:
        f.write(f"// Function: {args.function} @ 0x0\n")
        f.write(text if text.endswith("\n") else text + "\n")
        tmp = Path(f.name)
    try:
        cfgs = extract_cfgs_from_source(tmp, sanitize_decompiled=True)
    finally:
        tmp.unlink(missing_ok=True)

    ours = cfgs.get(args.function)
    if ours is None:
        print(f"error: Joern did not parse function {args.function!r}", file=sys.stderr)
        print("available:", sorted(cfgs))
        return 1
    print_ours(ours, text)

    src_g = source_to_nx(src)
    iso = _is_isomorphic(src_g, ours)
    print("=== result ===")
    print(
        f"source_nodes={src_g.number_of_nodes()} "
        f"source_edges={src_g.number_of_edges()} "
        f"ours_nodes={ours.number_of_nodes()} "
        f"ours_edges={ours.number_of_edges()} "
        f"isomorphic={iso}"
    )
    return 0 if iso else 1


if __name__ == "__main__":
    sys.exit(main())
