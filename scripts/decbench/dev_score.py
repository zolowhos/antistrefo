#!/usr/bin/env python3
# dev_score.py - fast DecBench GED perfect count on the development split.
# Module: tool (Python 3).
# Owns: per-function isomorphism results and the baseline compare gate.
# Depends: kit binaries, score-tree source_cfgs, antistrefo, rust_joern via decbench.
"""Score development-set functions for CFG isomorphism (GED perfect).

  python scripts/decbench/dev_score.py
  python scripts/decbench/dev_score.py --save-baseline
  python scripts/decbench/dev_score.py --baseline scripts/decbench/out/dev_baseline.json

Held-out projects are excluded. Exit code 1 when --baseline shows any lost perfect.
Never executes kit binaries.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "scripts/decbench/out"
TREE = OUT / "score-tree"
KIT = OUT / "kit" / "decbench-evalkit-sample-set"
SPLIT = Path(__file__).resolve().parent / "split.json"
SCORES = OUT / "dev_scores.json"
BASELINE = OUT / "dev_baseline.json"
DECBENCH_SRC = OUT / "decbench-src"
RUST_JOERN = OUT / "rust-joern" / "python"
GOTO_RE = re.compile(r"\bgoto\b")
RETURN_RE = re.compile(r"\breturn\b")
TRACE_RE = re.compile(r"dx_goto\s+(\w+)")

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ged_probe import (  # noqa: E402
    addr_from_tree,
    ensure_path,
    kit_addrs,
    kit_anon,
    load_held,
    load_source_cfg,
    source_to_nx,
)
from run_kit import decompile, find_exe, force_name  # noqa: E402


def manifest_rows() -> list[dict]:
    path = TREE / "sample_set_manifest.json"
    if not path.is_file():
        raise SystemExit(f"missing {path}")
    return list(json.loads(path.read_text(encoding="utf-8")).get("functions") or [])


def cached_body(project: str, opt: str, binary: str, function: str) -> str | None:
    dc = TREE / opt / project / "decompiled" / f"antistrefo_{binary}.c"
    if not dc.is_file():
        return None
    full = dc.read_text(encoding="utf-8", errors="replace")
    m = re.search(
        r"(?ms)^// Function: "
        + re.escape(function)
        + r" @.*?(?=^// Function: |\Z)",
        full,
    )
    return m.group(0) if m else None


def parse_cfg(function: str, text: str):
    ensure_path()
    from decbench.utils.cfg import extract_cfgs_from_source

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".c", delete=False, encoding="utf-8", newline="\n"
    ) as f:
        f.write(f"// Function: {function} @ 0x0\n")
        f.write(text if text.endswith("\n") else text + "\n")
        tmp = Path(f.name)
    try:
        cfgs = extract_cfgs_from_source(tmp, sanitize_decompiled=True)
    finally:
        tmp.unlink(missing_ok=True)
    return cfgs.get(function)


def score_one(
    row: dict,
    exe: Path | None,
    use_cached: bool,
    env: dict[str, str],
) -> dict:
    project = row["project"]
    opt = row["opt"]
    binary = row["binary"]
    function = row["function"]
    out: dict = {
        "project": project,
        "opt": opt,
        "binary": binary,
        "function": function,
        "perfect": False,
        "error": None,
        "goto_count": 0,
        "return_count": 0,
        "our_nodes": None,
        "our_edges": None,
        "src_nodes": None,
        "src_edges": None,
        "goto_reasons": {},
    }
    try:
        src = load_source_cfg(project, opt, binary, function)
    except SystemExit as e:
        out["error"] = str(e)
        return out
    out["src_nodes"] = len(src.get("nodes") or [])
    out["src_edges"] = len(src.get("edges") or [])

    text = None
    stderr = ""
    if use_cached:
        text = cached_body(project, opt, binary, function)
        if text is None:
            out["error"] = "no cached body"
            return out
    else:
        if exe is None:
            out["error"] = "no antistrefo"
            return out
        anon = kit_anon(project, opt, binary)
        if not anon:
            out["error"] = "no kit binary"
            return out
        addr = addr_from_tree(project, opt, binary, function)
        if addr is None:
            addrs = kit_addrs(anon)
            if len(addrs) != 1:
                out["error"] = "no address"
                return out
            addr = addrs[0]
        bin_path = KIT / "binaries" / anon
        if not bin_path.is_file():
            out["error"] = f"missing {anon}"
            return out
        # Capture stderr for goto-reason traces when RE_DCX_TRACE=1.
        import subprocess

        proc = subprocess.run(
            [str(exe), "decompile", str(bin_path), f"0x{addr:x}", "--engine", "new"],
            capture_output=True,
            text=True,
            timeout=120,
            env=env,
        )
        stderr = proc.stderr or ""
        raw_out = (proc.stdout or "").strip()
        if not raw_out:
            out["error"] = (stderr.strip() or f"exit {proc.returncode}")[:200]
            return out
        try:
            blob = json.loads(raw_out)
        except json.JSONDecodeError as e:
            out["error"] = f"json: {e}"
            return out
        raw = blob.get("source") if isinstance(blob, dict) else None
        if raw is None and isinstance(blob, dict):
            raw = blob.get("text")
        if not isinstance(raw, str) or not raw.strip():
            out["error"] = "empty source"
            return out
        text = force_name(raw, function)

    out["goto_count"] = len(GOTO_RE.findall(text))
    out["return_count"] = len(RETURN_RE.findall(text))
    reasons: dict[str, int] = {}
    for m in TRACE_RE.finditer(stderr):
        reasons[m.group(1)] = reasons.get(m.group(1), 0) + 1
    out["goto_reasons"] = reasons

    cfg = parse_cfg(function, text)
    if cfg is None:
        out["error"] = "parse failed"
        return out
    out["our_nodes"] = cfg.number_of_nodes()
    out["our_edges"] = cfg.number_of_edges()

    ensure_path()
    from decbench.metrics.ged import _is_isomorphic

    out["perfect"] = bool(_is_isomorphic(source_to_nx(src), cfg))
    return out


def compare(current: list[dict], baseline: list[dict]) -> tuple[list[str], list[str]]:
    base = {
        (r["project"], r["opt"], r["function"]): r.get("perfect") for r in baseline
    }
    gained: list[str] = []
    lost: list[str] = []
    for r in current:
        key = (r["project"], r["opt"], r["function"])
        was = base.get(key)
        now = r.get("perfect")
        label = f"{r['opt']}/{r['project']}/{r['function']}"
        if now and not was:
            gained.append(label)
        if was and not now:
            lost.append(label)
    return gained, lost


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--antistrefo", default="")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    ap.add_argument("--use-cached", action="store_true",
                    help="score score-tree decompiled C instead of re-decompiling")
    ap.add_argument("--save-baseline", action="store_true")
    ap.add_argument("--baseline", default="", help="compare against this baseline file")
    ap.add_argument("--out", default="", help="write scores here (default out/dev_scores.json)")
    ap.add_argument("--include-held-out", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args(argv)

    held = load_held()
    rows = []
    for e in manifest_rows():
        # Sample-set includes ARM; keep only rows whose function is in a source CFG.
        sc = TREE / e["opt"] / e["project"] / "source_cfgs" / f"{e['binary']}.json"
        if not sc.is_file():
            continue
        if e["project"] in held and not args.include_held_out:
            continue
        fns = (json.loads(sc.read_text(encoding="utf-8")).get("functions") or {})
        if e["function"] not in fns:
            continue
        rows.append(e)
    if args.limit:
        rows = rows[: args.limit]

    exe = None if args.use_cached else find_exe(args.antistrefo)
    if not args.use_cached and exe is None:
        print("error: antistrefo not found; build clang-release or pass --use-cached",
              file=sys.stderr)
        return 1

    env = os.environ.copy()
    env["RE_DCX_TRACE"] = "1"
    env["RE_LOG"] = "info"
    t0 = time.time()
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = [pool.submit(score_one, row, exe, args.use_cached, env) for row in rows]
        for fut in as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: (r["opt"], r["project"], r["function"]))
    elapsed = time.time() - t0

    perfect = sum(1 for r in results if r.get("perfect"))
    errors = sum(1 for r in results if r.get("error"))
    goto_hist: dict[str, int] = {}
    for r in results:
        for k, v in (r.get("goto_reasons") or {}).items():
            goto_hist[k] = goto_hist.get(k, 0) + v

    payload = {
        "schema": "antistrefo/dev-score/1",
        "perfect": perfect,
        "total": len(results),
        "errors": errors,
        "elapsed_s": round(elapsed, 3),
        "use_cached": bool(args.use_cached),
        "goto_reasons": goto_hist,
        "functions": results,
    }
    out_path = Path(args.out) if args.out else SCORES
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"perfect {perfect}/{len(results)} "
        f"(errors={errors}) in {elapsed:.1f}s -> {out_path}"
    )
    if goto_hist:
        print("goto reasons:", dict(sorted(goto_hist.items(), key=lambda kv: -kv[1])))

    if args.save_baseline:
        BASELINE.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"saved baseline {BASELINE}")

    rc = 0
    baseline_path = Path(args.baseline) if args.baseline else None
    if baseline_path and baseline_path.is_file():
        base = json.loads(baseline_path.read_text(encoding="utf-8"))
        gained, lost = compare(results, base.get("functions") or [])
        print(f"vs baseline: gained={len(gained)} lost={len(lost)}")
        for label in gained[:20]:
            print(f"  + {label}")
        for label in lost[:20]:
            print(f"  - {label}")
        if lost:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
