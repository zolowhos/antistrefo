#!/usr/bin/env python3
# run_kit.py - decompile only selected benign stripped DecBench targets.
# Module: tool (Python 3).
# Owns: exact-address validation and one run record/artifact per binary and VA.
# Depends: the pinned kit archive and antistrefo; no scoring-side files.
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from definitions import rename_definition
from harness import (
    DATASET, KIT_PREFIX, KIT_SHA, KIT_ZIP, ROOT, RUN, fresh_dir, parse_addr,
    selected_targets, sha256, verify, write_json,
)

TRACE = re.compile(r"dx_goto\s+(\w+)")


def find_exe(given: str | None) -> Path:
    if given:
        path = Path(given).resolve()
        if not path.is_file():
            raise ValueError(f"executable not found: {path}")
        return path
    for name in ("antistrefo", "antistrefo.exe"):
        path = ROOT / "build" / "clang-release" / "bin" / name
        if path.is_file():
            return path
    raise ValueError("build clang-release or pass --antistrefo")


def build_compiler(exe: Path) -> dict | None:
    for record in exe.parent.parent.glob("CMakeFiles/*/CMakeCCompiler.cmake"):
        found = dict(re.findall(r'set\(CMAKE_C_COMPILER(?:_(ID|VERSION))? "([^"]+)"\)',
                                record.read_text(encoding="utf-8")))
        if {"", "ID", "VERSION"} <= found.keys():
            return {"path": found[""], "id": found["ID"], "version": found["VERSION"]}
    return None


def response_source(proc: subprocess.CompletedProcess, va: int) -> str:
    if proc.returncode:
        raise ValueError(f"exit {proc.returncode}: {proc.stderr.strip()[:300]}")
    response = json.loads(proc.stdout)
    if not isinstance(response, dict) or response.get("ok") is not True:
        raise ValueError("response lacks ok=true")
    if parse_addr(response.get("va")) != va:
        raise ValueError(f"wrong response VA: {response.get('va')!r}, requested {hex(va)}")
    source = response.get("source", response.get("text"))
    if not isinstance(source, str):
        raise ValueError("missing source")
    return rename_definition(source, f"sub_{va:x}")


def run_target(exe: Path, binary: Path, row: dict, out: Path, timeout: int) -> None:
    env = dict(os.environ, RE_LOG="info", RE_DCX_TRACE="1")
    try:
        proc = subprocess.run(
            [str(exe), "decompile", binary.name, row["va"], "--engine", "new"],
            cwd=binary.parent, capture_output=True, encoding="utf-8", errors="replace",
            timeout=timeout, env=env,
        )
        text = response_source(proc, int(row["va"], 16))
        rel = Path("bodies") / row["anon"] / (row["va"] + ".c")
        artifact = out / rel
        artifact.parent.mkdir(parents=True, exist_ok=True)
        artifact.write_text(text, encoding="utf-8", newline="\n")
        row.update(status="ok", body=rel.as_posix(), body_sha256=sha256(artifact),
                   goto_reasons=dict(Counter(TRACE.findall(proc.stderr))))
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        row.update(status="miss", error=str(e)[:400])


def extract_binary(kit: Path, row: dict, directory: Path) -> Path:
    path = directory / row["anon"]
    with zipfile.ZipFile(kit) as zf, zf.open(KIT_PREFIX + "binaries/" + path.name) as src:
        with path.open("wb") as dst:
            shutil.copyfileobj(src, dst)
    verify(path, row["sha256_stripped"])
    with path.open("rb") as f:
        header = f.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or header[18:20] != b"\x3e\x00":
        raise ValueError(f"{path.name}: expected a little-endian x86-64 ELF")
    return path


def run_binary(kit: Path, exe: Path, rows: list[dict], out: Path, timeout: int) -> list[dict]:
    # One verified stripped input per binary, separate invocation at each selected VA.
    with tempfile.TemporaryDirectory(prefix="decbench-engine-") as work:
        try:
            binary = extract_binary(kit, rows[0], Path(work))
        except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
            for row in rows:
                row.update(status="miss", error=str(e)[:400])
            return rows
        for row in rows:
            run_target(exe, binary, row, out, timeout)
    return rows


def inputs(args: argparse.Namespace) -> tuple[Path, Path, list[dict]]:
    exe = find_exe(args.antistrefo)
    kit = verify(args.zip, KIT_SHA)
    with zipfile.ZipFile(kit) as zf:
        metadata = json.loads(zf.read(KIT_PREFIX + "functions.json"))
    return exe, kit, selected_targets(metadata, args.split, args.limit)


def checkpoint(manifest: Path, payload: dict) -> None:
    counts = Counter(r.get("status", r["selection"]) for r in payload["functions"])
    payload["counts"] = dict(sorted(counts.items()))
    write_json(manifest, payload)


def run(args: argparse.Namespace) -> dict:
    exe, kit, rows = inputs(args)
    out = args.out.resolve()
    fresh_dir(out)
    by_binary: dict[str, list[dict]] = {}
    for row in rows:
        if row["selection"] == "selected":
            row["status"] = "pending"
            by_binary.setdefault(row["anon"], []).append(row)
    payload = {
        "schema": "antistrefo/decbench-run/2", "dataset_revision": DATASET, "kit_sha256": KIT_SHA,
        "split": args.split, "limit": args.limit, "engine": "new",
        "antistrefo_sha256": sha256(exe), "antistrefo_build_compiler": build_compiler(exe),
        "functions": rows,
    }
    manifest = out / "run.json"
    checkpoint(manifest, payload)

    def run_one(group: list[dict]) -> list[dict]:
        return run_binary(kit, exe, [dict(r) for r in group], out, args.timeout)

    done: dict[tuple[str, str], dict] = {}
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for group in pool.map(run_one, by_binary.values()):
            done.update({(r["anon"], r["va"]): r for r in group})
            payload["functions"] = [done.get((r["anon"], r["va"]), r) for r in rows]
            checkpoint(manifest, payload)
    return payload


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__ or "Run pinned benign DecBench kit targets.")
    ap.add_argument("--zip", type=Path, default=KIT_ZIP, help="pinned kit archive (not unpacked)")
    ap.add_argument("--antistrefo", help="engine executable; default from build/clang-release")
    ap.add_argument("--out", type=Path, help="fresh output directory, defaults to out/run")
    ap.add_argument("--split", choices=("development", "held-out"), default="development")
    ap.add_argument("--limit", type=int, default=0, help="cap selected VA count (0 = all)")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=120, help="seconds per decompile")
    args = ap.parse_args()
    if args.limit < 0 or args.jobs < 1 or args.timeout < 1:
        ap.error("limit must be nonnegative and jobs/timeout positive")
    if args.split == "held-out" and (args.out is None or args.out.resolve() == RUN.resolve()):
        ap.error("held-out requires a separate explicit --out")
    args.out = args.out or RUN
    try:
        payload = run(args)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        ap.exit(1, f"error: {e}\n")
    print(f"{payload['counts']} -> {args.out / 'run.json'}")


if __name__ == "__main__":
    main()
