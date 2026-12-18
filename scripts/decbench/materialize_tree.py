#!/usr/bin/env python3
# materialize_tree.py - join stripped engine results to scoring-only DWARF and CFGs.
# Module: tool (Python 3).
# Owns: the canonical binary/VA-to-function map and a selected evaluator tree.
# Depends: pinned official manifest, pyelftools, and one saved engine run.
from __future__ import annotations

import argparse
import json
import shutil
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from definitions import rename_definition
from harness import (
    ANON, BENIGN, CACHE, DATASET, KIT_SHA, MANIFEST_SHA, RUN, TREE, binary_key, download,
    fresh_dir, load_held, parse_addr, read_json, sha256, target_key, verify, write_json,
)

MANIFEST_REL = "configs/sample-set/manifest.json"


def die_name(die, seen: set[int] | None = None) -> str | None:
    seen = set() if seen is None else seen
    if die.offset in seen:
        return None
    seen.add(die.offset)
    if name := die.attributes.get("DW_AT_name"):
        return name.value.decode("utf-8", errors="replace")
    for attr in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if attr in die.attributes:
            origin = die.get_DIE_from_attribute(attr)
            if origin is not None and (name := die_name(origin, seen)):
                return name
    return None


def dwarf_addresses(path: Path, names: set[str], vas: set[int]) -> dict[str, set[int]]:
    from elftools.elf.elffile import ELFFile

    addresses: dict[str, set[int]] = {}
    with path.open("rb") as f:
        elf = ELFFile(f)
        if not elf.has_dwarf_info(strict=True):
            raise ValueError(f"{path}: no DWARF")
        for cu in elf.get_dwarf_info(follow_links=False).iter_CUs():
            for die in cu.iter_DIEs():
                if die.tag != "DW_TAG_subprogram":
                    continue
                entry = die.attributes.get("DW_AT_entry_pc") or die.attributes.get("DW_AT_low_pc")
                if entry is not None and entry.value in vas:
                    name = die_name(die)
                    if name in names:
                        addresses.setdefault(name, set()).add(entry.value)
    return addresses


def unique_mapping(addresses: dict[str, set[int]]) -> dict[int, str]:
    candidates: dict[int, list[str]] = {}
    for name, vas in addresses.items():
        for va in vas:
            candidates.setdefault(va, []).append(name)
    return {va: ns[0] for va, ns in candidates.items() if len(ns) == len(addresses[ns[0]]) == 1}


def read_body(run: Path, row: dict) -> str:
    rel = Path("bodies") / row["anon"] / (row["va"] + ".c")
    if row["body"] != rel.as_posix():
        raise ValueError("unexpected body path for target")
    return verify(run / rel, row["body_sha256"]).read_text(encoding="utf-8")


def for_target(row: dict, names: dict[int, str], cfgs: dict, run: Path, tree: Path) -> dict:
    out = {k: v for k, v in row.items() if k not in {"body", "body_sha256"}}
    out["function"] = name = names.get(parse_addr(row["va"]))
    if name is None:
        return dict(out, mapping_error="no unique DWARF function at the listed kit VA")
    if name not in cfgs:
        out["reference_error"] = "missing published source CFG"
    if row["status"] != "ok":
        return out
    try:
        text = rename_definition(read_body(run, row), name)
        rel = Path("targets") / row["anon"] / (row["va"] + ".c")
        path = tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        out.update(body=rel.as_posix(), body_sha256=sha256(path))
    except (OSError, ValueError, KeyError) as e:
        out["artifact_error"] = str(e)
    return out


def unmapped(row: dict, error: str) -> dict:
    out = {k: v for k, v in row.items() if k not in {"body", "body_sha256"}}
    return dict(out, function=None, mapping_error=error)


def write_artifacts(root: Path, stem: str, rows: list[dict], tree: Path) -> None:
    decompiled = root / "decompiled"
    decompiled.mkdir(parents=True, exist_ok=True)
    pieces, failed = [], []
    for row in rows:
        if row.get("body"):
            marker = f"// Function: {row['function']} @ {row['va']}\n"
            pieces.append(marker + (tree / row["body"]).read_text(encoding="utf-8"))
        elif row["function"] is not None:
            failed.append(row["function"])
    (decompiled / f"antistrefo_{stem}.c").write_text("\n".join(pieces), encoding="utf-8")
    (decompiled / f"antistrefo_{stem}.toml").write_text(
        "failed_functions = " + json.dumps(failed) + "\n", encoding="utf-8",
    )


def materialize_binary(
    rows: list[dict], metadata: dict, run: Path, tree: Path, cache: Path,
) -> list[dict]:
    project, opt, stem = binary_key(rows[0])
    root = tree / opt / project
    rows = [dict(r, reference_binary_sha256=metadata["sha256"]) for r in rows]
    try:
        src = download(metadata["binary_path"], cache, metadata["sha256"])
        vas = {parse_addr(r["va"]) for r in rows}
        addresses = dwarf_addresses(src, set(metadata["functions"]), vas)
        names = unique_mapping(addresses)
        compiled = root / "compiled" / stem
        compiled.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, compiled)
    except Exception as e:
        return [unmapped(r, str(e)) for r in rows]
    return materialize_references(rows, metadata, run, tree, cache, root, names)


def materialize_references(rows, metadata, run, tree, cache, root, names) -> list[dict]:
    stem = rows[0]["binary"]
    cfgs, cfg_error, cfg_digest = {}, None, None
    try:
        if names and metadata.get("source_cfg_path"):
            cfg_file = download(metadata["source_cfg_path"], cache)
            cfg_doc = read_json(cfg_file)
            if binary_key(cfg_doc) != binary_key(rows[0]):
                raise ValueError(f"source CFG file identity differs: {cfg_file}")
            cfgs = {name: v for name, v in cfg_doc["functions"].items() if name in names.values()}
            filtered = root / "source_cfgs" / f"{stem}.json"
            write_json(filtered, dict(cfg_doc, functions=cfgs))
            cfg_digest = sha256(filtered)
    except (OSError, ValueError, KeyError) as e:
        cfg_error = str(e)
    out = [for_target(r, names, cfgs, run, tree) for r in rows]
    for row in out:
        if cfg_error:
            row["reference_error"] = cfg_error
        if cfg_digest:
            row["reference_cfg_sha256"] = cfg_digest
    write_artifacts(root, stem, out, tree)
    return out


def validate_run(payload: dict, allow_held: bool) -> list[dict]:
    if (payload.get("schema"), payload.get("kit_sha256"), payload.get("dataset_revision")) != (
        "antistrefo/decbench-run/2", KIT_SHA, DATASET,
    ):
        raise ValueError("run provenance does not match the pinned kit and dataset")
    split = payload["split"]
    if split != "development" and not (allow_held and split == "held-out"):
        raise ValueError("held-out materialization requires --allow-held-out")
    rows = [r for r in payload["functions"] if r["selection"] == "selected"]
    held = load_held()
    if any(r["project"] not in BENIGN or r["format"] != "ELF64-x86-64" or
           (r["project"] in held) != (split == "held-out") for r in rows):
        raise ValueError("selected target falls outside the declared benign x86-64 split")
    if any(not ANON.fullmatch(r["anon"]) or r["status"] not in {"ok", "miss", "pending"}
           or parse_addr(r["va"]) is None or r["va"] != hex(parse_addr(r["va"])) for r in rows):
        raise ValueError("invalid anonymous ID, canonical VA, or engine status")
    if len({target_key(r) for r in rows}) != len(rows):
        raise ValueError("duplicate selected target")
    return rows


def materialize(args: argparse.Namespace) -> dict:
    import elftools.elf.elffile  # Fail before creating output if the scoring venv is absent.

    payload = read_json(args.run / "run.json")
    rows = validate_run(payload, args.allow_held_out)
    path = verify(args.manifest, MANIFEST_SHA) if args.manifest else download(
        MANIFEST_REL, args.cache, MANIFEST_SHA,
    )
    official = {binary_key(r): r for r in read_json(path)["binaries"]}
    groups: dict[tuple, list[dict]] = {}
    for row in rows:
        groups.setdefault(binary_key(row), []).append(row)
    fresh_dir(args.tree)

    def one(group: list[dict]) -> list[dict]:
        meta = official.get(binary_key(group[0]))
        if meta is None:
            return [unmapped(r, "binary absent from pinned manifest")
                    for r in group]
        return materialize_binary(group, meta, args.run, args.tree, args.cache)

    # Keep every selected VA even if the official evaluator can't represent an unmapped name.
    result = dict(payload, manifest_sha256=MANIFEST_SHA, run_sha256=sha256(args.run / "run.json"))
    targets_path = args.tree / "targets.json"
    by_key = {target_key(r): unmapped(r, "materialization pending") for r in rows}

    def save() -> None:
        result["functions"] = [by_key[target_key(r)] for r in rows]
        write_json(targets_path, result)

    save()
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for group in pool.map(one, groups.values()):
            by_key.update({target_key(r): r for r in group})
            save()
    write_json(args.tree / "sample_set_manifest.json", {
        "functions": [
            {k: r[k] for k in ("project", "opt", "binary", "function", "va")}
            for r in result["functions"] if r["function"] is not None
        ],
    })
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description="Materialize the pinned benign DecBench score tree.")
    ap.add_argument("--run", type=Path, default=RUN, help="directory written by run_kit.py")
    ap.add_argument("--tree", type=Path, help="fresh output directory, defaults to out/score-tree")
    ap.add_argument("--cache", type=Path, default=CACHE, help="scoring-only download cache")
    ap.add_argument("--manifest", type=Path, help="local copy of the exact official manifest")
    ap.add_argument("--allow-held-out", action="store_true")
    ap.add_argument("--jobs", type=int, default=6)
    args = ap.parse_args()
    if args.jobs < 1:
        ap.error("jobs must be positive")
    if args.allow_held_out and (args.tree is None or args.tree.resolve() == TREE.resolve()
                                or args.cache.resolve() == CACHE.resolve()):
        ap.error("held-out needs separate explicit --tree and --cache")
    args.tree = args.tree or TREE
    try:
        targets = materialize(args)["functions"]
    except (OSError, ValueError, KeyError, ImportError) as e:
        ap.exit(1, f"error: {e}\n")
    errors = Counter(k for r in targets for k in ("mapping_error", "reference_error", "artifact_error")
                     if k in r)
    print(f"{len(targets)} selected, {sum(bool(r.get('body')) for r in targets)} bodies, "
          f"errors={dict(errors)} -> {args.tree / 'targets.json'}")


if __name__ == "__main__":
    main()
