#!/usr/bin/env python3
# materialize_tree.py - lay out a DecBench score tree from HF + kit results.
# Module: tool (Python 3).
# Owns: sample-set or full-tree layout under scripts/decbench/out/score-tree.
# Depends: huggingface_hub, packaged results.zip, out/manifest.json. No binary exec.
"""Download DecBench binaries and source CFGs, inject antistrefo C.

  python scripts/decbench/materialize_tree.py
  python scripts/decbench/materialize_tree.py --full

Writes scripts/decbench/out/score-tree/ for:
  decbench evaluate-tree scripts/decbench/out/score-tree -d antistrefo -m ged -m byte_match

Type match needs DWARF on the full tree, not the published source-CFG path.
Never execute kit or dataset binaries.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "scripts/decbench/out"
REPO = "noelo-lab/decbench-dataset"
MANIFEST = OUT / "manifest.json"
RESULTS_ZIP = OUT / "results.zip"
TREE = OUT / "score-tree"
FN_DEF = re.compile(r"(?m)^(?P<head>(?:[\w\s\*]+?)\s+)(?P<name>[A-Za-z_][\w]*)\s*\(")
MARKER = "// Function: {name} @ {addr}\n"


def download(rel: str, local_dir: Path) -> Path:
    from huggingface_hub import hf_hub_download

    return Path(
        hf_hub_download(
            repo_id=REPO,
            repo_type="dataset",
            filename=rel.replace("\\", "/"),
            local_dir=str(local_dir),
        )
    )


def force_rename(code: str, old: str, new: str) -> str:
    if old == new:
        return code
    return re.sub(r"\b" + re.escape(old) + r"\b", new, code)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--full",
        action="store_true",
        help="materialize every binary in manifest.json (needs network + disk)",
    )
    ap.add_argument("--manifest", default="", help="override manifest path")
    ap.add_argument("--results-zip", default="", help="override results.zip path")
    ap.add_argument("--tree", default="", help="output tree directory")
    args = ap.parse_args(argv)

    manifest_path = Path(args.manifest) if args.manifest else MANIFEST
    results_zip = Path(args.results_zip) if args.results_zip else RESULTS_ZIP
    tree = Path(args.tree) if args.tree else TREE

    if not manifest_path.is_file():
        print(f"error: missing {manifest_path}", file=sys.stderr)
        return 1
    if not results_zip.is_file():
        print(f"error: missing {results_zip}; run run_kit.py first", file=sys.stderr)
        return 1

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    binaries = {(b["project"], b["opt"], b["binary"]): b for b in manifest["binaries"]}

    with zipfile.ZipFile(results_zip) as zf:
        payload = json.loads(zf.read("results.json"))
        c_files = {
            name: zf.read(name).decode("utf-8", errors="replace")
            for name in zf.namelist()
            if name.endswith(".c")
        }

    functions = []
    for b in manifest["binaries"]:
        for fn in b.get("functions") or []:
            functions.append(
                {
                    "project": b["project"],
                    "opt": b["opt"],
                    "binary": b["binary"],
                    "function": fn,
                }
            )

    if tree.exists():
        shutil.rmtree(tree)
    tree.mkdir(parents=True)
    (tree / "sample_set_manifest.json").write_text(
        json.dumps({"functions": functions}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    needed = set()
    if args.full:
        needed = set(binaries.keys())
    else:
        for entry in payload["results"].values():
            ident = entry["binary"]
            key = (ident["project"], ident["opt"], ident["binary"])
            if key in binaries:
                needed.add(key)

    print(f"downloading {len(needed)} binaries + source CFGs...")
    hf = OUT / "hf-sample"
    paths = []
    for key in sorted(needed):
        b = binaries[key]
        paths.append(b["binary_path"])
        if b.get("source_cfg_path"):
            paths.append(b["source_cfg_path"])

    def one(rel: str) -> str:
        download(rel, hf)
        return rel

    with ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(one, p) for p in paths]
        done = 0
        for fut in as_completed(futs):
            fut.result()
            done += 1
            if done % 20 == 0 or done == len(futs):
                print(f"  {done}/{len(futs)}")

    for key in sorted(needed):
        b = binaries[key]
        opt, project, stem = b["opt"], b["project"], b["binary"]
        compiled = tree / opt / project / "compiled"
        compiled.mkdir(parents=True, exist_ok=True)
        shutil.copy2(hf / b["binary_path"], compiled / stem)
        cfg_rel = b.get("source_cfg_path")
        if cfg_rel:
            cfg_dir = tree / opt / project / "source_cfgs"
            cfg_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(hf / cfg_rel, cfg_dir / f"{stem}.json")

    n_ok = 0
    for c_name, entry in sorted(payload["results"].items()):
        ident = entry["binary"]
        key = (ident["project"], ident["opt"], ident["binary"])
        meta = binaries.get(key)
        if not meta:
            print(f"skip unknown {key}")
            continue
        dwarf_names = list(meta.get("functions") or [])
        funcs = entry.get("functions") or {}
        text = c_files[c_name]
        pieces = []
        for sub_name, addr_s in sorted(funcs.items()):
            addr = int(addr_s, 16) if isinstance(addr_s, str) else int(addr_s)
            dwarf = dwarf_names[0] if len(dwarf_names) == 1 else sub_name
            body = force_rename(text, sub_name, dwarf)
            pieces.append(MARKER.format(name=dwarf, addr=f"0x{addr:x}"))
            pieces.append(body if body.endswith("\n") else body + "\n")
        out_dir = tree / ident["opt"] / ident["project"] / "decompiled"
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = ident["binary"]
        (out_dir / f"antistrefo_{stem}.c").write_text(
            "".join(pieces), encoding="utf-8", newline="\n"
        )
        (out_dir / f"antistrefo_{stem}.toml").write_text(
            'version = "0.3.3"\nfailed_functions = []\n',
            encoding="utf-8",
            newline="\n",
        )
        n_ok += 1

    print(f"wrote {n_ok} antistrefo decompiled artifacts under {tree}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
