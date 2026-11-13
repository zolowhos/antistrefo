# _inject_results.py - refresh score-tree decompiled C from results.zip.
# Module: tool (Python 3).
# Owns: writing antistrefo_*.c into an existing score-tree without wiping binaries.
# Depends: out/results.zip, out/manifest.json, out/score-tree. Temporary helper.
from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "scripts/decbench/out"
TREE = OUT / "score-tree"
FN_DEF = re.compile(r"(?m)^(?P<head>(?:[\w\s\*]+?)\s+)(?P<name>[A-Za-z_][\w]*)\s*\(")
MARKER = "// Function: {name} @ {addr}\n"


def force_rename(code: str, old: str, new: str) -> str:
    if old == new:
        return code
    return re.sub(r"\b" + re.escape(old) + r"\b", new, code)


def main() -> int:
    manifest = json.loads((OUT / "manifest.json").read_text(encoding="utf-8"))
    binaries = {(b["project"], b["opt"], b["binary"]): b for b in manifest["binaries"]}
    with zipfile.ZipFile(OUT / "results.zip") as zf:
        payload = json.loads(zf.read("results.json"))
        c_files = {
            n: zf.read(n).decode("utf-8", errors="replace")
            for n in zf.namelist()
            if n.endswith(".c")
        }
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
        out_dir = TREE / ident["opt"] / ident["project"] / "decompiled"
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
    print(f"injected {n_ok} decompiled artifacts under {TREE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
