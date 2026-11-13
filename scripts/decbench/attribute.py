#!/usr/bin/env python3
# attribute.py - tag every DecBench miss with a cause from the body or run notes.
# Module: tool (Python 3).
# Owns: per-function tag rows and the sample-set gate counts.
# Depends: kit results/, functions.json, optional run_notes.json. No network.
"""Attribute DecBench decompile bodies to failure classes.

  python scripts/decbench/attribute.py
  python scripts/decbench/attribute.py --gate

Tags come from the printed C and from run_notes misses. A function may carry
several tags. Rank on the development set only (see split.json).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPLIT = Path(__file__).resolve().parent / "split.json"
DEFAULT_KIT = ROOT / "scripts/decbench/out/kit/decbench-evalkit-sample-set"
DEFAULT_NOTES = ROOT / "scripts/decbench/out/run_notes.json"

HDR_CC = re.compile(r"(?m)^//[^\n]*\b(ms64|sysv|unknown)\b")
ASM = re.compile(r"__asm\s*\{\s*([^}]+)\}")
GOTO = re.compile(r"\bgoto\b")
BARE_REG = re.compile(
    r"(?m)^\s+(?:(?:uint\d+_t|int\d+_t|int|long|void\s*\*)\s+)?"
    r"(?:v\d+\s*=\s*)?"
    r"(rdi|rsi|rdx|rcx|r8|r9|edi|esi|edx|ecx|rax|eax|rbx|ebx)\b"
)
PARAM_COPY = re.compile(
    r"(?m)^\s+v\d+\s*=\s*(rdi|rsi|rdx|rcx|r8|r9|edi|esi|edx|ecx)\s*;"
)
CANARY_READ = re.compile(r"__read(?:gs|fs)(?:byte|word|dword|qword)\s*\(")
STACK_CHK = re.compile(r"__stack_chk_fail")
NOT_LIFTED = re.compile(r"(\d+)\s+instruction\(s\)\s+not\s+lifted")
UINT_N = re.compile(r"\buint(?:8|16|32|64)_t\s+a(\d+)\b")


def load_json_banner(path: Path) -> dict:
    """JSON files in this tree may start with a four-line # banner."""
    lines = path.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines) and lines[i].lstrip().startswith("#"):
        i += 1
    return json.loads("\n".join(lines[i:]) + "\n")


def load_split() -> set[str]:
    if not SPLIT.is_file():
        return set()
    data = load_json_banner(SPLIT)
    return set(data.get("held_out") or [])


def find_kit(given: str) -> Path:
    if given:
        p = Path(given)
        if (p / "functions.json").is_file():
            return p.resolve()
        raise SystemExit(f"kit not found at {p}")
    if (DEFAULT_KIT / "functions.json").is_file():
        return DEFAULT_KIT.resolve()
    raise SystemExit(
        "no kit; unpack decbench-evalkit-sample-set under scripts/decbench/out/kit/"
    )


def private_map(kit: Path) -> dict:
    fn = json.loads((kit / "functions.json").read_text(encoding="utf-8"))
    priv = fn.get("private") or {}
    return priv if isinstance(priv, dict) else {}


def meta_for_anon(priv: dict, anon: str) -> dict | None:
    for k, v in priv.items():
        if Path(k).stem == anon or k == anon:
            return v if isinstance(v, dict) else None
    return None


def slice_of(project: str | None, held: set[str]) -> str:
    if not project:
        return "unknown"
    return "held_out" if project in held else "development"


def tags_for_body(text: str, fmt: str | None) -> list[str]:
    tags: list[str] = []
    ccs = HDR_CC.findall(text)
    elf = str(fmt or "").upper().startswith("ELF")
    for cc in ccs:
        if cc == "ms64" and elf:
            tags.append("wrong_cc_ms64_on_elf")
        elif cc == "ms64":
            tags.append("cc_ms64")
        elif cc == "sysv":
            tags.append("cc_sysv")
        else:
            tags.append("cc_unknown")
    asm_hits = ASM.findall(text)
    if asm_hits:
        tags.append("has_asm")
        for chunk in asm_hits:
            mnem = chunk.strip().split()[0] if chunk.strip() else "?"
            tags.append(f"asm:{mnem}")
    n_goto = len(GOTO.findall(text))
    if n_goto:
        tags.append(f"goto_count:{n_goto}")
        tags.append("has_goto")
    if BARE_REG.search(text) or PARAM_COPY.search(text):
        tags.append("bare_register")
    if CANARY_READ.search(text) or STACK_CHK.search(text):
        tags.append("canary_present")
    if STACK_CHK.search(text):
        tags.append("stack_chk_fail_call")
    for m in NOT_LIFTED.finditer(text):
        tags.append(f"unlifted:{m.group(1)}")
    params = UINT_N.findall(text)
    if params:
        tags.append(f"param_count:{len(set(params))}")
    if "qword_" in text or "dword_" in text:
        tags.append("pseudo_operands")
    return tags


# Emitter header: "// name @ 0xADDR, size 0xN, ms64|sysv|unknown, ..."
FN_HDR = re.compile(
    r"(?m)^//\s+\S+\s+@\s+0x[0-9A-Fa-f]+\s*,\s*size\s+0x[0-9A-Fa-f]+"
)


def split_functions(text: str) -> list[tuple[str, str]]:
    starts = [m.start() for m in FN_HDR.finditer(text)]
    if not starts:
        # Whole-file body with no emitter header (force_name wrapper only).
        return [("?", text)]
    out = []
    for i, s in enumerate(starts):
        e = starts[i + 1] if i + 1 < len(starts) else len(text)
        chunk = text[s:e]
        name_m = re.search(r"@\s*0x([0-9A-Fa-f]+)", chunk)
        name = f"0x{name_m.group(1)}" if name_m else f"fn{i}"
        out.append((name, chunk))
    return out


def tally_slice(rows: list[dict], name: str) -> dict:
    part = [r for r in rows if r.get("slice") == name]
    bodies = [r for r in part if "no_function_at" not in r["tags"]]
    return {
        "rows": len(part),
        "bodies": len(bodies),
        "misses": sum(1 for r in part if "no_function_at" in r["tags"]),
        "goto_total": sum(r.get("goto_count") or 0 for r in bodies),
        "asm_files": sum(1 for r in bodies if "has_asm" in r["tags"]),
        "canary_files": sum(1 for r in bodies if "canary_present" in r["tags"]),
        "ms64": sum(
            1
            for r in bodies
            if "cc_ms64" in r["tags"] or "wrong_cc_ms64_on_elf" in r["tags"]
        ),
    }


def summarize(rows: list[dict]) -> dict:
    bodies = [r for r in rows if "no_function_at" not in r["tags"]]
    misses = [r for r in rows if "no_function_at" in r["tags"]]
    tag_counts: Counter[str] = Counter()
    asm_mnems: Counter[str] = Counter()
    goto_total = 0
    canary_files = 0
    asm_files = 0
    for r in bodies:
        seen = set(r["tags"])
        for t in seen:
            tag_counts[t] += 1
        # Occurrence counts for lifter ranking (one tag per __asm line).
        for t in r["tags"]:
            if t.startswith("asm:") and t != "asm:?":
                asm_mnems[t.split(":", 1)[1]] += 1
        goto_total += r.get("goto_count") or 0
        if "canary_present" in seen:
            canary_files += 1
        if "has_asm" in seen:
            asm_files += 1
    return {
        "bodies": len(bodies),
        "misses": len(misses),
        "ms64_headers": sum(
            1
            for r in bodies
            if "cc_ms64" in r["tags"] or "wrong_cc_ms64_on_elf" in r["tags"]
        ),
        "sysv_headers": sum(1 for r in bodies if "cc_sysv" in r["tags"]),
        "canary_files": canary_files,
        "asm_files": asm_files,
        "goto_total": goto_total,
        "asm_mnemonics": dict(asm_mnems.most_common()),
        "tag_counts": dict(tag_counts.most_common()),
        "by_slice": {
            "development": tally_slice(rows, "development"),
            "held_out": tally_slice(rows, "held_out"),
        },
    }


def attribute_results(
    kit: Path, notes_path: Path | None, held: set[str]
) -> tuple[list[dict], dict]:
    results_dir = kit / "results"
    priv = private_map(kit)
    rows: list[dict] = []
    for c_path in sorted(results_dir.glob("bin_*.c")):
        anon = c_path.stem
        meta = meta_for_anon(priv, anon) or {}
        project = meta.get("project")
        opt = meta.get("opt")
        fmt = meta.get("format")
        text = c_path.read_text(encoding="utf-8", errors="replace")
        for addr, chunk in split_functions(text):
            tags = tags_for_body(chunk, fmt)
            rows.append(
                {
                    "id": f"{anon}:{addr}",
                    "binary": anon,
                    "addr": addr,
                    "project": project,
                    "opt": opt,
                    "format": fmt,
                    "slice": slice_of(project, held),
                    "tags": tags,
                    "goto_count": sum(
                        int(t.split(":", 1)[1])
                        for t in tags
                        if t.startswith("goto_count:")
                    ),
                }
            )
    if notes_path and notes_path.is_file():
        notes = json.loads(notes_path.read_text(encoding="utf-8"))
        for n in notes.get("notes") or []:
            if n.get("class") != "no_body":
                continue
            fid = n.get("id") or "?"
            anon = fid.split(":")[0] if ":" in fid else fid
            meta = meta_for_anon(priv, anon) or {}
            project = meta.get("project")
            rows.append(
                {
                    "id": fid,
                    "binary": anon,
                    "addr": n.get("addr"),
                    "project": project,
                    "opt": meta.get("opt"),
                    "format": meta.get("format"),
                    "slice": slice_of(project, held),
                    "tags": ["no_function_at"],
                    "goto_count": 0,
                    "error": n.get("error"),
                }
            )
    return rows, summarize(rows)


def gate_ok(summary: dict) -> tuple[bool, list[str]]:
    checks = [
        ("ms64_headers", summary["ms64_headers"], 109, 0),
        ("canary_files", summary["canary_files"], 60, 2),
        ("misses", summary["misses"], 32, 0),
        ("asm_files", summary["asm_files"], 43, 0),
        ("goto_total", summary["goto_total"], 1249, 5),
        ("bodies", summary["bodies"], 123, 0),
    ]
    msgs = []
    ok = True
    for name, got, expect, tol in checks:
        if abs(got - expect) > tol:
            ok = False
            msgs.append(f"FAIL {name}: got {got}, expected {expect} (+/-{tol})")
        else:
            msgs.append(f"ok   {name}: {got}")
    return ok, msgs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kit", default="", help="unpacked eval kit root")
    ap.add_argument("--notes", default="", help="run_notes.json path")
    ap.add_argument(
        "--out",
        default="",
        help="write full JSON (default scripts/decbench/out/attribution.json)",
    )
    ap.add_argument("--gate", action="store_true", help="exit 1 if counts drift")
    ap.add_argument(
        "--slice",
        choices=["all", "development", "held_out"],
        default="development",
        help="print tag ranks for one slice (default development)",
    )
    args = ap.parse_args(argv)

    kit = find_kit(args.kit)
    held = load_split()
    notes = Path(args.notes) if args.notes else DEFAULT_NOTES
    rows, summary = attribute_results(kit, notes if notes.is_file() else None, held)

    out = Path(args.out) if args.out else ROOT / "scripts/decbench/out/attribution.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps({"summary": summary, "rows": rows}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"bodies={summary['bodies']} misses={summary['misses']} "
        f"ms64={summary['ms64_headers']} sysv={summary['sysv_headers']} "
        f"canary_files={summary['canary_files']} asm_files={summary['asm_files']} "
        f"gotos={summary['goto_total']}"
    )
    print("asm mnemonics:", summary["asm_mnemonics"])
    print("by slice:", json.dumps(summary["by_slice"], indent=2))

    rank_rows = rows if args.slice == "all" else [r for r in rows if r.get("slice") == args.slice]
    rank: Counter[str] = Counter()
    for r in rank_rows:
        for t in r["tags"]:
            if t.startswith("goto_count:"):
                continue
            rank[t] += 1
    print(f"tag rank ({args.slice}):")
    for t, n in rank.most_common(40):
        print(f"  {n:5d}  {t}")
    print(f"wrote {out}")

    if args.gate:
        ok, msgs = gate_ok(summary)
        for m in msgs:
            print(m)
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
