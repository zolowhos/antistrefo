#!/usr/bin/env python3
# run_kit.py - live antistrefo run on a DecBench eval kit (x86-64 only).
# Module: tool (Python 3).
# Owns: header filter, decompile calls, results C files and results.json for package.py.
# Depends: a built antistrefo and an unpacked kit. Does not execute kit binaries.
"""Decompile DecBench kit targets with antistrefo and write a packageable results/.

  python scripts/decbench/run_kit.py
  python scripts/decbench/run_kit.py --kit scripts/decbench/out/kit/decbench-evalkit-sample-set
  python scripts/decbench/run_kit.py --antistrefo build/clang-release/bin/antistrefo.exe

Only binaries whose header is x86-64 (PE machine 0x8664 or ELF EM_X86_64) are kept.
ARM, 32-bit, and anything else are counted and skipped. Missing files are skipped.
A failed or empty decompile is recorded as missing (kit scores that as a miss).
Never execute a kit binary. Kit download and results stay under scripts/decbench/out/.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PE_AMD64 = 0x8664
ELF_EM_X86_64 = 62
FN_DEF = re.compile(
    r"(?m)^(?P<head>(?:[\w\s\*]+?)\s+)(?P<name>[A-Za-z_][\w]*)\s*\("
)


def find_exe(given: str) -> Path | None:
    if given:
        p = Path(given)
        if p.is_file():
            return p.resolve()
    for rel in (
        "build/clang-release/bin/antistrefo.exe",
        "build/clang-release/bin/antistrefo",
        "build/gcc-debug/bin/antistrefo.exe",
        "build/gcc-debug/bin/antistrefo",
    ):
        p = ROOT / rel
        if p.is_file():
            return p.resolve()
    return None


def find_kit(given: str) -> Path:
    if given:
        p = Path(given)
        if (p / "functions.json").is_file():
            return p.resolve()
        raise SystemExit(f"kit not found at {p}")
    for cand in (
        ROOT / "scripts/decbench/out/kit/decbench-evalkit-sample-set",
        ROOT / "scripts/decbench/out/kit",
        ROOT / "scripts/decbench/kit/decbench-evalkit-sample-set",
        ROOT / "scripts/decbench/kit",
    ):
        if (cand / "functions.json").is_file():
            return cand.resolve()
        nested = cand / "decbench-evalkit-sample-set"
        if (nested / "functions.json").is_file():
            return nested.resolve()
    raise SystemExit(
        "no kit found; download kits/decbench-evalkit-sample-set.zip from the "
        "DecBench Hugging Face dataset and unpack under scripts/decbench/out/kit/"
    )


def parse_addr(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str):
        try:
            addr = int(value, 16)
        except ValueError:
            return None
        return addr if addr >= 0 else None
    return None


def machine_of(path: Path) -> tuple[str, int] | None:
    """Return ('PE'|'ELF', machine) when the header parses; else None."""
    try:
        with path.open("rb") as f:
            head = f.read(64)
            if len(head) < 20:
                return None
            if head[:2] == b"MZ":
                if len(head) < 0x40:
                    return None
                e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
                f.seek(e_lfanew + 4)
                blob = f.read(2)
                if len(blob) < 2:
                    return None
                return ("PE", struct.unpack("<H", blob)[0])
            if head[:4] == b"\x7fELF":
                return ("ELF", struct.unpack_from("<H", head, 18)[0])
    except OSError:
        return None
    return None


def is_x86_64(kind: str, machine: int) -> bool:
    if kind == "PE":
        return machine == PE_AMD64
    if kind == "ELF":
        return machine == ELF_EM_X86_64
    return False


def version_of(exe: Path) -> str:
    """RE_VERSION from --version stdout, else the header literal."""
    try:
        proc = subprocess.run(
            [str(exe), "--version"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        text = (proc.stdout or "") + (proc.stderr or "")
        for token in text.replace(",", " ").split():
            if token[0:1].isdigit() and "." in token:
                return token.strip()
    except (OSError, subprocess.TimeoutExpired):
        pass
    ver_h = ROOT / "src/re_version.h"
    if ver_h.is_file():
        m = re.search(r'#define\s+RE_VERSION\s+"([^"]+)"', ver_h.read_text(encoding="utf-8"))
        if m:
            return m.group(1)
    return "unknown"


def decompile(exe: Path, binary: Path, addr: int) -> tuple[str, str | None]:
    """Return (source, error). Empty source means a miss."""
    proc = subprocess.run(
        [str(exe), "decompile", str(binary), f"0x{addr:x}", "--engine", "new"],
        capture_output=True,
        text=True,
        timeout=120,
    )
    out = (proc.stdout or "").strip()
    if not out:
        err = (proc.stderr or "").strip() or f"exit {proc.returncode}"
        return "", err
    try:
        blob = json.loads(out)
    except json.JSONDecodeError as e:
        return "", f"json: {e}"
    if not isinstance(blob, dict):
        return "", "response is not an object"
    raw = blob.get("source")
    if raw is None:
        raw = blob.get("text")
    if not isinstance(raw, str) or not raw.strip():
        return "", "empty source"
    return raw, None


def force_name(source: str, name: str) -> str:
    """Ensure ``name`` is the first top-level function identifier in the text."""
    m = FN_DEF.search(source)
    if not m:
        return f"void {name}(void)\n{{\n{source}\n}}\n"
    return source[: m.start("name")] + name + source[m.end("name") :]


def ensure_binary(kit: Path, anon: str, zip_path: Path | None) -> Path | None:
    path = kit / "binaries" / anon
    if path.is_file():
        return path
    if zip_path is None or not zip_path.is_file():
        return None
    member = f"decbench-evalkit-sample-set/binaries/{anon}"
    try:
        with zipfile.ZipFile(zip_path) as zf:
            if member not in zf.namelist():
                # flat zip layout fallback
                alt = f"binaries/{anon}"
                member = alt if alt in zf.namelist() else ""
            if not member:
                return None
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(zf.read(member))
    except (OSError, KeyError, zipfile.BadZipFile):
        return None
    return path if path.is_file() else None


def write_results(kit: Path, results: dict, version: str) -> Path:
    out_dir = kit / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    # Drop prior generated .c from this runner so package.py sees a clean set.
    for old in out_dir.glob("bin_*.c"):
        old.unlink()
    payload = {
        "decompiler": {"name": "antistrefo", "version": version},
        "results": {},
    }
    for anon, entry in sorted(results.items()):
        c_name = Path(anon).stem + ".c"
        c_path = out_dir / c_name
        c_path.write_text(entry["text"], encoding="utf-8", newline="\n")
        payload["results"][c_name] = {
            "binary": anon,
            "functions": entry["functions"],
        }
    path = out_dir / "results.json"
    path.write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return path


def run_package(kit: Path, out_zip: Path) -> int:
    script = kit / "package.py"
    if not script.is_file():
        print(f"error: {script} missing", file=sys.stderr)
        return 1
    proc = subprocess.run(
        [sys.executable, str(script), "--out", str(out_zip)],
        cwd=str(kit),
    )
    return proc.returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kit", default="", help="unpacked DecBench eval kit root")
    ap.add_argument("--antistrefo", default="", help="path to antistrefo binary")
    ap.add_argument(
        "--zip",
        default="",
        help="kit zip used to restore binaries Windows may have removed",
    )
    ap.add_argument(
        "--out-zip",
        default="",
        help="where package.py writes results.zip (default scripts/decbench/out/results.zip)",
    )
    ap.add_argument("--limit", type=int, default=0, help="cap kept targets (0 = all)")
    args = ap.parse_args(argv)

    exe = find_exe(args.antistrefo)
    if not exe:
        print("error: antistrefo not found; build clang-release first", file=sys.stderr)
        return 1
    kit = find_kit(args.kit)
    zip_path = Path(args.zip) if args.zip else ROOT / "scripts/decbench/out/kit.zip"
    if not zip_path.is_file():
        alt = ROOT / "scripts/decbench/kit.zip"
        zip_path = alt if alt.is_file() else None
    out_zip = (
        Path(args.out_zip).resolve()
        if args.out_zip
        else (ROOT / "scripts/decbench/out/results.zip").resolve()
    )
    out_zip.parent.mkdir(parents=True, exist_ok=True)

    functions = json.loads((kit / "functions.json").read_text(encoding="utf-8"))
    public = functions.get("public")
    if not isinstance(public, dict):
        print("error: functions.json public block missing", file=sys.stderr)
        return 1

    version = version_of(exe)
    stats = {
        "total": 0,
        "kept": 0,
        "skipped_arch": 0,
        "skipped_missing": 0,
        "ok": 0,
        "miss": 0,
    }
    results: dict = {}
    notes: list = []

    for anon in sorted(public):
        addrs_raw = public[anon]
        if not isinstance(addrs_raw, list):
            continue
        addrs = [a for a in (parse_addr(x) for x in addrs_raw) if a is not None]
        if not addrs:
            continue
        stats["total"] += len(addrs)
        binary = ensure_binary(kit, anon, zip_path)
        if binary is None:
            stats["skipped_missing"] += len(addrs)
            notes.append({"id": anon, "class": "missing_binary"})
            continue
        hdr = machine_of(binary)
        if hdr is None or not is_x86_64(*hdr):
            stats["skipped_arch"] += len(addrs)
            continue
        if args.limit and stats["kept"] >= args.limit:
            break

        chunks: list[str] = []
        fn_map: dict = {}
        for addr in addrs:
            if args.limit and stats["kept"] >= args.limit:
                break
            stats["kept"] += 1
            name = f"sub_{addr:x}"
            try:
                source, err = decompile(exe, binary, addr)
            except subprocess.TimeoutExpired:
                source, err = "", "timeout"
            if not source:
                stats["miss"] += 1
                notes.append(
                    {
                        "id": f"{anon}:{name}",
                        "addr": f"0x{addr:x}",
                        "class": "no_body",
                        "error": err,
                    }
                )
                continue
            body = force_name(source, name)
            chunks.append(body if body.endswith("\n") else body + "\n")
            fn_map[name] = f"0x{addr:x}"
            stats["ok"] += 1
            classify_body(notes, anon, name, addr, body)

        if fn_map:
            results[anon] = {"text": "\n".join(chunks), "functions": fn_map}

    write_results(kit, results, version)
    notes_path = ROOT / "scripts/decbench/out/run_notes.json"
    notes_path.parent.mkdir(parents=True, exist_ok=True)
    notes_path.write_text(
        json.dumps({"stats": stats, "notes": notes}, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"kept {stats['kept']}/{stats['total']} targets "
        f"(skip arch={stats['skipped_arch']} missing={stats['skipped_missing']}); "
        f"ok={stats['ok']} miss={stats['miss']}"
    )
    rc = run_package(kit, out_zip)
    if rc == 0:
        print(f"wrote {out_zip}")
    return rc


def classify_body(notes: list, anon: str, name: str, addr: int, body: str) -> None:
    """Record failure classes visible without ground-truth source."""
    fid = f"{anon}:{name}"
    if "goto " in body or "__asm" in body:
        notes.append(
            {"id": fid, "addr": f"0x{addr:x}", "class": "goto_or_asm"}
        )
    # Locals typed only as opaque integers (type-poor).
    if re.search(r"\buint(?:32|64)_t\b", body) and not re.search(
        r"\b(?:int|char|struct|bool|_Bool)\b", body
    ):
        notes.append({"id": fid, "addr": f"0x{addr:x}", "class": "opaque_types"})
    if "qword_" in body or "dword_" in body:
        notes.append({"id": fid, "addr": f"0x{addr:x}", "class": "pseudo_operands"})
    # New-engine JSON has no line-to-address map; mark once per function as types gap.
    notes.append({"id": fid, "addr": f"0x{addr:x}", "class": "no_site_map"})


if __name__ == "__main__":
    sys.exit(main())
