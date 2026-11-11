#!/usr/bin/env python3
# gen_rust_sigs.py - non-generic core, alloc, and std names from the installed rustc.
# Module: tool (Python 3).
# Owns: scripts/rust/<version>.sig. A generic monomorphization is left out.
# Depends: rustc, llvm-nm, and a built antistrefo. Does not install a toolchain.
"""Write the signature file for the rustc that is already installed.

  python scripts/gen_rust_sigs.py
  python scripts/gen_rust_sigs.py --antistrefo build/gcc-debug/bin/antistrefo.exe
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LIBS = ("libcore", "liballoc", "libstd")
TEXT = re.compile(r"^[0-9a-fA-F]+\s+[Tt]\s+(_R\S+)\s*$")


def rustc_bin() -> str:
    found = shutil.which("rustc")
    if found:
        return found
    home = os.path.join(os.path.expanduser("~"), ".cargo", "bin", "rustc.exe")
    if os.path.isfile(home):
        return home
    sys.exit("rustc is not installed")


def llvm_nm() -> str:
    found = shutil.which("llvm-nm")
    if found:
        return found
    guess = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "LLVM", "bin", "llvm-nm.exe")
    if os.path.isfile(guess):
        return guess
    sys.exit("llvm-nm is not installed")


def rustc_info(compiler: str) -> tuple[str, str, str]:
    proc = subprocess.run([compiler, "--version", "--verbose"], check=True, capture_output=True, text=True)
    version = ""
    commit = ""
    for line in proc.stdout.splitlines():
        if line.startswith("release:"):
            version = line.split(":", 1)[1].strip()
        elif line.startswith("commit-hash:"):
            commit = line.split(":", 1)[1].strip()
    if not version or len(commit) != 40:
        sys.exit("rustc --version --verbose did not report a release and a commit")
    sysroot = subprocess.run([compiler, "--print", "sysroot"], check=True, capture_output=True, text=True)
    host = subprocess.run([compiler, "-vV"], check=True, capture_output=True, text=True)
    triple = ""
    for line in host.stdout.splitlines():
        if line.startswith("host:"):
            triple = line.split(":", 1)[1].strip()
    lib = os.path.join(sysroot.stdout.strip(), "lib", "rustlib", triple, "lib")
    if not os.path.isdir(lib):
        sys.exit(f"no rustlib directory {lib}")
    return version, commit, lib


def rlibs(libdir: str) -> list[str]:
    found = []
    for name in os.listdir(libdir):
        for prefix in LIBS:
            if name.startswith(prefix + "-") and name.endswith(".rlib"):
                found.append(os.path.join(libdir, name))
    if len(found) != 3:
        sys.exit(f"expected libcore, liballoc, and libstd, found {len(found)}")
    return found


def symbols(nm: str, path: str) -> list[str]:
    proc = subprocess.run([nm, "--defined-only", path], check=True, capture_output=True, text=True, errors="replace")
    out = []
    for line in proc.stdout.splitlines():
        match = TEXT.match(line.strip())
        if match:
            out.append(match.group(1))
    return out


def demangle_one(exe: str, sym: str) -> str | None:
    proc = subprocess.run([exe, "demangle", sym], capture_output=True, text=True)
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        row = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None
    if not row.get("ok"):
        return None
    name = row.get("demangled") or ""
    if not name or "::<" in name or "{closure" in name or "{shim" in name:
        return None
    if "\t" in name or "\n" in name:
        return None
    return name


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--antistrefo", default="")
    parser.add_argument("--out", default="")
    args = parser.parse_args()
    exe = args.antistrefo or os.path.join(ROOT, "build", "gcc-debug", "bin", "antistrefo.exe")
    if not os.path.isfile(exe):
        alt = exe[:-4] if exe.endswith(".exe") else exe
        exe = alt if os.path.isfile(alt) else exe
    if not os.path.isfile(exe):
        sys.exit(f"antistrefo is not built: {exe}")
    version, commit, libdir = rustc_info(rustc_bin())
    mangled = []
    for path in rlibs(libdir):
        mangled.extend(symbols(llvm_nm(), path))
    unique = sorted(set(mangled))
    names: set[str] = set()
    with ThreadPoolExecutor(max_workers=8) as pool:
        for name in pool.map(lambda sym: demangle_one(exe, sym), unique):
            if name:
                names.add(name)
    out = args.out or os.path.join(ROOT, "scripts", "rust", f"{version}.sig")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    lines = [
        f"# {os.path.basename(out)} - non-generic names from this rustc's own libraries.",
        "# Module: data (text).",
        "# Owns: core, alloc, and std text symbols. A generic copy is not listed.",
        "# Depends: gen_rust_sigs.py. \"-\" means the symbol carried no parameter list.",
        f"# rustc {version} {commit}",
    ]
    for name in sorted(names):
        lines.append(f"{name}\t-")
    text = "\n".join(lines) + "\n"
    with open(out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {out} ({len(names)} names)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
