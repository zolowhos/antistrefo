#!/usr/bin/env python3
# verify.py - ask antistrefo to name linked libraries and mark its answers.
# Module: tool (Python 3).
# Owns: linking the images, reading the linker's map, and the right and wrong counts.
# Depends: build.py's objects, MSVC link.exe or MinGW, and a built antistrefo.
"""python scripts/siglib/verify.py <work dir> <antistrefo.exe> [--all] [--clean file ...]

Each library is linked into a DLL without exports, so a name can only come from a
signature, and the linker's map says what every address really is. Only the settings no
signature was made from are run, unless --all is given. --clean lists programs that hold
none of the libraries: every library name found in one is printed as a false hit.

The order that keeps the result honest: harvest, run this with --drop, harvest again, and
only then run it once with --final.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

import archive
import build
import coff
import harvest
import kernel
import libs

TABLE = build.TABLE
HELD = tuple(libs.HELD_OUT) + tuple(libs.HELD_OUT_GCC)
FINAL = tuple(libs.FINAL) + tuple(libs.FINAL_GCC)
PATS: dict[str, list[str]] = {}  # every pattern a name can come from
FILT = r"C:\msys64\ucrt64\bin\c++filt.exe"
SIGS: dict[str, str] = {}  # every name a signature can give, and its library
EXTRA: list[str] = []  # the signature file argument, when one was asked for
MAP_LINE = re.compile(r"^ [0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8,16}) +(?:f|\S+:|\S+\.obj)")


def caller(objs: list[str], out: str, env: dict[str, str]) -> str:
    """An entry point that calls every public function, the way a program would.

    32 bit code has no unwind table to say where functions are, so antistrefo has to
    reach them. The names come from the /O2 build, since a /GL one holds no code yet.
    """
    plain = glob.glob(re.sub(r"-\w+GL$", "-O2", os.path.dirname(objs[0])) + "/*.obj")
    names = [n for n in sorted(build.publics(plain)) if re.fullmatch(r"[\w@?$]{1,240}", n)]
    lines = [".386", ".model flat", *(f"EXTERN {n}:NEAR" for n in names), ".code", "_roots PROC",
             *(f"call {n}" for n in names), "ret", "_roots ENDP", "END"]
    with open(out + ".asm", "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    ml = os.path.join(os.path.dirname(build.linker(env, "x86")), "ml.exe")
    subprocess.run([ml, "/nologo", "/c", "/safeseh", "/Fo" + out + ".roots.obj", out + ".asm"],
                   env=env, capture_output=True, check=True)
    return out + ".roots.obj"


def link_msvc(objs: list[str], out: str, arch: str, env: dict[str, str]) -> dict[int, set[str]]:
    """Link once; a later run over other signatures reads the same image and map. An image
    that is gone while its map is still there was taken by an antivirus, and stays gone."""
    if not os.path.isfile(out) and not os.path.isfile(out + ".map"):
        make_msvc(objs, out, arch, env)
    at = defaultdict(set)
    if os.path.isfile(out) and os.path.isfile(out + ".map"):
        with open(out + ".map", encoding="latin-1") as fh:
            for m in filter(None, map(MAP_LINE.match, fh)):
                at[int(m[2], 16)].add(m[1])
    return at


def make_msvc(objs: list[str], out: str, arch: str, env: dict[str, str]) -> None:
    cmd = [build.linker(env, arch), "/NOLOGO", "/DLL", "/NOENTRY", "/FORCE",
           "/OPT:NOREF,NOICF", "/INCREMENTAL:NO", f"/MACHINE:{arch}", f"/MAP:{out}.map",
           f"/OUT:{out}", *(["/SAFESEH:NO"] if arch == "x86" else []), "/LTCG:OFF",
           "kernel32.lib", "user32.lib", "advapi32.lib"]
    if re.search(r"-\w+GL\.dll$", out):
        cmd[cmd.index("/LTCG:OFF")] = "/LTCG"
    names = []
    if arch == "x86":
        names = [f'"{caller(objs, out, env)}"', "/ENTRY:roots"]
        cmd.remove("/NOENTRY")
    rsp = out + ".rsp"
    with open(rsp, "w", encoding="utf-8") as fh:
        fh.write("\n".join([f'"{o}"' for o in objs] + names))
    r = subprocess.run([*cmd, "@" + rsp], env=build.lib_env(env, arch), capture_output=True)
    with open(out + ".log", "wb") as fh:
        fh.write(r.stdout)


def link_gcc(objs: list[str], out: str, arch: str) -> dict[int, set[str]]:
    gcc, env = build.gcc_env(arch)
    if not gcc:
        return {}
    gdir = os.path.dirname(gcc)
    link = [gdir + r"\g++.exe", "-shared", "-nostartfiles", "-Wl,--exclude-all-symbols",
            "-Wl,--noinhibit-exec", "-Wl,--allow-multiple-definition", "-o", out, *objs,
            "-ldwmapi", "-lgdi32", "-limm32", "-ld3dcompiler", "-lpsapi"]
    if not os.path.isfile(out):
        subprocess.run(link, env=env, capture_output=True, check=False)
    at = defaultdict(set)
    if os.path.isfile(out):
        text = subprocess.run([gdir + r"\nm.exe", out], capture_output=True, text=True).stdout
        for m in re.finditer(r"^([0-9a-f]+) [tT] (\S+)$", text, re.M):
            at[int(m[1], 16)].add(m[2])
    return at


def named(exe: str, image: str) -> tuple[dict[int, str], set[int]] | None:
    """What a signature named and where functions start, or nothing for a file that cannot be
    opened, which is what an antivirus does to some of these."""
    cmd = [exe, "funcs", image, *EXTRA, "--limit", "4000000"]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode == 6 and b"cannot open" in r.stderr:
        return None
    funcs = json.loads(r.stdout)["functions"]
    return ({int(f["va"], 16): f["name"] for f in funcs if "flirt" in f["flags"]},
            {int(f["va"], 16) for f in funcs})


def opening(image: str, vas: list[int]) -> dict[int, bytes]:
    """The bytes at some addresses of a PE file."""
    with open(image, "rb") as fh:
        data = fh.read()
    pe = struct.unpack_from("<I", data, 60)[0]
    nsec, opt = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    wide = struct.unpack_from("<H", data, pe + 24)[0] == 0x20B
    base = struct.unpack_from("<Q" if wide else "<I", data, pe + (48 if wide else 52))[0]
    out = {}
    for i in range(nsec):
        size, rva, raw, ptr = struct.unpack_from("<IIII", data, pe + 24 + opt + i * 40 + 8)
        for va in vas:
            if rva <= va - base < rva + max(size, raw):
                at = ptr + va - base - rva
                out[va] = data[at:min(at + coff.MAX, ptr + raw)]
    return out


def culprits(image: str, wrong: dict[int, str]) -> set[str]:
    """The patterns that gave these names, found by matching them again."""
    out = set()
    for va, body in opening(image, list(wrong)).items():
        for pat in PATS[wrong[va]]:
            toks = re.findall(r"@|\?\?|[0-9a-f]{2}", pat)
            want = [t for x in toks for t in (["??"] * 4 if x == "@" else [x])]
            if len(want) <= len(body) and all(t == "??" or int(t, 16) == b
                                              for t, b in zip(want, body)):
                out.add(pat)
    return out


def check(exe: str, work: str, path: str, env: dict[str, str]):
    lib, cfg = path.split("/")[-2:]
    arch = cfg.split("-")[0]
    os.makedirs(work + "/img", exist_ok=True)
    out = f"{work}/img/{lib}-{cfg}.dll"
    objs = sorted(glob.glob(path + "/*.obj"))
    gcc = cfg.split("-")[1].startswith("g")
    truth = link_gcc(objs, out, arch) if gcc else link_msvc(objs, out, arch, env)
    return lib, cfg, *mark(exe, out, arch, truth, TABLE[lib.split("@")[0]].own)


def unpack(path: str, folder: str) -> tuple[list[str], set[str]]:
    os.makedirs(folder, exist_ok=True)
    objs, names = [], set()
    for i, (_, body) in enumerate(archive.members(path)):
        if len(body) <= 20 or coff.machine(body) not in archive.MACHINE:
            continue
        found = {f.symbol for f in coff.functions(body)}
        if found:
            objs.append(f"{folder}/{i}.obj")
            names |= found
            with open(objs[-1], "wb") as fh:
                fh.write(body)
    return objs, names


def whole(exe: str, work: str, job: tuple[str, str], env: dict[str, str]):
    module, path = job
    place = os.path.normpath(path).split(os.sep)
    version = place[-2] if module == "wdf" else place[-4]
    out = f"{work}/img/{module}-{version}-{place[-1][:-4]}.dll"
    objs, names = unpack(path, out + ".objs")
    truth = link_msvc(["/NODEFAULTLIB", *objs], out, "x64", env)
    truth = {va: syms for va, syms in truth.items() if syms & names}
    return module, version, *mark(exe, out, "x64", truth, kernel.WDK[module].own)


def mark(exe: str, out: str, arch: str, truth: dict[int, set[str]], own: str):
    if not truth or not os.path.isfile(out):
        return None, [], set()
    human = coff.readable(set().union(*truth.values()), arch == "x86", FILT)
    truth = {va: {harvest.tidy(human[s]) for s in syms} for va, syms in truth.items()}
    answer = named(exe, out)
    if not answer:
        return None, [], set()
    names, found = answer
    tally, wrong, bad = Counter(), [], {}
    for va, syms in truth.items():
        if any(re.fullmatch(own, s) for s in syms):
            tally["own"] += 1
            tally["found"] += va in found
            tally["named"] += names.get(va, "") in syms
    for va, name in names.items():
        if name in SIGS and name not in truth.get(va, ()):
            bad[va] = name
            wrong.append((name, " / ".join(sorted(truth.get(va, {f"nothing at {va:x}"})))))
    return tally, wrong, culprits(out, bad)


def clean(exe: str, files: list[str]) -> set[str]:
    drop = set()
    with ThreadPoolExecutor(4) as pool:
        for path, answer in zip(files, pool.map(lambda f: named(exe, f), files)):
            if not answer:
                sys.exit(f"cannot open {path}")
            names, found = answer
            bad = [(va, n) for va, n in sorted(names.items()) if n in SIGS]
            drop |= culprits(path, dict(bad))
            print(f"{os.path.basename(path)}: {len(found)} functions, {len(bad)} library names")
            for va, name in bad:
                print(f"    {va:x} {name} ({SIGS[name]})")
    return drop


def finish(drop: set[str], path: str, why: str) -> int:
    if drop and path:
        with open(path, "a", encoding="ascii", newline="\n") as fh:
            fh.writelines(f"{p} # {why}\n" for p in sorted(drop))
    return 1 if drop else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("work")
    ap.add_argument("exe")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--final", action="store_true", help="the settings nothing was tuned on")
    ap.add_argument("--drop", default="", help="append the patterns that were wrong to a file")
    ap.add_argument("--only", default="")
    ap.add_argument("--wdk", action="store_true", help="the WDK's libraries, each linked whole")
    ap.add_argument("--clean", nargs="*", default=[])
    ap.add_argument("--sigs", default="", help="a file to load over the built in set")
    args = ap.parse_args()
    exe, work = os.path.abspath(args.exe), os.path.abspath(args.work).replace("\\", "/")
    here = os.path.dirname(os.path.abspath(__file__))
    files = [args.sigs] if args.sigs else sorted(glob.glob(f"{here}/../flirt/*-x??.sig"))
    if args.clean:  # every program holds a piece of its compiler's runtime
        files = [f for f in files if "runtime" not in os.path.basename(f)]
    for f in files:
        with open(f, encoding="ascii") as fh:
            for name, module, pat in (ln.split(" : ") for ln in fh if ln[0] != "#"):
                if args.clean and module == "kcrt":
                    continue
                SIGS[name] = module
                PATS.setdefault(name, []).append(pat.strip())
    if args.sigs:
        EXTRA.append(os.path.abspath(args.sigs))
    if args.clean:
        return finish(clean(exe, args.clean), args.drop, "named a function in a clean file")
    only = set(filter(None, args.only.split(",")))
    dirs = [d.replace("\\", "/") for d in sorted(glob.glob(work + "/obj/*/*"))
            if args.all or d.rsplit("-", 1)[-1] in (FINAL if args.final else HELD)]
    dirs = [d for d in dirs if not only or d.split("/")[-2].split("@")[0] in only]
    dirs = [d for d in dirs if d.split("/")[-2] in TABLE[
        d.split("/")[-2].split("@")[0]].variants(d.split("/")[-2].split("@")[0])]
    work_on, jobs = check, dirs
    if args.wdk:
        os.makedirs(work + "/img", exist_ok=True)
        work_on, jobs = whole, [(m, p) for m, lib in kernel.WDK.items()
                                for p in archive.find(lib.files, "x64", work)]
    env = build.msvc_env()
    total, wrongs, drop = defaultdict(Counter), Counter(), set()
    with ThreadPoolExecutor(8) as pool:
        for lib, cfg, tally, wrong, bad in pool.map(lambda d: work_on(exe, work, d, env), jobs):
            if tally is None:
                print(f"{lib} {cfg}: no image to read")
                continue
            drop |= bad
            tally["wrong"] = len(wrong)
            total[lib.split("@")[0], cfg].update(tally)
            wrongs.update((lib, *w) for w in wrong)
    print(f"{'library':11} {'setting':11} {'functions':>9} {'found':>7} {'named':>7} {'wrong':>6}")
    for (lib, cfg), t in sorted(total.items()):
        print(f"{lib:11} {cfg:11} {t['own']:9} {t['found']:7} {t['named']:7} {t['wrong']:6}")
    for (lib, name, real), n in wrongs.most_common(60):
        print(f"wrong {lib}: said {name}, is {real[:150]} ({n})")
    return finish(drop, args.drop, "gave a held out build a wrong name")


if __name__ == "__main__":
    sys.exit(main())
