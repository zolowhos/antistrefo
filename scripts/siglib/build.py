#!/usr/bin/env python3
# build.py - compile every library in libs.py, one object per source file and setting.
# Module: tool (Python 3).
# Owns: finding the compilers, checking out the tags, and the compile commands.
# Depends: git, MSVC with vcvars64.bat, optionally MinGW GCC. Sources are already cloned.
"""python scripts/siglib/build.py <work dir> [--only name,name] [--jobs n]

<work dir>/src/<library> holds one clone per library. Objects are written to
<work dir>/obj/<library>[@tag]/<arch>-<setting>/ and one that exists is not rebuilt.

A /GL object holds no machine code until the linker makes it. For that setting the
objects go to <work dir>/il, and what is kept is the native object the linker leaves for
its own next run, which has every function, name and relocation in it.
"""
from __future__ import annotations

import argparse
import dataclasses
import glob
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import coff
import cryptolibs
import kernel
import libs

VCVARS = r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat"
GCC_DIRS = {"x64": (r"C:\msys64\ucrt64\bin", r"C:\msys64\mingw64\bin"),
            "x86": (r"C:\msys64\mingw32\bin",)}


TABLE = {**libs.HOOKS, **libs.COMMON, **cryptolibs.CODECS, **libs.TEMPLATES,
         **kernel.DRIVERS}


def msvc_env() -> dict[str, str]:
    """The environment a developer prompt would have, or nothing without MSVC."""
    bats = sorted(glob.glob(VCVARS))
    if not bats:
        return {}
    env = dict(os.environ, VSCMD_SKIP_SENDTELEMETRY="1")
    out = subprocess.run(f'cmd /s /c ""{bats[-1]}" >nul 2>&1 && set"', env=env,
                         capture_output=True, text=True, errors="replace").stdout
    return {k.upper(): v for k, _, v in (ln.partition("=") for ln in out.splitlines()) if v}


def checkout(work: str, name: str, tag: str) -> None:
    """A tag's files beside the clone, so two versions never share a directory."""
    dst = f"{work}/src/{name}@{tag}"
    if os.path.isdir(dst):
        return
    tar = subprocess.run(["git", "-C", f"{work}/src/{name}", "archive", tag],
                         capture_output=True, check=True).stdout
    os.makedirs(dst)
    subprocess.run([r"C:\Windows\System32\tar.exe", "-xf", "-", "-C", dst], input=tar, check=True)


def gcc_env(arch: str) -> tuple[str, dict[str, str]]:
    """The compiler for one architecture, and an environment that finds its own DLLs."""
    where = next((d for d in GCC_DIRS[arch] if os.path.isfile(d + r"\gcc.exe")), "")
    path = where + os.pathsep + os.environ.get("PATH", "")
    return where and where + r"\gcc.exe", dict(os.environ, PATH=path)


def variants(work: str, name: str, lib: libs.Lib):
    """The library as cloned, each older release, then the copies other projects carry."""
    if lib.head:
        yield name, lib
    for tag in lib.tags:
        checkout(work, name, tag)
        full = f"{name}@{tag}"
        inc = [re.sub(rf"^{name}(?=/|$)", full, i) for i in lib.inc]
        core = libs.ZYCORE.get(full)  # Zydis and its support library move together
        if core:
            checkout(work, "zycore", core.split("@")[1])
            inc = [i.replace("zycore/", core + "/") for i in inc]
        yield full, dataclasses.replace(lib, inc=inc)
    for host in lib.inside:
        root = f"{host}/{name}"
        inc = [re.sub(r"^(asmjit|asmtk|zydis)(?=/|$)", rf"{host}/\1", i) for i in lib.inc]
        inc = [re.sub(r"^zycore/", f"{root}/dependencies/zycore/", i) for i in inc]
        yield f"{name}@{host}", dataclasses.replace(lib, inc=inc, root=root)


def sources(work: str, name: str, lib: libs.Lib, arch: str) -> list[str]:
    skip = re.compile("|".join((lib.skip, lib.skip64 if arch == "x64" else lib.skip86)))
    found = []
    for pat in lib.src:
        found += glob.glob(f"{work}/src/{lib.root or name}/{pat}", recursive=True)
    if name.split("@")[0] == "zydis":  # its support library is a second repository
        core = lib.root + "/dependencies/zycore" if lib.root else libs.ZYCORE.get(name, "zycore")
        found += glob.glob(f"{work}/src/{core}/src/**/*.c", recursive=True)
    return sorted({f.replace("\\", "/") for f in found if not skip.search(f.replace("\\", "/"))})


def place(work: str, path: str) -> str:
    """A path from the table: in a project's sources, or a header made for the build."""
    return path if os.path.isabs(path) else f"{work}/{'' if path[:4] == 'gen/' else 'src/'}{path}"


def command(tool: str, lib: libs.Lib, work: str, arch: str, flags: str, src: str, obj: str):
    extra = (lib.defs + " " + (lib.x64 if arch == "x64" else lib.x86)).split()
    inc = [place(work, i) for i in lib.inc]
    if tool.endswith("cl.exe"):
        cpp = src.endswith((".cpp", ".cc"))
        lang = [lib.lang] if lib.lang and cpp == ("c++" in lib.lang) else []
        return [tool, "/nologo", "/c", "/w", *flags.split(),
                *([lib.flag86] if lib.flag86 and arch == "x86" else []), *(["/EHsc"] if cpp else []), *lang,
                *["/D" + d for d in extra], *["/I" + i for i in inc],
                *(["/FI" + place(work, lib.pre)] if lib.pre else []), "/Fo" + obj, src]
    extra += (lib.gdefs + " " + (lib.gdefs64 if arch == "x64" else "")).split()
    own = [f for pat, more in lib.gfiles if re.search(pat, src) for f in more.split()]
    return [tool, "-c", "-w", *flags.split(), *own, *["-D" + d for d in extra],
            *["-I" + i for i in inc], "-o", obj, src]


def linker(env: dict[str, str], arch: str) -> str:
    """link.exe for one architecture, because LTCG runs the compiler beside it."""
    tool = shutil.which("link.exe", path=env.get("PATH", "")) or ""
    return re.sub(r"x64(?=\\link\.exe$)", "x86", tool, flags=re.I) if arch == "x86" else tool


def lib_env(env: dict[str, str], arch: str) -> dict[str, str]:
    return {**env, "LIB": env["LIB"].replace("\\x64", "\\x86")} if arch == "x86" else env


def publics(objs: list[str]) -> set[str]:
    names = set()
    for obj in objs:
        with open(obj, "rb") as fh:
            names.update(f.symbol for f in coff.functions(fh.read()) if f.public)
    return names


def ordinals(objs: list[str]) -> list[str]:
    """Export every public function by number, so it is kept and its name is not."""
    names = publics(objs)
    names = {re.sub(r"^_(?!.*@)", "", n) if objs and "/x86-" in objs[0] else n
             for n in names}  # the 32 bit linker puts that underscore back
    return [f'/EXPORT:"{n}",@{i},NONAME' for i, n in enumerate(sorted(names)[:60000], 1)]


def generate(work: str, name: str, arch: str, env: dict[str, str]) -> str:
    """Have the linker turn one library's /GL objects into a native one."""
    il = sorted(glob.glob(f"{work}/il/{name}/{arch}-GL/*.obj"))
    dst = f"{work}/obj/{name}/{arch}-GL"
    if not il or os.path.isfile(dst + "/all.obj"):
        return ""
    os.makedirs(dst, exist_ok=True)
    tmp = f"{work}/il/{name}/{arch}"
    names = ordinals(sorted(glob.glob(f"{work}/obj/{name}/{arch}-O2/*.obj")))
    with open(tmp + ".rsp", "w", encoding="utf-8") as fh:
        fh.write("\n".join([f'"{o}"' for o in il] + names))
    r = subprocess.run([linker(env, arch), "/NOLOGO", "/DLL", "/NOENTRY", "/FORCE",
                        "/LTCG:INCREMENTAL", "/OPT:REF,NOICF", f"/MACHINE:{arch}",
                        *(["/SAFESEH:NO"] if arch == "x86" else []), f"/LTCGOUT:{tmp}.iobj",
                        f"/OUT:{tmp}.dll", "kernel32.lib", "user32.lib", "advapi32.lib",
                        f"@{tmp}.rsp"], env=lib_env(env, arch), capture_output=True, text=True,
                       errors="replace")
    if not os.path.isfile(tmp + ".iobj"):
        return f"failed {name} {arch}-GL: {r.stdout[-200:]}"
    shutil.copyfile(tmp + ".iobj", dst + "/all.obj")
    return ""


def plan(work: str, only: set[str]):
    env = msvc_env()
    cl = shutil.which("cl.exe", path=env.get("PATH", "")) or ""
    gcc = {arch: gcc_env(arch) for arch in GCC_DIRS}
    os.makedirs(work + "/src/stl", exist_ok=True)
    shutil.copy(os.path.join(os.path.dirname(__file__), "stl.cpp"), work + "/src/stl")
    for base, row in TABLE.items():
        if only and base not in only:
            continue
        for name, lib in variants(work, base, row):
            sets = []
            made, unseen = ((kernel.MSVC, kernel.UNSEEN) if lib.kernel else
                            (libs.MSVC, {**libs.HELD_OUT, **libs.FINAL}))
            if cl:
                for arch in ("x64", "x86"):
                    tool = cl if arch == "x64" else re.sub(r"x64(?=\\cl\.exe$)", "x86", cl)
                    picked = {k: v for k, v in made.items() if k in lib.settings(arch)}
                    sets += [(arch, k, v, tool, env)
                             for k, v in {**picked, **unseen}.items()]
            for arch, (tool, genv) in gcc.items():
                if not tool or not lib.gcc:
                    continue
                picked = {k: v for k, v in libs.GCC.items() if k in lib.gcfgs}
                for k, v in {**picked, **libs.HELD_OUT_GCC, **libs.FINAL_GCC}.items():
                    if arch == "x86":
                        v = v.replace("x86-64-v3", "haswell")
                    sets.append((arch, k, v, tool, genv))
            for arch, cfg, flags, tool, e in sets:
                out = f"{work}/{'il' if cfg == 'GL' else 'obj'}/{name}/{arch}-{cfg}"
                for src in sources(work, name, lib, arch):
                    os.makedirs(out, exist_ok=True)
                    tail = src.split("/src/", 1)[1].split("/", 1)[1].replace("/", "_")
                    obj = f"{out}/{tail}.obj"
                    if not os.path.isfile(obj):
                        yield name, f"{arch}-{cfg}", src, command(tool, lib, work, arch, flags,
                                                                  src, obj), e


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("work")
    ap.add_argument("--only", default="")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    args = ap.parse_args()
    work = os.path.abspath(args.work).replace("\\", "/")

    def run(job):
        r = subprocess.run(job[3], env=job[4], cwd=work + "/obj", capture_output=True, text=True,
                           errors="replace")
        return job, r.returncode, r.stdout + r.stderr

    os.makedirs(work + "/obj", exist_ok=True)
    only = set(filter(None, args.only.split(",")))
    jobs = list(plan(work, only))
    failed: dict[tuple[str, str], list[str]] = {}
    with ThreadPoolExecutor(args.jobs) as pool:
        for job, rc, text in pool.map(run, jobs):
            if rc:
                why = next((ln for ln in text.splitlines() if "error" in ln), text[-200:])
                failed.setdefault((job[0], os.path.basename(job[2])), []).append(
                    f"{job[1]}: {why[-160:]}")
    env = msvc_env()
    ils = [d.replace("\\", "/").split("/")[-2:] for d in glob.glob(work + "/il/*/*-GL")]
    ils = [d for d in ils if not only or d[0].split("@")[0] in only]
    with ThreadPoolExecutor(max(1, args.jobs // 3)) as pool:
        for text in pool.map(lambda d: generate(work, d[0], d[1].split("-")[0], env), ils):
            if text:
                print(text)
    for (name, src), why in sorted(failed.items()):
        print(f"failed {name} {src} in {len(why)} settings; {why[0]}")
    print(f"compiled {len(jobs) - sum(map(len, failed.values()))} of {len(jobs)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
