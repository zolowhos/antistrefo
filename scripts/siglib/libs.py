#!/usr/bin/env python3
# libs.py - which libraries get signatures, how each one is compiled, and what it owns.
# Module: tool (Python 3).
# Owns: the library table, the version tags, the compiler settings and the name filter.
# Depends: stdlib only. Nothing is downloaded here; docs/flirt-signatures.md says how.
"""One row per library. A name outside `own` is somebody else's code and is never kept."""
from __future__ import annotations

from dataclasses import dataclass

# Settings a signature is made from. Od and Dbg are here because a hooking library is
# often linked as a debug build, and Detours' own Makefile compiles with /Od.
MSVC = {
    "O2": "/O2 /Oi /Gy /MD",
    "GL": "/O2 /Oi /Gy /MD /GL",  # what a Visual Studio project's Release build does
    "O2nogs": "/O2 /Oi /Gy /MD /GS-",
    "O1": "/O1 /Oi /Gy /MT",
    "Od": "/Od /Gy /MT",
    "Dbg": "/Od /RTC1 /MDd",
}
# One section per function makes the assembler leave a relocation on every call between
# two of them, and changes no other byte.
GCC = {k: f"{v} -ffunction-sections" for k, v in
       {"gO2": "-O2", "gO3": "-O3", "gOs": "-Os"}.items()}

# Settings that no signature is made from. They exist so that verify.py can ask what the
# set does on a build it has not seen, which is the only question a reader cares about.
#
# A pattern that misfires on the first group goes to drop.txt, which spends that group: it
# can no longer say how good the set is. The last group is only ever used to report. It has
# been: the docs give what it said the first time, and what it caught went to drop.txt after
# that, so the next number needs settings of its own here.
HELD_OUT = {
    "hGL": "/O2 /Ob3 /Gy /MT /GL /guard:cf",
    "hCF": "/O2 /Ob3 /Gy /MT /guard:cf /fp:fast",
    # These three were the last group once. A rule in forward.py came out of reading what
    # they got wrong, so they are spent as well.
    "fO2": "/O2 /Ob2 /Oi /Gy /MT /GS- /Gw /fp:fast /DNDEBUG",
    "fGL": "/O1 /Ob2 /Oi /Gy /MD /GL /DNDEBUG",
}
HELD_OUT_GCC = {
    "gO2arch": "-O2 -march=x86-64-v3 -fno-plt",
    "gfO2": "-O2 -fomit-frame-pointer -fno-stack-protector -DNDEBUG",
}
FINAL = {
    "rO2": "/O2 /Ob1 /Oi /Gy /MT /Gw /Zc:inline /DNDEBUG",
    "rGL": "/O2 /Ob2 /Oi /Gy /MT /GL /Gw /DNDEBUG",
}
FINAL_GCC = {"grO3": "-O3 -mtune=haswell -fno-strict-aliasing -DNDEBUG"}

ZYDIS_INC = ["zydis/include", "zydis/src", "zycore/include"]
ZYDIS_DEF = "ZYDIS_STATIC_BUILD ZYCORE_STATIC_BUILD"
ZYCORE = {"zydis@v4.0.0": "zycore@v1.4.1", "zydis@v4.1.0": "zycore@v1.5.0"}


@dataclass
class Lib:
    """How to compile one library, and which of the symbols in it are its own."""

    src: list[str]
    inc: list[str]
    own: str  # a regular expression over the demangled name
    module: str = ""
    defs: str = ""
    x64: str = ""  # extra definitions for one architecture
    x86: str = ""
    gdefs: str = ""  # and for GCC, where a configure script would have found them
    gdefs64: str = ""
    gfiles: tuple[tuple[str, str], ...] = ()  # GCC flags for the files a pattern matches
    flag86: str = ""  # an MSVC flag the project sets that only 32 bit code shows
    lang: str = ""  # the MSVC language flag
    pre: str = ""  # a header forced in, for a project that uses a precompiled one
    skip: str = r"(?!)"  # source files left out
    skip64: str = r"(?!)"
    skip86: str = r"(?!)"
    gcc: bool = False
    tags: tuple[str, ...] = ()  # older releases, each compiled from its own checkout
    inside: tuple[str, ...] = ()  # projects that carry their own copy of this one
    head: bool = True  # false when only the carried copies compile
    root: str = ""  # where the sources are, when that is not <work>/src/<name>
    cfgs: tuple[str, ...] = tuple(MSVC)
    cfgs86: tuple[str, ...] = ()  # the same ones when empty
    gcfgs: tuple[str, ...] = tuple(GCC)
    kernel: bool = False

    def settings(self, arch: str) -> tuple[str, ...]:
        return self.cfgs86 if arch == "x86" and self.cfgs86 else self.cfgs

    def variants(self, name: str) -> list[str]:
        """The directory names build.py uses: the clone, its tags and the carried copies."""
        return [name] * self.head + [f"{name}@{x}" for x in self.tags + self.inside]


def bundled(root: str) -> list[str]:
    """The include paths of the Zydis, asmjit and asmtk copies a project carries."""
    return [f"{root}/zydis/include", f"{root}/zydis/src",
            f"{root}/zydis/dependencies/zycore/include", f"{root}/asmjit/src",
            f"{root}/asmjit", f"{root}/asmtk/src", f"{root}/asmtk"]


ASM_DEF = "ASMJIT_STATIC ASMTK_STATIC ASMJIT_EMBED"

HOOKS = {
    "minhook": Lib(["src/*.c", "src/hde/*.c"], ["minhook/include"],
                   r"MH_\w+|hde(32|64)_disasm|(Initialize|Uninitialize)Buffer|AllocateBuffer"
                   r"|FreeBuffer|IsExecutableAddress|CreateTrampolineFunction|GetMemoryBlock"
                   r"|FindHookEntry|EnableHookLL|EnableAllHooksLL|EnterSpinLock|LeaveSpinLock"
                   r"|EnumerateThreads|ProcessThreadIPs|FindOldIP|FindNewIP|AddHookEntry"
                   r"|DeleteHookEntry|QueueHook|FindNextFreeRegion|FindPrevFreeRegion"
                   r"|IsCodePadding|Freeze|Unfreeze|EnableHook",
                   skip64=r"hde32\.c", skip86=r"hde64\.c", gcc=True, tags=("v1.3.3", "v1.3.4")),
    "detours": Lib(["src/*.cpp"], ["detours/src"],
                   r"Detour\w+|detour_\w+|CDetour\w+(::~?\w+)+|C(Image|Byteway|ImageData|"
                   r"ImageImport\w+)(::~?\w+)+|Detour(::~?\w+)+|(Load|Enum|Read|Write|Find|"
                   r"Update|Record|Replace)\w+|IsWow64ProcessHelper|FillProcThread\w+"
                   r"|(Alloc|Free)ExeHelper|GetPayloadSectionFromModule",
                   defs="WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x501",
                   x64="DETOURS_X64 DETOURS_64BIT", x86="DETOURS_X86 DETOURS_32BIT",
                   skip=r"uimports\.cpp", tags=("v4.0.1",)),
    "polyhook2": Lib(["sources/*.cpp"], ["polyhook2", *bundled("polyhook2")],
                     r"PLH::(?!Test|StackCanary|Effect).+",
                     defs=f"{ZYDIS_DEF} {ASM_DEF} POLYHOOK2_OS_WINDOWS",
                     x64="POLYHOOK2_ARCH_X64", x86="POLYHOOK2_ARCH_X86", lang="/std:c++20",
                     skip=r"Test\w+\.cpp|StackCanary\.cpp", skip64=r"x86Detour\.cpp",
                     skip86=r"x64Detour\.cpp"),
    "dynohook": Lib(["src/**/*.cpp"], ["gen/dynohook", "dynohook/include", "dynohook/src",
                                       "dynohook", *bundled("dynohook")],
                    # Get only returns a function-local static, as hundreds of others do.
                    r"dyno::(?!Effect|StackCanary|test|IHookManager::Get$).+",
                    defs=f"{ZYDIS_DEF} {ASM_DEF} DYNO_PLATFORM_WINDOWS DYNO_PLATFORM_MSVC NOMINMAX",
                    x64="DYNO_ARCH_X86=64", x86="DYNO_ARCH_X86=32", lang="/std:c++20",
                    pre="dynohook/src/pch.h", skip=r"src/tests/", skip64=r"/x86_", skip86=r"/x64_"),
    "safetyhook": Lib(["src/*.cpp"], ["safetyhook/include", *ZYDIS_INC],
                      r"(safetyhook::|SafetyHook).+", defs=ZYDIS_DEF, lang="/std:c++latest",
                      skip=r"os\.linux", tags=("v0.6.9", "v0.7.0")),
    "easyhook": Lib(["DriverShared/**/*.c", "EasyHookDll/**/*.c", "EasyHookDll/**/*.cpp"],
                    ["easyhook/DriverShared", "easyhook/DriverShared/Disassembler",
                     "easyhook/EasyHookDll", "easyhook/Public"],
                    r"(Lh|Rh|Rtl|Db|Rtl|Gac|Ac|Easy|Hook|ud_|DetourBarrier|Relocate|Barrier"
                    r"|Release\w*Lock|Acquire\w*Lock|Is\w*Thread|TlsGet|TlsAdd|GetRemote|Complete|decode_"
                    r"|gen_op|opr_|eff_adr|inp_|resolve_|TestFunc|GetTrampoline|ReleaseTest"
                    r"|ReleaseSelf)\w+",
                    defs="WIN32 _WINDOWS _USRDLL EASYHOOK_EXPORTS UNICODE _UNICODE",
                    flag86="/Gz"),
    "funchook": Lib(["src/funchook.c", "src/arch_x86.c", "src/disasm_Zydis.c",
                     "src/os_windows.c"],
                    ["gen/funchook", "funchook/include", "funchook/src",
                     "zydis@v4.1.0/include", "zydis@v4.1.0/src", "zycore@v1.5.0/include"],
                    r"funchook\w*|(alloc|get|protect|unprotect)_\w+|to_errmsg|handle_rip_relative"
                    r"|flush_instruction_cache", defs=ZYDIS_DEF, x64="SIZEOF_VOID_P=8", x86="SIZEOF_VOID_P=4",
                    gcc=True),
    "subhook": Lib(["subhook.c"], ["subhook"], r"subhook\w*", defs="SUBHOOK_STATIC", gcc=True),
    "hooklib": Lib(["HookLib/HookLib/*.c"], ["hooklib/HookLib/HookLib", *ZYDIS_INC],
                   r"(hook|unhook|multiHook|multiUnhook|relocate|isHook|alloc|makeRel|buildTr"
                   r"|allocateTr|Hook|apply|perform|fixup|lookup|forEach|beginHook|endHook|writeTo"
                   r"|writeJump|protect|unprotect|findRel|calcNew|unlinkHook|multi)\w*", defs=ZYDIS_DEF, lang="/std:clatest"),
    "kiero": Lib(["kiero.cpp"], ["kiero"], r"kiero::\w+.*",
                 defs="KIERO_INCLUDE_D3D9=1 KIERO_INCLUDE_D3D11=1 KIERO_INCLUDE_D3D12=1"),
    "blackbone": Lib(["src/BlackBone/**/*.cpp"],
                     ["blackbone/src", "blackbone/src/BlackBone", "blackbone/src/3rd_party",
                      "blackbone/src/3rd_party/DIA"], r"blackbone::.+",
                     defs="BLACKBONE_STATIC UNICODE _UNICODE WIN32_LEAN_AND_MEAN",
                     lang="/std:c++20", cfgs=("O2", "GL", "Dbg")),
}

# These are large and are nearly always linked as a release build, so they get fewer
# settings than the hooking libraries do.
PLAIN = {"cfgs": ("O2", "GL"), "cfgs86": ("O2",), "gcfgs": ("gO2",)}

# A plain C library whose static functions have ordinary names. What a header brought in
# from the C runtime or Windows is the only thing in its objects that is not its own.
CLIB = (r"(?!__|Rtl[A-Z]|_v|_s|_f|_w|_get|_set|v?f?s?n?w?_?(printf|scanf)"
        r"|(vf|vs|vsn|f|s|sn)printf)\w+")

COMMON = {
    "zydis": Lib(["src/*.c"], ZYDIS_INC, r"_?(Zydis|Zyan|Zycore)\w+",
                 defs=ZYDIS_DEF, gcc=True, tags=("v4.0.0", "v4.1.0"),
                 inside=("polyhook2", "dynohook"), **PLAIN),
    "asmjit": Lib(["asmjit/**/*.cpp", "src/asmjit/**/*.cpp"], ["asmjit", "asmjit/src"],
                  r"asmjit::.+", defs="ASMJIT_STATIC", lang="/std:c++20",
                  skip=r"_test|/ujit/|/arm/|/asmtk/|/test/", inside=("polyhook2", "dynohook"),
                  **PLAIN),
    "asmtk": Lib(["src/asmtk/*.cpp", "asmtk/*.cpp"],
                 ["asmtk/src", "asmtk", "asmjit", "asmjit/src"], r"asmtk::.+",
                 defs="ASMJIT_STATIC ASMTK_STATIC", lang="/std:c++20", head=False,
                 inside=("polyhook2", "dynohook"), **PLAIN),
    "imgui": Lib(["imgui*.cpp", "backends/imgui_impl_win32.cpp", "backends/imgui_impl_dx9.cpp",
                  "backends/imgui_impl_dx1[12].cpp"], ["imgui", "imgui/backends"],
                 r"(ImGui::|ImGui_Impl|Im[A-Z]\w+(::|$)|stb(tt|rp|_)).*", gcc=True,
                 tags=("v1.89.9", "v1.90.9", "v1.91.9b"), **PLAIN),
    "zlib": Lib(["*.c"], ["zlib"],
                CLIB,
                gcc=True, tags=("v1.2.11", "v1.2.13", "v1.3.1"), **PLAIN),
    "lua": Lib(["*.c"], ["lua"], CLIB, gcc=True, head=False,
               skip=r"/(onelua|ltests|lua|luac|print)\.c$",
               tags=("v5.1.1", "v5.3.6", "v5.4.6"), **PLAIN),
}


@dataclass
class Archive:
    """A library that is already compiled: which files hold it and which names are its own."""

    files: tuple[str, ...]  # see archive.find
    own: str = r".*"
    whole: int = 0


# The C++ templates, which no library file holds: each program compiles its own copies.
# How little that carries over to another compiler version is in docs/flirt-signatures.md, so
# only the settings that programs ship with are worth their size.
TEMPLATES = {"stl": Lib(["stl.cpp"], [], r"(std|__gnu_cxx|stdext)::.+", lang="/std:c++17", gcc=True,
                        cfgs=("O2", "GL", "O1", "Dbg"), gcfgs=("gO2", "gO3"))}

# What a compiler puts into every program it links. The static parts of msvcrt.lib and
# ucrt.lib are in programs that use the runtime DLLs too: entry points, the /GS and SEH
# helpers, thread safe statics.
RUNTIME = {
    "vcruntime": Archive(("vc:libcmt", "vc:libvcruntime", "vc:msvcrt", "vc:msvcrtd", "vc:libcmtd",
                          "vc:libvcruntimed", "vc:delayimp", "vc:comsuppw")),
    "ucrt": Archive(("sdk:libucrt", "sdk:ucrt")),
    "msvcp": Archive(("vc:libcpmt", "vc:msvcprt")),
    "concrt": Archive(("vc:libconcrt",)),
    "mingw": Archive(("gcc:libmingw*.a", "gcc:libmsvcrt.a", "gcc:libucrt.a", "gcc:*crt*.o",
                      "gcc:gcc/*/*/libgcc.a", "gcc:gcc/*/*/libgcc_eh.a", "gcc:gcc/*/*/crt*.o",
                      "gcc:libwinpthread.a")),
    # The one left out only returns a function-local static, as hundreds of others do.
    "libstdcxx": Archive(("gcc:libstdc++.a", "gcc:libsupc++.a"), r"(?!.*::_M_get_mutex$).*"),
}
CRYPTO = {
    "openssl": Archive(("gcc:libcrypto.a", "gcc:libssl.a")),
    "gmp": Archive(("gcc:libgmp.a",)),
    "bzip2": Archive(("gcc:libbz2.a",)),
    "lzma": Archive(("gcc:liblzma.a",)),
    "zstd": Archive(("gcc:libzstd.a",)),
    "brotli": Archive(("gcc:libbrotli*.a",)),
    "xxhash": Archive(("gcc:libxxhash.a",)),
}
