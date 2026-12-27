#!/usr/bin/env python3
# kernel.py - what ends up in Windows drivers: the WDK's libraries and kernel mode projects.
# Module: tool (Python 3).
# Owns: which kernel libraries are read, and how the projects are compiled for a driver.
# Depends: libs.py and an installed WDK. Nothing is downloaded here.
from __future__ import annotations

import glob
import os

from libs import COMMON, ZYDIS_DEF, ZYDIS_INC, Archive, Lib

KITS = r"C:\Program Files (x86)\Windows Kits\10"

MSVC = {
    "O2": "/kernel /O2 /Oi /Gy /Zp8",
    "GL": "/kernel /Ox /Os /Oi /GF /Gy /Zp8 /GL",
    "O1": "/kernel /Ox /Os /Oi /GF /Gy /Zp8 /guard:cf /Qspectre",
    "Od": "/kernel /Od /Gy /Zp8",
}
UNSEEN = {
    "hGL": "/kernel /O2 /Ob3 /Gy /Zp8 /GL /guard:cf",
    "hCF": "/kernel /Ox /Os /Ob3 /Gy /Zp8 /GS- /guard:cf",
    "rO2": "/kernel /O2 /Ob1 /Oi /Gy /Zp8 /Gw /Qspectre",
    "rGL": "/kernel /O1 /Ob2 /Oi /Gy /Zp8 /GL /Gw",
}


def headers() -> list[str]:
    found = sorted(glob.glob(KITS + r"\Include\*\km"))
    if not found:
        return []
    root = os.path.dirname(found[-1])
    return [root + r"\km", root + r"\shared", root + r"\km\crt"]


WIN10 = "WINNT=1 _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A000000"
BUILD = {"x64": "_WIN64 _AMD64_ AMD64", "x86": "_X86_=1 i386=1 STD_CALL", "flag86": "/Gz",
         "cfgs": tuple(MSVC), "gcfgs": (), "kernel": True}

DRIVERS = {
    "blackbonedrv": Lib(["src/BlackBoneDrv/*.c"], [*headers(), "blackbone/src/BlackBoneDrv"],
                        r"BB\w+|Gen(Call|Prologue|Epilogue|Sync)\w*|\w*(Start|Stop)Processors"
                        r"|GetKernelBase|GetSSDT\w+|GetPTEForVA|AllocateInDiscardedMemory"
                        r"|Avl(Allocate|Compare|Free)|KernelApc\w+|InitializeDebuggerBlock"
                        r"|Ldr\w*Reloc\w*|Mi\w+Node\w*|ExpLookupHandleTableEntry",
                        defs=WIN10 + " _WIN10_", root="blackbone", skip86=r"\.c$", **BUILD),
    "hooklibdrv": Lib(["HookLib/HookLib/*.c"],
                      [*headers(), "hooklib/HookLib/HookLib", *ZYDIS_INC],
                      r"(?!_|Ke[A-Z]|Ps[A-Z])\w+", defs=f"{WIN10} {ZYDIS_DEF}", root="hooklib",
                      **BUILD),
    "zydisdrv": Lib(["src/*.c", "../zycore/src/*.c"], [*headers(), *ZYDIS_INC],
                    COMMON["zydis"].own, defs=f"{WIN10} {ZYDIS_DEF}", root="zydis", **BUILD),
}

WDK = {
    "kcrt": Archive(("km:libcntpr", "km:BufferOverflowK", "km:bufferoverflowfastfailk",
                     "km:BufferOverflowGDI", "km:ntoskrnl", "km:wdm", "km:win32k",
                     "km:storport")),
    "rdbss": Archive(("km:rdbsslib", "km:rxce"), r"_*Rx\w+", whole=64),
    "wdf": Archive(("kmdf:wdfdriverentry",)),
    "wdk": Archive(("km:ntstrsafe", "km:aux_klib", "km:wdmsec", "km:procgrp", "km:iointex",
                    "km:rtlver", "km:copysup", "km:lkmdtel", "km:volatileaccessk",
                    "km:umaccess", "km:displib", "km:usbdex", "km:kusbfnclasslib", "km:vhfkm",
                    "km:arbiter", "km:scsiwmi", "km:stdunk", "km:sdbus", "km:wmlkm")),
}
