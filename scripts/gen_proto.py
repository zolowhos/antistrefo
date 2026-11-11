#!/usr/bin/env python3
# gen_proto.py - emit prototypes only from headers that are actually installed.
# Module: script (Python).
# Owns: the search for SDK, WDK, and CRT headers, and the skip when they are absent.
# Depends: the filesystem. It does not invent a prototype for a header it cannot read.
"""Look for Windows SDK, WDK, and CRT headers. Skip, and list, whatever is absent."""

import os
import sys

ROOTS = [
    os.environ.get("WindowsSdkDir", ""),
    r"C:\Program Files (x86)\Windows Kits\10\Include",
    r"C:\Program Files\Windows Kits\10\Include",
]
NAMES = ("ntddk.h", "wdm.h")
CRT = ("stdio.h", "stdlib.h")


def find_named(names):
    found = []
    for root in ROOTS:
        if not root or not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for name in names:
                if name in files:
                    found.append(os.path.join(dirpath, name))
            if len(found) >= len(names):
                return found
    return found


def main():
    sdk = find_named(NAMES)
    missing = [n for n in NAMES if not any(p.endswith(n) for p in sdk)]
    if missing:
        print("gen_proto: skipped, headers not installed: " + ", ".join(missing))
        print("gen_proto: no prototypes emitted")
        return 0
    for path in sdk:
        print("gen_proto: found " + path)
    print("gen_proto: no prototypes emitted; declarations were not extracted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
