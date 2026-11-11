#!/usr/bin/env python3
# ida_export.py - the IDA 9.4 headless command. This script does not launch IDA.
# Module: tool (Python 3).
# Owns: the command line a person would pass to idat.exe. It is not executed here.
# Depends: none. Running IDA waits for a separate yes.
"""Print the IDA 9.4 headless export command and exit. IDA is not started."""
from __future__ import annotations

import argparse
import os
import sys


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binary")
    ap.add_argument("--idat", default="idat.exe")
    args = ap.parse_args()
    out = os.path.splitext(args.binary)[0] + ".ida.json"
    script = os.path.join(os.path.dirname(__file__), "ida_dump.py")
    cmd = [args.idat, "-A", f"-S{script}", f"-L{out}.log", args.binary]
    print("not run:", " ".join(cmd))
    print(f"export path would be {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
