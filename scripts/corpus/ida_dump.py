#!/usr/bin/env python3
# ida_dump.py - IDAPython export of function starts. Loaded by IDA, not by this repo.
# Module: tool (Python 3).
# Owns: the JSON file of function virtual addresses IDA already has.
# Depends: IDA 9.4. This file is not executed by the corpus runner.
"""Write <binary>.ida.json from inside IDA. Do not run this with the system Python."""
from __future__ import annotations

import json
import os


def main() -> None:
    import idaapi
    import idautils
    import idc

    path = idaapi.get_input_file_path()
    rows = [{"va": hex(ea), "name": idc.get_func_name(ea)} for ea in idautils.Functions()]
    out = os.path.splitext(path)[0] + ".ida.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"functions": rows}, f)
    idc.qexit(0)


if __name__ == "__main__":
    main()
