# test_harness.py - pin DecBench selection, runtime validation, and exact VA joins.
# Module: tool (Python 3).
# Owns: offline unit tests and a two-target ELF integration fixture.
# Depends: unittest; optional pyelftools and native cc/nm/strip for the ELF fixture.
from __future__ import annotations

import argparse
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from definitions import rename_definition
from dev_score import compare, metrics_summary
from ged_probe import choose
from harness import DATASET, KIT_MANIFEST_SHA, KIT_PREFIX, KIT_SHA, selected_targets, sha256
from ida_diff import local_gaps, official_index
from materialize_tree import dwarf_addresses, for_target, unique_mapping, validate_run, write_artifacts
from run_kit import response_source, run_binary
from scorer import tree_targets


def result(va="0x1", ok=True, source="int f(void) { return 7; }", code=0):
    return subprocess.CompletedProcess([], code, json.dumps(dict(va=va, ok=ok, source=source)), "")


def row(binary="alpha", va="0x10", **kwargs):
    base = dict(project="zlib", opt="O0", binary=binary, va=va, function="fn",
                anon="bin_040.elf", status="ok", selection="selected", format="ELF64-x86-64")
    return base | kwargs


class HarnessTests(unittest.TestCase):
    def test_strict_engine_response(self):
        self.assertIn("int sub_1(void) { return 7; }", response_source(result(), 1))
        for kwargs in ({"va": "0x2"}, {"va": True}, {"ok": 1}, {"ok": False}, {"code": 4},
                       {"source": "int f(void);"}, {"source": "/* int f(void) { } */ return 0;"},
                       {"source": "if (x) { return x; }"},
                       {"source": "int f() { return 1; } int g() { return 2; }"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                response_source(result(**kwargs), 1)

    def test_lexical_rename(self):
        code = ('/* fake() {} */\n__attribute__((nocf_check))\n'
                'int *f(int n) { puts("} f(x)"); return f(n); }')
        got = rename_definition(code, "sub_1")
        self.assertIn('int *sub_1(int n) { puts("} f(x)"); return sub_1(n); }', got)
        self.assertIn("/* fake() {} */", got)
        self.assertIn("__attribute__((nocf_check))", got)

    def test_selection_accounts_for_exclusions_and_limit(self):
        p = {}
        meta = {}
        for i, project in enumerate(("mirai", "shadow", "zlib", "kmod", "nuttx")):
            anon = f"bin_{i:03}.elf"
            p[anon] = ["0xab", "0xcd"]
            meta[anon] = dict(project=project, opt="O0", binary=anon, sha256_stripped="...",
                              format="ELF32-ARM" if project == "nuttx" else "ELF64-x86-64")
        kit = dict(dataset="sample-set", manifest_sha256=KIT_MANIFEST_SHA, public=p, private=meta)
        rows = selected_targets(kit, "development", 1)
        self.assertEqual([r["selection"] for r in rows], [
            "excluded_project", "excluded_project", "excluded_split", "excluded_split",
            "selected", "excluded_limit", "excluded_limit", "excluded_limit",
            "excluded_arch", "excluded_arch",
        ])
        self.assertEqual([r["project"] for r in selected_targets(kit, "held-out", 0)
                          if r["selection"] == "selected"], ["shadow", "shadow"])

    def test_default_split_never_reads_held_out_targets(self):
        data = dict(schema="antistrefo/decbench-run/2", kit_sha256=KIT_SHA,
                    dataset_revision=DATASET, split="held-out", functions=[])
        with self.assertRaisesRegex(ValueError, "held-out materialization"):
            validate_run(data, False)
        with tempfile.TemporaryDirectory() as work:
            from harness import MANIFEST_SHA, write_json

            path = Path(work)
            write_json(path / "targets.json", data | {"manifest_sha256": MANIFEST_SHA})
            with self.assertRaisesRegex(ValueError, "held-out scoring"):
                tree_targets(path, False)

    def test_exact_joins_and_ambiguous_probe(self):
        a = row(metrics={"ged": {"value": 7, "perfect": False}})
        b = row("beta", metrics={"ged": {"value": 0, "perfect": True}})
        official = official_index({"groups": [
            dict(project="zlib", opt_level="O0", arch="x86-64", binary=r["binary"],
                 functions=[dict(function="fn", perfects={"ida": {"ged": True}})])
            for r in (a, b)
        ]})
        gaps, absent = local_gaps([a, b], official)
        self.assertEqual([(r["binary"], r["va"], r["our_ged"]) for r in gaps],
                         [("alpha", "0x10", 7)])
        self.assertEqual(absent, [])
        args = argparse.Namespace(project="zlib", opt="O0", binary=None, function="fn", va=None)
        with self.assertRaisesRegex(ValueError, "got 2"):
            choose([a, b], args)
        args.binary = "beta"
        self.assertIs(choose([a, b], args), b)
        self.assertEqual(unique_mapping({"a": {1}, "b": {1}, "c": {3, 4}, "d": {2}}), {2: "d"})

    def test_pair_uses_binary_and_va_and_keeps_miss(self):
        a = row(metrics={"ged": {"value": 0, "perfect": True}})
        b = row("beta", status="miss", metrics={})
        baseline = dict(split="development", dataset_revision=DATASET, kit_sha256=KIT_SHA,
                        manifest_sha256="manifest", tools={}, metrics=["ged"], functions=[a, b])
        broken = baseline | {"functions": [a | {"metrics": {}}, b]}
        self.assertEqual(compare(broken, baseline)["union"]["lost"], ["O0/zlib/alpha:0x10"])
        self.assertEqual(metrics_summary([a, b], ("ged",))["selected"], 2)
        with self.assertRaisesRegex(ValueError, "target set differs"):
            compare(baseline | {"functions": [a, b | {"va": "0x11"}]}, baseline)


def make_multifunction_elf(work: Path) -> tuple[Path, Path, dict[int, str]]:
    source, debug, stripped = work / "fixture.c", work / "fixture.so", work / "stripped.so"
    source.write_text(
        "static int zebra(void) { return 37; }\nstatic int apple(void) { return 41; }\n"
        "int use(void) { return zebra() - apple(); }\n", encoding="utf-8",
    )
    subprocess.run(["cc", "-g", "-O0", "-shared", "-fPIC", str(source), "-o", str(debug)],
                   check=True)
    subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(debug)], check=True)
    syms = [line.split() for line in subprocess.check_output(["nm", str(debug)], text=True).splitlines()]
    names = {int(parts[0], 16): parts[-1] for parts in syms if parts[-1] in {"zebra", "apple"}}
    return debug, stripped, names


@unittest.skipUnless(importlib.util.find_spec("elftools") and all(shutil.which(x) for x in
                     ("cc", "nm", "strip")), "requires pyelftools and native cc/nm/strip")
class ElfIntegration(unittest.TestCase):
    def test_two_targets_in_one_stripped_binary_use_exact_dwarf_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            debug, stripped, named = make_multifunction_elf(work)
            self.assertEqual(list(named.values()), ["apple", "zebra"])  # nm lists by name
            self.assertEqual([named[v] for v in sorted(named)], ["zebra", "apple"])
            mapping = unique_mapping(dwarf_addresses(debug, set(named.values()), set(named)))
            self.assertEqual(mapping, named)
            with self.assertRaisesRegex(ValueError, "no DWARF"):
                dwarf_addresses(stripped, set(named.values()), set(named))
            kit, run, exe, tree = work / "kit.zip", work / "run", work / "engine", work / "score"
            with zipfile.ZipFile(kit, "w") as archive:
                archive.write(stripped, KIT_PREFIX + "binaries/bin_040.elf")
            exe.write_text(
                "#!/usr/bin/env python3\nimport json, pathlib, sys\n"
                "_, cmd, binary, addr, option, engine = sys.argv\n"
                "assert (cmd,binary,option,engine) == ('decompile','bin_040.elf','--engine','new')\n"
                "assert [p.name for p in pathlib.Path('.').iterdir()] == [binary]\n"
                "assert b'.debug_info' not in pathlib.Path(binary).read_bytes()\n"
                "print(json.dumps(dict(ok=True, va=addr, source="
                "'int f(void) { return %d; }' % int(addr, 16))))\n", encoding="utf-8",
            )
            exe.chmod(0o755)
            targets = [row(va=hex(v), sha256_stripped=sha256(stripped)) for v in sorted(named)]
            engine_rows = run_binary(kit, exe, targets, run, 5)
            self.assertEqual([r["status"] for r in engine_rows], ["ok", "ok"])
            score_rows = [for_target(r, mapping, {"apple": {}, "zebra": {}}, run, tree)
                          for r in engine_rows]
            write_artifacts(tree, "fixture", score_rows, tree)
            combined = (tree / "decompiled/antistrefo_fixture.c").read_text(encoding="utf-8")
            for va, name in named.items():
                self.assertIn(f"// Function: {name} @ {hex(va)}\nint {name}(void) "
                              f"{{ return {va}; }}", combined)
            self.assertEqual(combined.count("// Function: "), 2)
            self.assertNotEqual(score_rows[0]["body"], score_rows[1]["body"])
            absent = for_target(engine_rows[0] | {"status": "miss"}, mapping, {}, run, tree)
            self.assertEqual(absent["function"], "zebra")
            self.assertNotIn("body", absent)


if __name__ == "__main__":
    unittest.main()
