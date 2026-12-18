# scorer.py - pinned DecBench scorer adapter for individual binary/VA targets.
# Module: tool (Python 3).
# Owns: scoring environment checks and official per-function metric calls.
# Depends: pinned DecBench, Rust Joern, GCC, and the scoring-only tree.
from __future__ import annotations

import importlib.metadata
import math
import os
import platform
import shutil
import subprocess
import tarfile
from pathlib import Path

from harness import (
    ANON, BENIGN, DATASET, EVALUATOR, EVALUATOR_ARCHIVE_SHA, EVALUATOR_TREE, GCC_BUILD, GCC_VERSION,
    JOERN, JOERN_ARCHIVE_SHA, JOERN_TREE, KIT_SHA, MANIFEST_SHA, binary_key,
    load_held, parse_addr, read_json, sha256, target_key, verify,
)

METRICS = ("ged", "byte_match", "type_match")


def verify_checkout(root: Path, revision: str, tree: str, name: str, digest: str) -> None:
    if (root / ".git").exists():
        actual = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD", "HEAD^{tree}"], text=True,
        ).splitlines()
        dirty = subprocess.check_output(
            ["git", "-C", str(root), "status", "--porcelain"], text=True,
        )
        if actual != [revision, tree] or dirty:
            raise ValueError(f"{root}: expected clean checkout at commit {revision}, tree {tree}")
        return
    archive = verify(root.parent / (name + ".tar.gz"), digest)
    prefixes = ("decbench/",) if name == "decbench" else ("python/rust_joern/",)
    with tarfile.open(archive, "r:gz") as tar:
        expected = set()
        for member in tar:
            rel = member.name.partition("/")[2]
            if member.isfile() and rel.startswith(prefixes) and rel.endswith(".py"):
                expected.add(rel)
                if (root / rel).read_bytes() != tar.extractfile(member).read():
                    raise ValueError(f"{root / rel}: differs from pinned archive")
        actual = {p.relative_to(root).as_posix() for prefix in prefixes
                  for p in (root / prefix).rglob("*.py")}
        if not expected or actual != expected:
            raise ValueError(f"{root}: package files differ from pinned archive")


def toolchain() -> dict:
    import decbench
    import rust_joern

    dec_root = Path(decbench.__file__).resolve().parents[1]
    joern_root = Path(rust_joern.__file__).resolve().parents[2]
    verify_checkout(dec_root, EVALUATOR, EVALUATOR_TREE, "decbench", EVALUATOR_ARCHIVE_SHA)
    verify_checkout(joern_root, JOERN, JOERN_TREE, "rust-joern", JOERN_ARCHIVE_SHA)
    lib = Path(os.environ.get(
        "RUST_JOERN_LIBRARY", str(joern_root / "target/release/librust_joern.so"),
    )).resolve()
    os.environ["RUST_JOERN_LIBRARY"] = str(lib)
    os.environ["DECBENCH_NO_CACHE"] = "1"  # upstream metric cache doesn't key the GCC version
    gcc = shutil.which("gcc")
    if gcc is None:
        raise ValueError("pinned GCC executable named gcc must be first on PATH")
    gcc_banner = subprocess.check_output([gcc, "--version"], text=True).splitlines()[0]
    version = subprocess.check_output([gcc, "-dumpfullversion"], text=True).strip()
    if version != GCC_VERSION or GCC_BUILD not in gcc_banner:
        raise ValueError(f"expected GCC {GCC_VERSION} ({GCC_BUILD}) on PATH, found {gcc_banner}")
    dependencies = ("pyelftools", "pydantic", "networkx", "tree-sitter", "tree-sitter-c",
                    "cfgutils", "numpy", "scipy", "capstone", "orjson")
    return {
        "evaluator": EVALUATOR, "evaluator_tree": EVALUATOR_TREE, "rust_joern": JOERN,
        "rust_joern_library_sha256": sha256(lib), "gcc_banner": gcc_banner,
        "gcc_sha256": sha256(Path(gcc)), "python": platform.python_version(),
        "python_dependencies": {d: importlib.metadata.version(d) for d in dependencies},
        "ged_max_nodes": os.environ.get("DECBENCH_GED_MAX_NODES") or "200",
    }


def tree_targets(tree: Path, allow_held: bool) -> tuple[dict, list[dict]]:
    data = read_json(tree / "targets.json")
    if (data.get("dataset_revision"), data.get("kit_sha256"), data.get("manifest_sha256")) != (
        DATASET, KIT_SHA, MANIFEST_SHA,
    ):
        raise ValueError("score tree provenance does not match the pinned sample set")
    split = data["split"]
    if split != "development" and not (allow_held and split == "held-out"):
        raise ValueError("held-out scoring requires --allow-held-out")
    rows = data["functions"]
    held = load_held()
    if any(r["project"] not in BENIGN or r["selection"] != "selected"
           or r["format"] != "ELF64-x86-64" or not ANON.fullmatch(r["anon"])
           or (r["project"] in held) != (split == "held-out") for r in rows):
        raise ValueError("target outside the declared benign split")
    if len({target_key(r) for r in rows}) != len(rows):
        raise ValueError("duplicate score target")
    return data, rows


def target_path(tree: Path, row: dict) -> Path:
    rel = Path("targets") / row["anon"] / (row["va"] + ".c")
    if row["body"] != rel.as_posix():
        raise ValueError("unexpected materialized body path")
    return verify(tree / rel, row["body_sha256"])


def reference_cfg(tree: Path, row: dict) -> dict:
    if "reference_error" in row:
        raise ValueError(row["reference_error"])
    project, opt, binary = binary_key(row)
    path = tree / opt / project / "source_cfgs" / f"{binary}.json"
    return read_json(verify(path, row["reference_cfg_sha256"]))["functions"][row["function"]]


def cfgs_for_target(tree: Path, row: dict, body_path: Path):
    from decbench.publish.cfg_export import rebuild_cfg
    from decbench.utils.cfg import extract_cfgs_from_source

    src = rebuild_cfg(reference_cfg(tree, row))
    ours = extract_cfgs_from_source(body_path, sanitize_decompiled=True, raise_on_error=True)
    return src, ours.get(row["function"])


def metric_value(data, perfect: float) -> dict:
    value = data.value if math.isfinite(data.value) and not data.metadata.get("skipped") else None
    return {"value": value, "perfect": value == perfect,
            "error": data.metadata.get("reason") or data.metadata.get("error")}


def ged_metric(func, source, ours) -> dict:
    from decbench.metrics.ged import GEDMetric

    return metric_value(GEDMetric().compute_for_function(func, source, ours), 0)


def run_metric(metric: str, func, tree: Path, row: dict, path: Path) -> dict:
    if metric == "ged":
        src, ours = cfgs_for_target(tree, row, path)
        return ged_metric(func, src, ours)
    project, opt, binary = binary_key(row)
    compiled = verify(tree / opt / project / "compiled" / binary, row["reference_binary_sha256"])
    if metric == "byte_match":
        from decbench.metrics.byte_match import ByteMatchMetric

        data = ByteMatchMetric().compute_for_function(func, original_binary_path=compiled)
        return dict(metric_value(data, 1), compilable=data.metadata.get("compilable"))
    from decbench.metrics.type_match import TypeMatchMetric
    from decbench.models.decompilation import DecompilationResult, DecompilerMetadata

    # This entry point resolves DWARF ground truth, including exact function addresses,
    # and selects the published fallback policy for producers without line maps.
    decomp = DecompilationResult(
        binary_path=compiled, binary_name=binary,
        decompiler=DecompilerMetadata(decompiler_name="antistrefo"),
        functions={func.name: func},
    )
    result = TypeMatchMetric().compute_for_binary(decomp)
    data = result.function_results.get(func.name)
    if data is None:
        return {"value": None, "perfect": False,
                "error": "; ".join(result.errors) or "no DWARF ground truth variables"}
    return dict(metric_value(data, 1), evidence=data.metadata.get("variable_match_evidence"))


def score_target(tree: Path, row: dict, metrics: tuple[str, ...]) -> dict:
    from decbench.models.decompilation import FunctionDecompilation

    result = {k: v for k, v in row.items() if k not in {"body", "body_sha256"}}
    result["metrics"] = values = {}
    if not row.get("body"):
        return result
    try:
        path = target_path(tree, row)
        text = path.read_text(encoding="utf-8")
        func = FunctionDecompilation(
            name=row["function"], address=parse_addr(row["va"]),
            decompiled_code=text, line_count=len(text.splitlines()),
        )
    except (OSError, ValueError, KeyError) as e:
        return dict(result, artifact_error=str(e))
    for metric in metrics:
        try:
            values[metric] = run_metric(metric, func, tree, row, path)
        except Exception as e:
            values[metric] = {"value": None, "perfect": False, "error": str(e)[:400]}
    return result
