# decbench-reproducibility.md - pinned benign DecBench replay instructions.
# Module: docs (Markdown).
# Owns: provenance, run commands, and denominators for paired comparisons.
# Depends: scripts/decbench and the published DecBench sample set.

# Benign DecBench replay

The current harness is separate from the historical measurements in
[`decbench-notes.md`](decbench-notes.md). It does not submit results or
execute corpus binaries.

## Frozen inputs and tools

- Dataset: `noelo-lab/decbench-dataset` at
  `dde8aaec66446f09d1e873e49c0a9df674398490`. Under `configs/sample-set/`,
  `manifest.json` hashes to
  `cbed97a68bbec9f5604e9e174edb5ffbeb133bd277a2e213f79be8bceb4d45f1`
  and `function_results.json` hashes to
  `ec175f28f9a0ed61f49c2b4d04b515ea0c02cd51846d3217ef77650f78193a20`.
- [Stripped kit ZIP](https://huggingface.co/datasets/noelo-lab/decbench-dataset/resolve/dde8aaec66446f09d1e873e49c0a9df674398490/kits/decbench-evalkit-sample-set.zip):
  SHA-256 `d304a010e0b2527ccf723dd374f9328b1b3aa8c4ba9eb993420502a43a7ff799`.
  The kit embeds the SHA of an older manifest
  (`1e8d3a28810bd05ee40d1f30aa4ee159a425d00094214fe0847860d78239a7ba`).
  They are distinct releases, so do not equate their orderings or hashes.
- DecBench evaluator commit `991098685262a7577a9547bc5c102c583346bcdb`,
  tree `6d67482ff9fe1c34993dfd74bde274b6eefd1945`. Rust Joern commit
  `a8a22a970fc54931812b8b7d74239d3e4374f224`, built using Rust 1.90.0
  and `Cargo.lock`.
- On Linux x86-64, use GCC 11.4.0, Ubuntu build `11.4.0-1ubuntu1~22.04.3`,
  for scoring. This matches the producer recorded in the sample ELF's
  `.comment`. Put that binary on `PATH` under the name `gcc` used by the
  evaluator. The scorer records the actual compiler banner and executable
  SHA-256, native Joern library SHA-256, Python dependencies, and engine SHA.
  The run records the engine's CMake compiler separately when available.

Use Python 3.12. To set up the scoring environment with source archives:

```sh
# In a scratch directory outside the repo; requires Rustup and Graphviz headers.
dec=991098685262a7577a9547bc5c102c583346bcdb
rj=a8a22a970fc54931812b8b7d74239d3e4374f224
curl -fsSL "https://codeload.github.com/Noelo-Lab/decbench/tar.gz/$dec" -o decbench.tar.gz
curl -fsSL "https://codeload.github.com/Noelo-Lab/rust-joern/tar.gz/$rj" -o rust-joern.tar.gz
sha256sum -c <<'EOF'
a15ab733cda06c566325c28c0497512e68e729ff08f799e9a5e2446a39c12be7  decbench.tar.gz
e51f1f4ef391b85854e1007d0e29b90b55a60cf1685c1898fcf61173647f7cc8  rust-joern.tar.gz
EOF
tar -xf decbench.tar.gz
tar -xf rust-joern.tar.gz
rustup toolchain install 1.90.0 --profile minimal
cargo +1.90.0 build --manifest-path "rust-joern-$rj/Cargo.toml" --locked --release
python3.12 -m venv venv
venv/bin/python -m pip install -c /path/to/antistrefo/scripts/decbench/scorer-constraints.txt \
    -e "./decbench-$dec" -e "./rust-joern-$rj"
export PATH="/path/to/pinned-gcc-bin:$PATH"
export PY="$PWD/venv/bin/python"
```

Untouched Git checkouts at the same commit/tree are also supported. Archive
installs keep the original named `.tar.gz` files alongside the source
directories. The scorer validates the installed Python package sources
against the pinned archive; it fingerprints the compiled Joern library for
paired comparisons.

## Run and compare

From the Antistrefo checkout, with `KIT` set to the verified ZIP path and
`WORK` set to a scratch directory:

```sh
bench=scripts/decbench
python3 "$bench/run_kit.py" --zip "$KIT" --antistrefo /path/to/baseline/antistrefo \
    --out "$WORK/baseline"
"$PY" "$bench/materialize_tree.py" --run "$WORK/baseline" --tree "$WORK/base-tree" \
    --cache "$WORK/reference-cache"
"$PY" "$bench/dev_score.py" --tree "$WORK/base-tree" --out "$WORK/base.json" \
    --metric ged --metric byte_match --metric type_match

python3 "$bench/run_kit.py" --zip "$KIT" --antistrefo /path/to/candidate/antistrefo \
    --out "$WORK/candidate"
"$PY" "$bench/materialize_tree.py" --run "$WORK/candidate" --tree "$WORK/new-tree" \
    --cache "$WORK/reference-cache"
"$PY" "$bench/dev_score.py" --tree "$WORK/new-tree" --out "$WORK/new.json" \
    --metric ged --metric byte_match --metric type_match --baseline "$WORK/base.json"

"$PY" "$bench/ida_diff.py" --local "$WORK/new.json" --cache "$WORK/reference-cache"
"$PY" "$bench/ged_probe.py" --tree "$WORK/new-tree" \
    --project zlib --opt O0 --binary example64 --va 0x1068b
```

Use fresh run and tree directories for each engine. Pairing requires the same
binary/VA target set, references, metrics, and scorer fingerprints; a lost
perfect returns exit 1 after writing the paired result. Omitting `--metric`
scores GED only. `--limit` caps selected VA count (including misses), and is
for smoke tests. The default development split selects 127 of the kit's 250
targets: 84 are benign but not x86-64, 28 are benign x86-64 held out, and 11
are outside the benign project allowlist. The old 126-function development
count omitted an unavailable row. This is not a full-kit leaderboard score.

`run.json` retains all 250 entries and why each was selected, excluded, or
missed. Within a fresh per-binary temporary directory, the engine receives
only the authenticated stripped binary and one VA per invocation. Results
must have exit 0, `ok: true`, the exact returned VA, and a single real
definition. An absent, partial, or wrong-VA body is not wrapped into a stub.

On the grader side, `targets.json` retains every selected binary/VA even if
the engine fails, DWARF doesn't identify a unique officially selected name,
or a reference CFG is missing. The grader matches exact DWARF subprogram
entry VAs in the authenticated reference ELF, never `.c` body order. Its
per-target C files and evaluator-compatible `decompiled/` files contain
exactly the matched body. `sample_set_manifest.json` lists the named subset
the upstream evaluator can represent; use `targets.json` for the overall
denominator. `dev_score.py` calls the pinned evaluator's metrics per target;
compile rate is the evaluator's fixup compilability, not strict C conformance,
and Types uses its fallback when line/address evidence is unavailable.
Missing metric values are distinguished from scored non-perfect values.

Default commands neither extract nor open held-out bodies. For a held-out
run, explicitly pass `run_kit.py --split held-out --out HOLD_RUN`,
`materialize_tree.py --allow-held-out --run HOLD_RUN --tree HOLD_TREE
--cache HOLD_CACHE`, then `dev_score.py --allow-held-out --tree HOLD_TREE
--out HOLD_SCORES` with the same metrics. Use separate private output paths;
report held-out aggregates only. There is no malware opt-in.

Offline regression check (uses a freshly compiled, never-executed multi-target
fixture if `pyelftools`, `cc`, `nm`, and `strip` are installed):

```sh
"$PY" -m unittest discover -s scripts/decbench -p 'test_*.py' -v
```
