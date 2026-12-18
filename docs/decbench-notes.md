# decbench-notes.md - failure classes from the DecBench sample-kit run.
# Module: docs (markdown).
# Owns: what the live x86-64 sample run showed, named by kit id and class.
# Depends: scripts/decbench/run_kit.py output. No expected source, no hand-fixed C.

# DecBench sample-kit notes

This page records historical runs. For current commands, pins, and matched
denominators, see [Benign DecBench replay](decbench-reproducibility.md).

Run: `python scripts/decbench/run_kit.py` against the published
`decbench-evalkit-sample-set` kit, engine `new`, addresses from
`functions.json` -> `public`. Only binaries whose header is x86-64 were kept
(PE machine `0x8664` or ELF `EM_X86_64`). ARM and 32-bit PE were skipped.
Binaries were never executed.

| slice | count |
| --- | ---: |
| kit targets | 250 |
| skipped (non-x86-64 header) | 95 |
| kept x86-64 | 155 |
| decompiled body written | 123 |
| miss (no recovered function at address) | 32 |
| packaged `.c` files | 123 |

`results.zip` lives under `scripts/decbench/out/` (gitignored). Partial coverage
is expected: skipped arches and misses score as missing on the kit side.

## Local DecBench score (155 x86-64 bodies)

Scored with DecBench `evaluate-tree` on a materialized sample-set tree
(published source CFGs + DWARF binaries under `out/score-tree/`). Command:

```
decbench evaluate-tree scripts/decbench/out/score-tree -d antistrefo \
  -m ged -m byte_match -m type_match
```

`type_match` scores unknown producers through its legacy path: ABI argument
position, then stack offset recovered from `var_<hex>` / `local_<hex>` names,
then exact name. A line-to-address map is not required for that path. Same-width
integer spellings match; pointer versus integer does not.

| metric | antistrefo now | IDA 9.2, same x86-64 functions |
| --- | ---: | ---: |
| Union | **28.4%** (44/155) | **23.2%** (35/151) |
| Structure (GED) | **25.3%** (39/154) | **20.7%** (31/150) |
| Types | **6.0%** (9/149) | **5.5%** (8/145) |
| Bytes | **3.2%** (5/155) | **2.6%** (4/151) |

Remeasured 2026-11-12 after Types/Bytes lift: `run_kit.py` then `evaluate-tree`
with ged/byte_match/type_match. Types and Bytes now beat IDA on the same
x86-64 slice; Union and GED stay ahead. Byte perfects: `stophandler`,
`spt_clearenv`, `grp_update` (usermod O0), `zlibCompileFlags`, `signal_restore`.
Held-out Union (numbers only): **2/28**.

Earlier after Phase 1 CFG: Union 25.2% (39/155), GED 22.7% (35/154), Types
3.4% (5/149), Bytes 0.6% (1/155). Earlier still: Union 16.8% (26/155), GED
14.3% (22/154).

Dev-set isomorphism gate (held-out excluded): `python scripts/decbench/dev_score.py`
baseline is **33/126** perfect (`out/dev_baseline.json`); post-lift live score
**36/126** with 0 losses vs that baseline. Probe one function with
`python scripts/decbench/ged_probe.py --project P --opt O0 --function NAME`.

Artifacts: `scripts/decbench/out/score-tree/scoreboard.toml` and
`function_results.json` (gitignored under `out/`).

On Windows, the editable DecBench under `out/decbench-src` must recompile ELF
with `-mabi=sysv` (MinGW defaults to the MS ABI) and must strip `xor eax,eax`
before sibling-call `jmp` the same way it already strips it before `call`.
Without those, ELF call wrappers cannot byte-perfect.

## Failure classes

Classes match what DecBench's three metrics punish. Each note is a kit
function id and a class, taken from the live output only.

### No body / wrong function (structure + bytes)

All 32 misses failed the same way: `no function at 0x...`. The address from
the kit was parsed, but the recovered function table did not cover it, so the
command refused to invent a body.

Examples:

- `bin_007.elf:sub_a020` @ `0xa020` — no_body
- `bin_020.elf:sub_3350` @ `0x3350` — no_body
- `bin_023.so:sub_aa10` @ `0xaa10` — no_body
- `bin_033.elf:sub_7000` @ `0x7000` — no_body
- `bin_037.elf:sub_6880` @ `0x6880` — no_body
- `bin_038.elf:sub_9740` @ `0x9740` — no_body
- `bin_039.elf:sub_8680` @ `0x8680` — no_body
- `bin_045.elf:sub_bf60` @ `0xbf60` — no_body

No kept target was observed to emit a body whose `va` disagreed with the
requested address after the ELF pick fix. The miss class here is empty
recovery, not a silent wrong function.

### Control flow left as `goto` or `__asm` (structure)

Of 123 bodies, 81 hit this class (a file may contain both):

- `goto` only: 38 binaries (e.g. `bin_005`, `bin_008`, `bin_021`)
- `__asm` only: 17 binaries (e.g. `bin_002` with `__asm { leave }`)
- both: 26 binaries (e.g. `bin_009`, `bin_012`)

Examples:

- `bin_002.elf:sub_b4a2` — goto_or_asm (`__asm { leave }`)
- `bin_005.elf:sub_20dd0` — goto_or_asm
- `bin_008.elf:sub_2ed0` — goto_or_asm
- `bin_009.elf:sub_3920` — goto_or_asm
- `bin_012.elf:sub_2d50` — goto_or_asm

### Opaque locals (types)

Bodies still type most locals as `uint32_t` / `uint64_t`. DecBench's legacy
`type_match` path still scores them (ABI args + `var_<hex>` offsets); a
line-to-address map is not required for that path. Local Types baseline on the
155 x86-64 slice is **3.4%** (5/149). IDA on the same slice is 5.5% (8/145).

Examples:

- `bin_002.elf:sub_b4a2` — opaque_types
- `bin_003.elf:sub_1068b` — opaque_types
- `bin_005.elf:sub_20dd0` — opaque_types
- `bin_006.elf:sub_4c70` — opaque_types
- `bin_008.elf:sub_2ed0` — opaque_types

### Pseudo-C that will not recompile (bytes)

63 bodies still emit `qword_` / `dword_` style operands (or the same shape in
the printed expression). Missing prototypes show up as bare `uint64_t`
callees and register-named returns (`return rax`).

Examples:

- `bin_008.elf:sub_2ed0` — pseudo_operands
- `bin_009.elf:sub_3920` — pseudo_operands
- `bin_010.elf:sub_21810` — pseudo_operands
- `bin_015.elf:sub_d830` — pseudo_operands
- `bin_018.elf:sub_857e` — pseudo_operands

## Measurement (phase 1)

Held-out projects are locked in `scripts/decbench/split.json`
(openssh-portable, rsyslog, shadow). Report only held-out numbers while tuning.

| script | role |
| --- | --- |
| `scripts/decbench/attribute.py --gate` | tag bodies; reproduce sample-set class counts |
| `scripts/decbench/ida_diff.py` | development gaps where IDA GED is 0 and ours is not |
| `scripts/decbench/materialize_tree.py` | HF binaries + source CFGs into `out/score-tree/` |
| `scripts/quality.py --save scripts/decbench/out/pe_baseline.json` | PE regression guard |

Sample-set gate (current bodies): 109 `ms64` headers, 61 canary files, 32
misses, 43 `__asm` files, 1249 gotos, 123 bodies.

## Milestones (decompiler quality plan)

Isomorphism gate from `scripts/decbench/dev_score.py` (CFG graph-isomorphic to
source, same metric GED uses for a perfect). Engine: `--engine new`.

| milestone | gate | result | notes |
| --- | --- | ---: | --- |
| M1 (after 1.1-1.3) | >21 perfect on 126-dev | 33/126 iso | noreturn join, void ret, epilogue split |
| M2 (after 1.4-1.6) | >=30 of 155 GED | 35/154 GED | hoist; held-out iso 2/28 |
| M3 (Union focus) | Union >=36 of 155 | **39/155** | remasured evaluate-tree; beats IDA 35/151 |

Held-out Union (numbers only): 2 of 28. Dev isomorphism lost zero vs the
33-perfect baseline. Union focus plan: remasure hit >=36, so no further
non-GED engine edits were required.

## Next engine changes

1. Types above 3.4% if the scoreboard target shifts from Union.
2. SSA construction per `docs/dcx-ssa.md`.
3. Lift leftover `__asm` and continue PREDS_PENDING goto reduction.
