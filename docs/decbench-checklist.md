# decbench-checklist.md - remaining DecBench work, updated as items land.
# Module: docs (markdown).
# Owns: the open list after the sample-set measurement and the image ABI.
# Depends: docs/decbench-notes.md. Held-out projects stay in scripts/decbench/split.json.

# DecBench checklist

Held-out (do not open bodies while tuning): openssh-portable, rsyslog, shadow.
PE guard: `scripts/decbench/out/pe_baseline.json` (mean 72.74). A change that
moves those scores down is rejected.

## Done

- [x] Attribution gate on the pre-change sample set (`attribute.py --gate`)
- [x] Project split and IDA GED diff script
- [x] Corpus layout script (`materialize_tree.py`)
- [x] Image ABI: ELF SysV, every PE32+ Microsoft x64
- [x] ELF PLT/GOT xrefs
- [x] Noreturn list includes `__stack_chk_fail`
- [x] Seeds from ELF symbols and `.eh_frame`; on-demand walk
- [x] Lift `push imm` (6A/68), `test al/eax, imm` (A8/A9), `leave`, `pxor`
- [x] PE quality unchanged after those lifts

## Open

- [x] Lift `fldz` and memory `fstp`. `fld1` stays unlifted (`re_test_lower`: 107 checks).
- [x] Print fs versus gs from the segment prefix. Default stays gs when the prefix is absent.
- [x] Drop a stack canary only when the TLS slot, the compare, and a noreturn fail edge all match. `bin_005` `e2fsck_setup_icount` prints `__readfsqword` and no `__stack_chk_fail`. 68 of 155 new bodies still show a canary the rule did not fully match.
- [x] Re-decompile the x86-64 sample kit. New counts: 155 bodies, 0 misses, 0 `ms64`, 0 `__asm` files, 68 canary files, 1273 gotos. Pre-change copies are in `scripts/decbench/out/results-baseline`. `attribute.py --gate` still expects the old 123-body counts.
- [ ] Other CFG rewrites (tail merge, cross-jump, jump threading, loop rotation, switch rebuild, short-circuit shape), one at a time, only after a held-out GED run says the rewrite helped. The canary fail edge is the one rewrite landed so far.
- [ ] SSA versions and expression trees (does not move GED).
- [ ] Argument types by ABI position, pointer/width evidence on locals, libc prototypes, globals. Types baseline (legacy path, no line map required): 3.4% (5/149).
- [x] Local `type_match` evaluation on the score-tree (`decbench evaluate-tree ... -m type_match`).
- [x] Dev-set GED gate: `scripts/decbench/dev_score.py` (baseline 21/126) and `ged_probe.py`.
