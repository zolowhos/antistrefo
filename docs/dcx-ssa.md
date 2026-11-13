# dcx-ssa.md - SSA and expression trees for the Tier B (`dx_*`) emitter.
# Module: docs (markdown).
# Owns: the design only. No code lands until Phase 1 gates stay green.
# Depends: src/features/hl/re_hl_ssa.c, re_dcx_dom.c, Hex-Rays / Ghidra notes in the plan.

## Problem

The `dx_*` emitter keeps values as C text with a precedence (`dx_val_t`). There is
no SSA form: every CFG merge that needs a name mints a variable, tail hoisting is
an ad hoc rewrite on printed lines, and pointer or width inference has no def-use
graph. Wrong control flow is forbidden; wrong types are acceptable, so SSA is an
engine-quality step, not a Union score lever by itself.

## Prior art in this tree

`src/features/hl/re_hl_ssa.c` already builds dominance frontiers and inserts
`RE_OP_MULTIEQUAL` phis for registers, flags, stack slots, and a memory token on
the other IR. The Tier B graph already has idom / ipdom / RPO in
`re_dcx_dom.c`. Reuse that dominance, do not recompute it.

Hex-Rays: microcode matured through fixed levels (preoptimize, local, calls,
global) before the tree. Ghidra: heritage (SSA) then small rewrite rules to a
fixpoint. This design follows Ghidra's shape on top of the existing `dx_block_t`
CFG, then lowers to the current text emitter.

## Construction

1. Treat each `dx_block_t` as an SSA basic block. Defs are IR outs in that block
   (registers, stack slots the frame pass owns, and the memory token on STORE /
   CALL). Uses are IR inputs and call argument registers.
2. Dominance frontiers from `re_hl_ssa`-style iteration over idoms already on
   `dx_fn_t`. Insert phi nodes at frontiers for each def'd location.
3. Rename: walk RPO, maintain a stack per location, rewrite uses to the version
   on top; phis take the version from each predecessor.
4. Memory: one token, same as `re_hl_ssa`, so a STORE kills and a LOAD / CALL
   uses it. No alias analysis in the first cut.

## Passes on the SSA (in order)

1. Sparse constant propagation into phi arguments and pure arithmetic.
2. Dead store removal (kills the `xmm? = 0;` style lines that have no use).
3. Dead code on unused versions after (2).
4. Variable coalescing: a phi whose every argument is the same version, or whose
   arguments are non-overlapping live ranges of one stack slot, collapses to one
   name. This replaces today's "mint at every merge" habit.
5. Def-use driven typing: a version used as a LOAD/STORE address is a pointer;
   access width sets integer width; SSE ops set float/double. The Phase 2
   evidence hooks (`dx_mark_ptr`, `pp[]`) become consumers of this graph.

## Lowering back to text

The emitter keeps `dx_val_t` text, but each pending value is a version id. At a
phi that did not coalesce, print one assignment per predecessor edge into the
merged name (same surface as today, fewer names). Tail hoist and const-else
restore become SSA rewrites before print, not string edits after.

## Non-goals

- Full alias analysis or points-to.
- Hex-Rays maturity ladder as named stages in the CLI.
- Changing the Tier A / `hl_*` pipeline; only `dx_*` consumes this design.
- Shipping code in the same change as this document.

## Acceptance for a later implementation PR

- A function that today mints three names for one stack slot across a diamond
  prints one name after coalescing.
- Dead `xmm? = 0;` lines disappear when the version has no use.
- `dev_score.py` loses zero perfects; PE baseline mean does not drop.
