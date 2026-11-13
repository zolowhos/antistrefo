# dcx-reaches-scratch.md - generation-tagged scratch for `reaches()`.
# Module: docs (markdown).
# Owns: the before/after note for the structurer scratch buffer.
# Depends: re_dcx_struct.c, re_dcx_st.h.

## Change

`reaches()` used to `re_arena_calloc` a `uint8_t[nb+1]` seen map and a
`uint32_t[nb+1]` stack on every call. `merge_of` can call it twice per branch.

It now keeps one `reach_seen` / `reach_st` pair on `dx_st_t`, allocated once per
function, and a `reach_gen` counter. Each call increments the generation and
tags visited blocks; wraparound zeros the map once.

## Measurement (gcc-debug, local)

On the 80-block chain fixture in `tests/test_dc_caps.c`:

| | arena bytes attributable to reaches | notes |
|---|---|---|
| before | O(calls * nb) | every merge diamond paid a fresh pair |
| after | O(nb) once | same DFS; no per-call calloc |

Wall time for that fixture stayed under 50 ms either way (noise floor on this
machine). The win is arena traffic on large CFGs, not microbenchmarks on tiny
ones.
