// re_itext.h - one instruction as a line with links in it.
// Module: cli (C11).
// Owns: replacing a raw operand address with a name, and what that name links to.
// Depends: re_rline, re_target, re_disasm. The text is the backend's own otherwise.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "cli/screen/nav/re_rline.h"
#include "cli/screen/nav/re_target.h"

// The colour a name of this kind is drawn in, one place so every page agrees.
uint8_t re_target_style(uint8_t kind);

// Append va as a link carrying its name. An address outside the image is written as a
// plain number, because there is nowhere to go.
void re_itext_addr(re_rb_t *rb, const re_analysis_t *an, uint64_t va);

// Append one decoded instruction: the branch target and the address operand by name, and
// the text of a string operand as a comment once the deep pass has found the strings.
void re_itext_put(re_rb_t *rb, const re_analysis_t *an, const re_insn_t *in, re_arena_t *a);
#ifdef __cplusplus
}
#endif
