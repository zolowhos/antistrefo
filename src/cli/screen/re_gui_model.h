// re_gui_model.h - what the front end shows about a file, without knowing how.
// Module: cli (C11).
// Owns: the function list's window and the decompiled text of the selected function.
// Depends: re_analyze, re_code, re_strbuf, re_arena. Builds no screen and reads no
//           terminal, so the fill functions can be reasoned about on their own.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "features/analysis/re_analyze.h"
#include "utils/mem/re_arena.h"
#include "utils/text/re_strbuf.h"
#include "cli/screen/re_pseudocode.h"

// Cached decompiled body for the pseudo-code tab. line/mark are arena-sized to
// the full body so a long function scrolls instead of stopping at a fixed cut.
typedef struct {
    re_strbuf_t buf;
    const char **line;
    uint8_t *mark;
    size_t n;
    size_t built_for;
    bool started;
    bool ok;
} re_gui_pseudo_t;

void re_gui_pseudo_fill(re_gui_pseudo_t *ps, re_arena_t *a, re_analysis_t *an, size_t sel);

// The most rows the list can be asked for at once. The screen refuses a terminal taller
// than RE_SCREEN_MAX_ROWS, so this is every pane there can be, and the view sizes the
// window to the pane it actually has instead of a fixed slice of it.
#define RE_GUI_LIST_ROWS 200u

// The list is a window over the function table. It holds no names of its own, so a file
// with a hundred thousand functions costs the rows on screen.
typedef struct {
    size_t n;
    size_t vis;
} re_gui_funcs_t;

// Size the window to the pane it is drawn in. rows is how many rows the pane has this
// frame, so a taller terminal shows more functions and a resize is answered on the next
// frame. Clamped to the list and to RE_GUI_LIST_ROWS, the bound a caller's array is
// built for.
void re_gui_funcs_fit(re_gui_funcs_t *l, size_t rows);

// The rows the list shows, anchored on sel so the reader always sees what they moved to
// and stopped at the ends rather than scrolled past the list. An unnamed function gets a
// name made from its address, the one the pseudo-code calls it by.
void re_gui_funcs_window(size_t sel, const re_gui_funcs_t *l, const re_fscan_t *scan, re_arena_t *a,
                         const char **rows, size_t cap);

// Which function a visible row is. The window is anchored on sel, and a click has to
// name the function in that row rather than the row number itself.
size_t re_gui_funcs_index(size_t sel, const re_gui_funcs_t *l, size_t row);

// The visible row that shows sel, so the accent and a click land on the same function.
size_t re_gui_funcs_row(size_t sel, const re_gui_funcs_t *l);

#ifdef __cplusplus
}
#endif
