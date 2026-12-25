// re_hist.h - where the reader has been, and the way back and forward.
// Module: cli (C11).
// Owns: the two stacks of places. A place is addresses, never an index or a pointer.
// Depends: nothing. The analysis may be replaced between a push and a back.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// Enough to be a session's worth. Past it the oldest place is forgotten, not the newest.
#define RE_HIST_MAX 128u

// Everything needed to stand where the reader stood. The function list is rebuilt when the
// deep pass finishes, so the function is its address and is looked up again on the way back.
typedef struct {
    uint64_t func; // start of the selected function, 0 when there was none
    uint64_t at;   // the address under the cursor
    uint64_t page; // what a page that shows one address is about: hex, xrefs
    uint32_t tab;
    uint32_t line; // cursor line, and the first line shown or the graph's box
    uint32_t top;
    int32_t cam_x; // graph camera
    int32_t cam_y;
    uint32_t gen; // which analysis line, top and the camera were read from
    bool listing; // the graph page was showing the listing
} re_loc_t;

typedef struct {
    re_loc_t back[RE_HIST_MAX];
    re_loc_t fwd[RE_HIST_MAX];
    size_t n_back;
    size_t n_fwd;
} re_hist_t;

void re_hist_clear(re_hist_t *h);

// Leaving `from` for somewhere new. What was ahead is no longer reachable. A second push of
// the place already on top does nothing, so a double click costs one step back, not two.
void re_hist_push(re_hist_t *h, const re_loc_t *from);

// One step. now is where the reader is, and it becomes the step the other way.
bool re_hist_back(re_hist_t *h, const re_loc_t *now, re_loc_t *to);
bool re_hist_forward(re_hist_t *h, const re_loc_t *now, re_loc_t *to);
#ifdef __cplusplus
}
#endif
