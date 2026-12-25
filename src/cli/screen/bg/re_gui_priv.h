// re_gui_priv.h - the interactive view's state, shared with the deep pass worker.
// Module: cli (C11).
// Owns: gui_t, and the worker entry points the frame loop calls.
// Depends: re_gui_model, re_pages, re_gview, re_term, re_draw, re_deep. Private to screen/.
#pragma once

#include "features/analysis/re_deep.h"
#include "features/data/re_vtable.h"
#include "utils/sys/re_thread.h"
#include "utils/tui/re_console.h"
#include "utils/tui/re_ui.h"
#include "cli/screen/graph/re_gview.h"
#include "cli/screen/nav/re_hist.h"
#include "cli/screen/nav/re_links.h"
#include "cli/screen/re_draw.h"
#include "cli/screen/re_focus.h"
#include "cli/screen/re_gui_menu.h"
#include "cli/screen/re_gui_model.h"
#include "cli/screen/re_term.h"
#include "cli/screen/view/re_pages.h"

#define RE_FOOT_BUTTONS 4u

typedef struct gui gui_t;

typedef struct {
    gui_t *g;
    size_t index;
} page_arg_t;

// Which pane the arrows move in.
typedef enum {
    RE_PANE_LIST = 0,
    RE_PANE_PAGE,
} re_pane_t;

// The question on the bottom row.
typedef enum {
    RE_ASK_NONE = 0,
    RE_ASK_GOTO,
    RE_ASK_FUNC,
    RE_ASK_PAGE,
} re_ask_t;

typedef struct {
    uint8_t kind; // re_ask_t
    char text[128];
    size_t n;
    char last[128]; // what was looked for before, for an empty answer
} re_question_t;

// A press waiting for its release, and where the pointer was last.
typedef struct {
    re_hit_t down;
    bool held;    // the left button went down in the page pane
    bool dragged; // and has moved since, so letting go is not a click
    uint16_t row;
    uint16_t col;
    bool seen; // row and col mean something
} re_mouse_t;

typedef struct gui {
    re_analysis_t *an; // the live analysis, on fana
    re_term_t term;
    re_draw_t draw;
    re_focus_t focus;
    size_t sel;
    size_t tab; // re_pg_t
    re_gui_funcs_t list;
    re_pages_t pages;
    re_gview_t graph;
    bool listing; // the first page is the listing rather than the graph
    re_hist_t hist;
    uint32_t gen; // counts analyses, so a camera from before a swap is not trusted
    re_links_t links;
    re_mouse_t mouse;
    re_question_t ask;
    uint8_t pane;       // re_pane_t
    re_rect_t page;     // the page pane of the last frame
    re_arena_t scratch; // one frame's lines
    bool quit;
    bool want_load;
    bool want_analyze;
    bool loaded;
    bool fana_ready;
    uint8_t button_zone;
    uint8_t open_zone;
    uint8_t tab_zone;
    uint8_t tab_first;
    uint8_t tabs_drawn;
    uint8_t row_zone;
    uint8_t rows_drawn;
    uint8_t foot_zone[RE_FOOT_BUTTONS];
    page_arg_t foot_arg[RE_FOOT_BUTTONS];
    page_arg_t row_arg[RE_GUI_LIST_ROWS];
    page_arg_t page_arg[RE_PG_COUNT];
    bool repaint;
    re_ui_t ui;
    re_gui_menu_t menu;
    re_gui_menu_ctx_t menu_ctx; // the menu's bindings point here between frames
    re_ev_t next;               // read while looking for the end of a run of moves
    bool have_next;
    bool syntax;
    bool color;
    uint16_t split;
    re_console_t console;
    re_arena_t *fana;
    re_thread_t deep_thread; // the background deep pass, joined before the next load
    re_deep_ctrl_t deep_ctrl;
    re_analysis_t *deep_an; // the worker's own context, on deep_arena
    re_arena_t *deep_arena;
    // Storage for the two above. When no database could be written they change places, so
    // the worker's results are used where they are.
    re_analysis_t an_slot[2];
    re_arena_t mem_slot[2];
    bool deep_running;
    bool deep_done;      // the worker finished; swap its database in at a frame boundary
    uint8_t deep_logged; // last phase printed, 0xFF until the worker publishes one
    bool loading;        // ASCII binary feed while entry ensure / early deep run
    uint64_t load_bit;
    uint32_t load_frames;
    re_thread_t analyze_thread; // entry ensure off the UI thread so the splash can paint
    bool analyze_running;
    re_atomic_t analyze_done;
    char path[512];
} gui_t;

// Point the two analyses at their storage. Before anything is opened.
void re_gui_slots(gui_t *g);

// Start, cancel, and fold in the background deep pass. pump runs once per frame.
void re_gui_arm_deep(gui_t *g);
void re_gui_stop_deep(gui_t *g);
void re_gui_pump_deep(gui_t *g);

// Loading overlay: real file bits as ASCII 0/1 inside [ ... ] until ~25% done.
void re_gui_load_begin(gui_t *g);
void re_gui_load_stop(gui_t *g);
void re_gui_load_paint(re_screen_t *s, const gui_t *g);
void re_gui_load_advance(gui_t *g);
void re_gui_load_flush(gui_t *g, re_screen_t *frame);
void re_gui_analyze_start(gui_t *g);
bool re_gui_analyze_pump(gui_t *g);
