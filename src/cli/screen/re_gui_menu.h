// re_gui_menu.h - the menu row's dropdowns.
// Module: cli (C11).
// Owns: the items of Edit, Jump, Search, Options and Help, and which one is open.
// Depends: re_screen, re_ui, re_act. An item names an action; the view carries it out.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif
#include "utils/tui/re_screen.h"
#include "utils/tui/re_ui.h"
#include "cli/screen/view/re_act.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RE_GUI_MENUS 6

typedef struct {
    int open;     // -1 closed, else the toolbar index that is open. File has no items
    int item;     // the row the keyboard is on, -1 when the pointer opened the menu
    uint8_t zone; // first row's zone while a dropdown is drawn
    uint8_t n;    // how many rows it has
    bool pinned;  // opened by a click, so the next click on the title closes it
} re_gui_menu_t;

// The bindings keep this pointer until the next bind, so it outlives the frame.
typedef struct {
    re_gui_menu_t *m;
    uint8_t bar; // zone of File, the first toolbar control
    bool *repaint;
    re_act_fn act;
    void *user;
} re_gui_menu_ctx_t;

// The names on the toolbar, RE_GUI_MENUS of them.
const char *const *re_gui_menu_names(void);

// Draw the open dropdown under its toolbar button. No-op when nothing is open.
void re_gui_menu_draw(re_screen_t *s, re_gui_menu_ctx_t *c);

// Bind the toolbar buttons and the dropdown rows. File stays the caller's load.
void re_gui_menu_bind(re_ui_t *u, re_gui_menu_ctx_t *c);

// Open a menu for the keyboard, on its first item.
void re_gui_menu_open(re_gui_menu_ctx_t *c, int menu);

void re_gui_menu_close(re_gui_menu_ctx_t *c);

// Give an open menu a key. True when it took it, which is always while one is open.
bool re_gui_menu_key(re_gui_menu_ctx_t *c, uint32_t key);

// Item i of a menu: its label and what it does. NULL past the end.
const char *re_gui_menu_item(int menu, size_t i, re_act_t *act);

#ifdef __cplusplus
}
#endif
