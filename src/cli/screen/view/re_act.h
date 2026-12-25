// re_act.h - everything the view can be asked to do, by name.
// Module: cli (C11).
// Owns: the action ids. A key, a menu item and a button that do the same share one.
// Depends: nothing.
#pragma once

typedef enum {
    RE_ACT_NONE = 0,
    RE_ACT_OPEN, // the system's open dialog
    RE_ACT_QUIT,
    RE_ACT_NEXT_FUNC,
    RE_ACT_PREV_FUNC,
    RE_ACT_FIRST_FUNC,
    RE_ACT_LAST_FUNC,
    RE_ACT_BACK,
    RE_ACT_FORWARD,
    RE_ACT_GOTO,   // ask for an address or a name
    RE_ACT_FOLLOW, // the link the cursor is on
    RE_ACT_XREFS,  // what refers to it
    RE_ACT_CENTRE, // the current block in the middle of the graph
    RE_ACT_TOP,
    RE_ACT_END,
    RE_ACT_FIND_FUNC, // ask for part of a function name
    RE_ACT_FIND_PAGE, // ask for text on the page
    RE_ACT_PAGE_GRAPH,
    RE_ACT_PAGE_CODE,
    RE_ACT_PAGE_HEX,
    RE_ACT_PAGE_TYPES,
    RE_ACT_PAGE_IMPORTS,
    RE_ACT_PAGE_EXPORTS,
    RE_ACT_PAGE_XREFS,
    RE_ACT_PAGE_STRINGS,
    RE_ACT_LISTING, // graph or listing on the first page
    RE_ACT_COLOR,
    RE_ACT_SYNTAX,
    RE_ACT_HELP,
} re_act_t;

typedef void (*re_act_fn)(void *user, re_act_t act);
