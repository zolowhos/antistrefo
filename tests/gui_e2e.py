#!/usr/bin/env python3
# gui_e2e.py - drives the built `antistrefo gui` in a pseudo console and reads its screen.
# Module: test (Python 3).
# Owns: the checks that need the real program: input decoding, the deep swap, resizing, exit.
# Depends: conpty.py, re_test_view --emit for the file. Extra files are checked when given.
#
#   python tests/gui_e2e.py <antistrefo> <re_test_view> [more files to walk through]

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from conpty import Pty

ESC = "\x1b"
BACK, FORWARD = "\x1b[1;3D", "\x1b[1;3C"  # Alt+Left, Alt+Right
PAGES = ["graph", "code", "hex", "types", "imp", "exp", "refs", "str"]
WIDE = ["graph View", "pseudo-code", "hex View", "structures", "imports", "exports",
        "references", "strings"]
MENUS = {"Edit": "Next function", "Jump": "Follow link", "Search": "In this page",
         "Options": "Graph or listing", "Help": "Keys"}


class View:
    """One run of the program and the questions asked of its screen."""

    def __init__(self, exe, path, rows=40, cols=132, flags=(), env=None, argv=None):
        self.p = Pty([exe, "gui", path, *flags] if argv is None else [exe, *argv], rows, cols, env)
        self.n = 0
        self.fails = 0
        first = "Functions" if path else "load a file here"
        self.p.until(lambda t: any(first in x for x in t), "the main view", 60)
        self.p.settle()

    def rows(self):
        return self.p.text()

    def split(self):
        """The column the page starts at, right of the list."""
        return next(x for x, c in enumerate(self.rows()[2]) if x and c in "|\u2502") + 1

    def page(self):
        x = self.split()
        return [r[x:-1].strip() for r in self.rows()[2:-6]]

    def status(self):
        return self.rows()[-1].split(">")[-1].strip("\u2500- \u2518+")

    def console(self):
        return "\n".join(self.rows()[-5:-1])

    def keys(self, text):
        self.p.send(text)
        self.p.settle()

    def goto(self, where):
        self.keys("g" + where + "\r")

    def find(self, want, page=True):
        x0 = self.split() if page else 0
        rows = self.rows()
        for y in range(2 if page else 0, len(rows) - (6 if page else 0)):
            if rows[y].find(want, x0) >= 0:
                return y, rows[y].find(want, x0)
        return None

    def click(self, want, page=True):
        if self.ok(self.soon(lambda: self.find(want, page)), f"{want!r} is on screen to click"):
            y, x = self.find(want, page)
            self.p.click(y, x + 1)

    def soon(self, test, limit=4.0):
        """A quiet screen may be a busy machine, so an answer gets time to become right."""
        end = time.monotonic() + limit
        while not test() and time.monotonic() < end and self.p.alive():
            time.sleep(0.03)
        return test()

    def ok(self, good, what):
        self.n += 1
        if not good:
            self.fails += 1
            print(f"FAIL {what}\n" + "\n".join(self.rows()), flush=True)
        return good

    def at(self, want, what):
        """The status line gives the address under the cursor."""
        good = self.soon(lambda: self.status().startswith(want))
        self.ok(good, f"{what}: at {want}, status says {self.status()!r}")

    def shows(self, want, what):
        good = self.soon(lambda: any(want in r for r in self.page()))
        self.ok(good, f"{what}: page shows {want!r}")

    def stands(self, want, place, what):
        self.ok(self.soon(lambda: self.find(want) == place), f"{what}: {want!r} at {place}")

    def screen_has(self, want, what, yes=True):
        self.ok(self.soon(lambda: (self.find(want, False) is not None) == yes), what)

    def leave(self):
        self.p.send("q")
        self.ok(self.p.wait(8000) == 0, "q leaves with exit code 0")
        self.p.close()
        return self.n, self.fails


def follow(v):
    v.goto("Start")
    v.at("140001000", "go to a name")
    v.shows("3 blocks, 3 edges", "graph of Start")
    v.click("sub_140001040")
    v.at("140001040", "click on a call target")
    v.shows("1 block, 0 edges", "graph of the callee")
    v.ok(any(r[1:].startswith("-sub_140001040") for r in v.rows()), "the list follows")
    v.keys(ESC)
    v.at("14000100D", "Esc goes back to the call")
    v.keys("\n")  # what a terminal sends for Ctrl+Enter
    v.at("140001040", "Ctrl+Enter goes forward")
    v.keys(BACK)
    v.at("14000100D", "Alt+Left goes back")
    v.keys("\r")
    v.at("140001040", "Enter follows the link under the cursor")
    v.keys(BACK + FORWARD)
    v.at("140001040", "back and forward in one burst")
    v.p.mouse(128, 10, 60)
    v.p.settle()
    v.at("14000100D", "the side button goes back")
    y, x = v.find("jl loc_140001006")
    v.p.click(y, x + 5)
    v.at("140001006", "a branch operand leads to its block")
    v.click("[Sleep]")
    v.shows("1 reference to Sleep", "an import leads to its references")
    v.click("Start+12")
    v.at("140001012", "a reference leads to its call")


def pan(v):
    v.goto("Start")
    y, x = v.find("call Pick")
    v.p.mouse(0, y, x + 6)
    v.p.mouse(32, y - 3, x + 10)
    v.p.mouse(32, y - 5, x + 16)
    v.p.mouse(0, y - 5, x + 16, up=True)
    v.p.settle()
    v.stands("call Pick", (y - 5, x + 10), "a drag carries the graph with it")
    v.at("140001000", "and follows nothing where it ends")
    v.p.mouse(64, 12, 70)
    v.p.settle()
    v.stands("call Pick", (y - 2, x + 10), "the wheel scrolls three rows")
    v.p.mouse(69, 12, 70)
    v.p.settle()
    v.stands("call Pick", (y - 2, x + 2), "Shift and the wheel go sideways")
    v.keys("\x1b[1;2C")
    v.stands("call Pick", (y - 2, x - 6), "Shift+Right pans")
    v.keys("k")
    v.stands("call Pick", (y + 2, x - 6), "k pans")
    v.keys("c")
    v.shows("call Pick", "c brings it back")


def controls(v):
    names = WIDE if v.find("<pseudo-code>", False) else PAGES
    v.goto("Start")
    v.keys("x1")
    marks = ["blocks", "// Start", ".text", "no class", "1 import", "5 exports",
             "no references: Start", "strings"]
    for name, mark in zip(names, marks):
        v.click(f"<{name}>", False)
        v.ok(v.soon(lambda m=mark: m in "\n".join(v.page()[:4])),
             f"the {name} page shows {mark!r}")
    v.goto("Start")
    for title, item in MENUS.items():
        v.click(f"<{title}>", False)
        v.screen_has(item, f"the {title} menu opens on a click")
        v.keys(ESC)
        v.screen_has(item, f"Esc closes the {title} menu", yes=False)
    v.at("140001000", "Esc in a menu is not a step back")
    v.click("<Options>", False)
    v.click("Graph or listing", False)
    v.shows("14000101F  call Pick", "the listing from the menu")
    v.keys(" ")
    v.shows("3 blocks, 3 edges", "Space goes back to the graph")
    v.keys("m\x1b[B\x1b[B\r")
    v.screen_has("go to address or name", "the Jump menu by keyboard")
    v.keys("Pick\r")
    v.at("140001060", "go to, from the menu")
    v.click("<back>", False)
    v.at("140001000", "the back button")
    v.click("<forward>", False)
    v.at("140001060", "the forward button")
    v.click("<references>", False) if names is PAGES else v.keys("x")
    v.shows("reference", "references to the function")
    v.keys("\x1b[Z\x1b[H\r")
    v.at("140001000", "the list by keyboard")


def swap(exe, path):
    """The page is open while the deep pass finishes and the analysis is replaced."""
    v = View(exe, path)
    v.goto("Pick")
    v.at("140001060", "before the swap")
    v.p.until(lambda t: any("deep analysis loaded" in x for x in t), "the deep pass", 60)
    v.p.settle()
    v.at("140001060", "the place is kept across the swap")
    v.shows("; switch entry 2, 3", "the graph is rebuilt with what the deep pass found")
    v.keys(ESC)
    v.at("140001000", "history from before the swap still leads back")
    follow(v)
    pan(v)
    controls(v)
    return v.leave()


def nodb(exe, path):
    """No database can be written beside the file, so the worker's results are kept."""
    v = View(exe, path)
    v.goto("Pick")
    v.p.until(lambda t: any("kept in memory" in x for x in t), "the deep pass", 60)
    v.p.settle()
    v.at("140001060", "the place is kept")
    v.shows("; switch entry 2, 3", "the deep pass's switch")
    v.click("sub_140001040", False)
    v.at("140001040", "the list is still there")
    v.keys("x")
    v.click("Start+D")
    v.at("14000100D", "references are known")
    return v.leave()


def sizes(exe, path):
    v = View(exe, path, 24, 80)
    v.ok(all(v.find(f"<{n}>", False) for n in PAGES), "80 columns hold every page name")
    v.goto("Start")
    v.keys("jj")
    v.click("sub_140001040")
    v.at("140001040", "a click at 80x24")
    v.keys(ESC)
    for rows, cols in ((50, 160), (12, 44), (4, 12), (24, 80), (36, 120)):
        v.p.resize(rows, cols)
        time.sleep(0.3)
        v.p.settle(0.2)
        v.ok(v.p.alive(), f"alive at {rows}x{cols}")
        if rows >= 24:
            v.ok(v.rows()[-1].startswith(("\u2514", "+")) and len(v.rows()[0]) == cols,
                 f"the frame fills {rows}x{cols}")
            v.shows("3 blocks, 3 edges", f"the graph at {rows}x{cols}")
    controls(v)
    return v.leave()


def plain(exe, path):
    """Without colour, and then without anything but ASCII, the edges still differ."""
    v = View(exe, path, flags=("--no-color",))
    v.goto("Start")
    v.keys("28")
    v.keys("1")
    raw = "".join(v.p.raw)
    hues = [c for c in re.findall(r"\x1b\[([0-9;]*)m", raw)
            if any(30 <= int(n or 0) <= 48 or 90 <= int(n or 0) <= 107 for n in c.split(";"))]
    v.ok(not hues, f"--no-color sends no colour, got {hues[:3]}")
    v.shows("T", "the taken edge is lettered")
    n, bad = v.leave()
    v = View(exe, path, env={"RE_TUI_ASCII": "1"})
    v.goto("Pick")
    text = "\n".join(v.rows())
    v.ok(text.isascii(), "RE_TUI_ASCII draws in ASCII")
    v.shows("#", "a double line has an ASCII form")
    m, worse = v.leave()
    return n + m, bad + worse


def welcome(exe, path):
    """Opened by a double click: no command, no file, and nothing in reach may need one.

    Enter, `o` and `l` are left out. They open the system's file dialog on a real desktop.
    """
    v = View(exe, None, argv=[])
    v.ok(any("Load" in x for x in v.rows()), "the first screen has a button to load a file")
    for k in "ghjkxcnNtT,./? 12345678":
        v.keys(k)
    for k in ("\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D", "\x1b[5~", "\x1b[6~", "\x1b[H", "\x1b[F",
              "\t", "\x1b[Z", BACK, FORWARD, "\x7f"):
        v.keys(k)
    v.keys("m")
    v.screen_has("Keys", "the menus open without a file", False)
    for _ in range(6):
        v.keys("\x1b[C")
        v.keys("\x1b[B")
    v.keys(ESC)
    for row, col in ((5, 5), (20, 60), (39, 10)):
        v.p.click(row, col)
        for b in (64, 65, 128, 129):
            v.p.mouse(b, row, col)
    for rows, cols in ((24, 80), (10, 40), (40, 132)):
        v.p.resize(rows, cols)
        v.p.settle()
    v.screen_has("load a file here", "the first screen is still there")
    return v.leave()


def dropped(exe, path):
    """Opened by dropping a file on it: the path is the only argument."""
    v = View(exe, path, argv=[path])
    v.goto("Start")
    v.shows("T", "a dropped file opens on its graph")
    v.keys("28")
    v.keys("1")
    return v.leave()


def walk(exe, path):
    """Any other file: every page, then a chain of links, there and back again."""
    v = View(exe, path, 50, 150)
    for _ in range(12):
        v.keys("\x1b[Z" if _ == 0 else "")
        v.keys("\x1b[B")
        for k in "12345678":
            v.p.send(k)
        v.keys("1")
    trail = []
    for _ in range(40):
        v.keys("." * 3)
        trail.append(v.status())
        before = len(trail)
        v.keys("\r")
        v.ok(v.p.alive(), f"alive after following link {before}")
    for _ in range(40):
        v.keys(BACK)
    v.ok(v.p.alive(), "alive after going back")
    return v.leave()


def main():
    if os.name != "nt" or len(sys.argv) < 3:
        print("usage: gui_e2e.py <antistrefo> <re_test_view> [files], on Windows")
        return 0 if os.name != "nt" else 2
    exe, emit = (os.path.abspath(a) for a in sys.argv[1:3])
    total = bad = 0
    where = tempfile.mkdtemp(prefix="gui_e2e_", dir=os.getcwd())
    try:
        subprocess.run([emit, "--emit"], cwd=where, check=True)
        path = os.path.join(where, "re_test_view_fixture.dll")
        blocked = os.path.join(where, "blocked", "view.dll")
        os.makedirs(blocked + ".asdb")  # a folder where the database would go
        shutil.copy(path, blocked)
        jobs = [(welcome, "no file"), (swap, path), (dropped, path), (nodb, blocked),
                (sizes, path), (plain, path)]
        jobs += [(walk, os.path.abspath(f)) for f in sys.argv[3:]]
        for job, target in jobs:
            t = time.monotonic()
            n, f = job(exe, target)
            total, bad = total + n, bad + f
            print(f"{job.__name__} {os.path.basename(target)}: {n} checks, {f} failures, "
                  f"{time.monotonic() - t:.1f}s", flush=True)
    finally:
        shutil.rmtree(where, ignore_errors=True)
    print(f"gui_e2e: {total} checks, {bad} failures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
