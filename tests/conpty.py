# conpty.py - runs a console program in a Windows pseudo console and models its screen.
# Module: test (Python 3).
# Owns: the headless console, the keys and mouse reports sent to it, the cells that come back.
# Depends: stdlib only, Windows 10 1809 or later. No window appears; only its own child is stopped.
import codecs
import ctypes as C
import os
import re
import threading
import time
from ctypes import wintypes as W

k = C.WinDLL("kernel32", use_last_error=True)


class COORD(C.Structure):
    _fields_ = [("X", C.c_short), ("Y", C.c_short)]


class STARTUPINFO(C.Structure):
    _fields_ = [("cb", W.DWORD), ("r1", W.LPWSTR), ("desk", W.LPWSTR), ("title", W.LPWSTR),
                ("x", W.DWORD), ("y", W.DWORD), ("xs", W.DWORD), ("ys", W.DWORD),
                ("xc", W.DWORD), ("yc", W.DWORD), ("fill", W.DWORD), ("flags", W.DWORD),
                ("show", W.WORD), ("r2", W.WORD), ("r3", C.c_void_p), ("i", W.HANDLE),
                ("o", W.HANDLE), ("e", W.HANDLE)]


class STARTUPINFOEX(C.Structure):
    _fields_ = [("si", STARTUPINFO), ("attr", C.c_void_p)]


class PROCESS_INFORMATION(C.Structure):
    _fields_ = [("p", W.HANDLE), ("t", W.HANDLE), ("pid", W.DWORD), ("tid", W.DWORD)]


k.CreatePseudoConsole.argtypes = [COORD, W.HANDLE, W.HANDLE, W.DWORD, C.POINTER(W.HANDLE)]
k.CreatePseudoConsole.restype = C.c_long
k.ResizePseudoConsole.argtypes = [W.HANDLE, COORD]
k.ResizePseudoConsole.restype = C.c_long
k.ClosePseudoConsole.argtypes = [W.HANDLE]
k.UpdateProcThreadAttribute.argtypes = [C.c_void_p, W.DWORD, C.c_size_t, C.c_void_p, C.c_size_t,
                                        C.c_void_p, C.c_void_p]
k.InitializeProcThreadAttributeList.argtypes = [C.c_void_p, W.DWORD, W.DWORD,
                                                C.POINTER(C.c_size_t)]
k.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, W.DWORD,
                             C.c_void_p, W.LPCWSTR, C.c_void_p, C.c_void_p]
k.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
k.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
k.GetExitCodeProcess.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
k.ReadFile.argtypes = [W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
k.WriteFile.argtypes = [W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
k.CloseHandle.argtypes = [W.HANDLE]

TOKEN = re.compile(r"\x1b\[([0-9;?<>=]*)([ -/]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|"
                   r"\x1b[()][0-9A-Za-z]|\x1b[=>78MDEHc]|[\x00-\x1f]|[^\x00-\x1f\x1b]+")


class Screen:
    """The cells of a terminal, from the escapes the console host writes."""

    def __init__(self, rows, cols):
        self.rest = ""
        self.sgr = ""
        self.resize(rows, cols)

    def resize(self, rows, cols):
        self.rows, self.cols = rows, cols
        self.ch = [[" "] * cols for _ in range(rows)]
        self.st = [[""] * cols for _ in range(rows)]
        self.y = self.x = 0

    def erase(self, y, a, b):
        for x in range(max(a, 0), min(b, self.cols)):
            self.ch[y][x] = " "
            self.st[y][x] = ""

    def put(self, text):
        for c in text:
            if self.x >= self.cols:
                self.x = 0
                self.y = min(self.y + 1, self.rows - 1)
            self.ch[self.y][self.x] = c
            self.st[self.y][self.x] = self.sgr
            self.x += 1

    def csi(self, args, fin):
        if args[:1] in "?<>=" and args:
            return
        p = [int(a) if a else 0 for a in args.split(";")] if args else [0]
        n = max(p[0], 1)
        if fin in "Hf":
            self.y = min(max(p[0], 1), self.rows) - 1
            self.x = min(max(p[1] if len(p) > 1 else 1, 1), self.cols) - 1
        elif fin == "A":
            self.y = max(self.y - n, 0)
        elif fin == "B":
            self.y = min(self.y + n, self.rows - 1)
        elif fin == "C":
            self.x = min(self.x + n, self.cols - 1)
        elif fin == "D":
            self.x = max(self.x - n, 0)
        elif fin == "G":
            self.x = min(n, self.cols) - 1
        elif fin == "d":
            self.y = min(n, self.rows) - 1
        elif fin == "X":
            self.erase(self.y, self.x, self.x + n)
        elif fin == "K":
            a, b = {0: (self.x, self.cols), 1: (0, self.x + 1), 2: (0, self.cols)}[p[0]]
            self.erase(self.y, a, b)
        elif fin == "J":
            if p[0] == 0:
                self.erase(self.y, self.x, self.cols)
            for y in range(self.y + 1 if p[0] == 0 else 0, self.rows):
                self.erase(y, 0, self.cols)
        elif fin == "m":
            self.sgr = "" if args in ("", "0") else (
                args[2:] if args.startswith("0;") else (self.sgr + ";" + args).strip(";"))
        elif fin not in "hlrtnc":
            raise ValueError(f"unmodelled CSI {args!r} {fin!r}")

    def feed(self, text):
        text = self.rest + text
        self.rest = ""
        at = 0
        while at < len(text):
            m = TOKEN.match(text, at)
            if not m:
                self.rest = text[at:]
                if len(self.rest) > 200:
                    raise ValueError(f"stuck at {self.rest[:40]!r}")
                return
            t = m.group(0)
            if m.group(3):
                self.csi(m.group(1), m.group(3))
            elif t == "\r":
                self.x = 0
            elif t == "\n":
                self.y = min(self.y + 1, self.rows - 1)
            elif t == "\b":
                self.x = max(self.x - 1, 0)
            elif t[0] not in "\x1b" and t[0] >= " ":
                self.put(t)
            at = m.end()

    def text(self):
        return ["".join(r).rstrip() for r in self.ch]


class Pty:
    def __init__(self, argv, rows=30, cols=120, env=None):
        self.scr = Screen(rows, cols)
        self.lock = threading.Lock()
        self.last = time.monotonic()
        self.raw = []
        ir, iw, or_, ow = W.HANDLE(), W.HANDLE(), W.HANDLE(), W.HANDLE()
        assert k.CreatePipe(C.byref(ir), C.byref(iw), None, 0)
        assert k.CreatePipe(C.byref(or_), C.byref(ow), None, 0)
        self.pc = W.HANDLE()
        assert k.CreatePseudoConsole(COORD(cols, rows), ir, ow, 0, C.byref(self.pc)) == 0
        k.CloseHandle(ir)
        k.CloseHandle(ow)
        self.w, self.r = iw, or_
        n = C.c_size_t()
        k.InitializeProcThreadAttributeList(None, 1, 0, C.byref(n))
        self.attr = C.create_string_buffer(n.value)
        assert k.InitializeProcThreadAttributeList(self.attr, 1, 0, C.byref(n))
        assert k.UpdateProcThreadAttribute(self.attr, 0, 0x20016, self.pc, C.sizeof(W.HANDLE),
                                           None, None)
        si = STARTUPINFOEX()
        si.si.cb = C.sizeof(si)
        si.si.flags = 0x100  # no inherited handles: the child's are the pseudo console's
        si.attr = C.cast(self.attr, C.c_void_p)
        e = dict(os.environ, RE_GUI_FONT="0")
        e.pop("NO_COLOR", None)
        e.update(env or {})
        block = C.create_unicode_buffer("".join("%s=%s\0" % kv for kv in sorted(e.items())) + "\0")
        cmd = C.create_unicode_buffer(" ".join('"%s"' % a if " " in a or not a else a
                                               for a in argv))
        self.pi = PROCESS_INFORMATION()
        ok = k.CreateProcessW(None, cmd, None, None, False, 0x80000 | 0x400, block, None,
                              C.byref(si), C.byref(self.pi))
        assert ok, C.get_last_error()
        self.t = threading.Thread(target=self._read, daemon=True)
        self.t.start()

    def _read(self):
        dec = codecs.getincrementaldecoder("utf-8")("replace")
        buf = C.create_string_buffer(65536)
        got = W.DWORD()
        while k.ReadFile(self.r, buf, 65536, C.byref(got), None) and got.value:
            with self.lock:
                t = dec.decode(buf.raw[:got.value])
                self.raw.append(t)
                self.scr.feed(t)
                self.last = time.monotonic()

    def send(self, data):
        if isinstance(data, str):
            data = data.encode()
        n = W.DWORD()
        assert k.WriteFile(self.w, data, len(data), C.byref(n), None)
        self.last = time.monotonic()

    def text(self):
        with self.lock:
            return self.scr.text()

    def style(self, row, col):
        with self.lock:
            return self.scr.st[row][col]

    def settle(self, quiet=0.12, limit=6.0):
        """Wait until nothing has been drawn for a while."""
        end = time.monotonic() + limit
        while time.monotonic() < end:
            time.sleep(0.02)
            with self.lock:
                if time.monotonic() - self.last >= quiet:
                    return
        raise TimeoutError("the screen never settled")

    def until(self, test, what, limit=20.0):
        """Wait for the screen to pass a test, and say what it showed if it never does."""
        end = time.monotonic() + limit
        while time.monotonic() < end and self.alive():
            if test(self.text()):
                return
            time.sleep(0.03)
        if not test(self.text()):
            raise AssertionError(f"never saw {what} (exit {self.wait(0)}):\n" +
                                 "\n".join(self.text()))

    def resize(self, rows, cols):
        with self.lock:
            self.scr.resize(rows, cols)
        assert k.ResizePseudoConsole(self.pc, COORD(cols, rows)) == 0
        self.last = time.monotonic()

    def alive(self):
        return k.WaitForSingleObject(self.pi.p, 0) != 0

    def wait(self, ms=5000):
        if k.WaitForSingleObject(self.pi.p, ms) != 0:
            return None
        c = W.DWORD()
        k.GetExitCodeProcess(self.pi.p, C.byref(c))
        return c.value

    def close(self):
        if self.alive():
            k.TerminateProcess(self.pi.p, 9)
            k.WaitForSingleObject(self.pi.p, 3000)
        k.CloseHandle(self.w)
        k.ClosePseudoConsole(self.pc)
        self.t.join(3)
        k.CloseHandle(self.r)
        k.CloseHandle(self.pi.p)
        k.CloseHandle(self.pi.t)

    # Pointer, as an SGR report. Rows and columns count from zero.
    def mouse(self, b, row, col, up=False):
        self.send(f"\x1b[<{b};{col + 1};{row + 1}{'m' if up else 'M'}")

    def click(self, row, col):
        self.mouse(0, row, col)
        self.settle()
        self.mouse(0, row, col, up=True)
        self.settle()
