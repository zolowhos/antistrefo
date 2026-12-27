<div align="center">
<img src="Antistrefo.png" width="50%">
<img src="Banner.png" width="50%">
</div>

<p align="center">
  <b>A Software Reverse Engineering Framework</b><br>
  Light Weight, Blazing Fast & Easy to setup and get started
</p>

<p align="center">
  <img src="https://img.shields.io/github/v/release/zolowhos/antistrefo?label=version" alt="version">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT licensed">
  <img src="https://img.shields.io/badge/language-C11%20%2B%20C%2B%2B17-blue" alt="C11 and C++17">
  <img src="https://img.shields.io/badge/tests-41%20targets-brightgreen" alt="41 test targets">
</p>

---

## What it is

Antistrefo opens a PE executable or library and shows you what it found. It has three
faces and they are the same program:

- **A full screen view** in the terminal, with a function list beside a control flow graph,
  the listing, pseudo-source and six more pages. Every name and address in it leads
  somewhere, by click or from the keyboard. Opening a file recovers functions immediately.
- **Reports** on stdout, as a framed table for a person or JSON for a program.
- **An MCP server** over stdio, so an assistant can call the same passes as tools.

Analysis has two tiers. The **entry pass** is the fast one: it makes a file usable in
seconds, with the same caps the reports have always used. The **deep pass** lifts those
caps, reconciles the exception table, sweeps for functions nothing called, and writes a
`<file>.asdb` sidecar next to the binary. The next open of that file loads the sidecar
instead of scanning again, so the view, the CLI and MCP all read the same result.

Functions from **known libraries get their names back**. Signatures are built in for

- the C and C++ runtimes of Visual Studio 2019 to 2026 and of MinGW,
- MinHook, Detours, PolyHook 2, DynoHook, SafetyHook, EasyHook, funchook, subhook, HookLib,
  kiero and Blackbone,
- OpenSSL, mbedTLS, libsodium, Crypto++, GMP, BLAKE3, tiny-AES-c and crypto-algorithms,
- zlib, zstd, xz, 7-Zip's LZMA code, Brotli, LZ4, Snappy, bzip2, miniz, libdeflate, xxHash,
  MurmurHash and CityHash,
- Zydis, asmjit, Dear ImGui and Lua,
- the Windows Driver Kit's static libraries, the KMDF startup code, and the kernel mode builds
  of Blackbone's driver, HookLib and Zydis.

System call wrappers, import stubs, thunks and the pieces of an exception handler are named
from their own shape, and `algos` tells which ciphers, hashes and compression formats a file
carries, whoever wrote them. `docs/flirt-signatures.md` says how often all of this is right
and what it misses.

**64-bit Linux files** open too. The view and `funcs`, `disasm`, `cfg`, `decompile`, `xrefs`,
`jtables`, `strings`, `algos` and `analyze` work on them, with imports, strings and system
calls named. `info`, `triage`, `sections`, `imports`, `exports`, `search` and `rules` still
want a Windows file and say so.

A result is kept whole. A pass does not drop a function, a string, an edge, or
decompiled text because it crossed a fixed size.

## Quick start

```console
$ antistrefo                     # opens the view on its welcome screen
$ antistrefo triage driver.sys   # the fast first look
$ antistrefo deep driver.sys     # the deep tier, written to driver.sys.asdb
$ antistrefo gui driver.sys      # opens the view straight onto that file
```

Three ways in, and the first is usually what you want:

| | |
|---|---|
| **Run it** | Opens the view and asks for a file |
| **Drop a file on it** | Explorer passes the path; it opens straight away |
| **`antistrefo shell`** | A prompt, for driving the reports one at a time |

### Inside the view

The first page is the **graph** of the selected function: a box per basic block, and a line
for every way out of it. A taken branch is green, thin and leaves from a `T`; one not taken
is red, dotted and leaves from an `F`; a jump or a switch is blue and double. Each of them
can be told apart without colour. The other pages are pseudo-code, hex, classes, imports,
exports, references and strings.

| Key | Mouse | What it does |
|---|---|---|
| <kbd>Enter</kbd> | click a name or address | Follow it. A call goes to the function, a branch to its block, data to the hex page, an import to the list of its references |
| <kbd>Esc</kbd>, <kbd>Alt</kbd>+<kbd>←</kbd> | side button, `<back>` | Back to where you came from |
| <kbd>Ctrl</kbd>+<kbd>Enter</kbd>, <kbd>Alt</kbd>+<kbd>→</kbd> | side button, `<forward>` | Forward again |
| <kbd>↑</kbd> <kbd>↓</kbd> <kbd>PgUp</kbd> <kbd>PgDn</kbd> <kbd>Home</kbd> <kbd>End</kbd> | click a line | Move in the list or on the page; <kbd>Tab</kbd> changes which |
| <kbd>,</kbd> <kbd>.</kbd> | | The previous and the next link |
| <kbd>←</kbd> <kbd>→</kbd>, <kbd>1</kbd> to <kbd>8</kbd> | click a page name | Change page |
| <kbd>h</kbd> <kbd>j</kbd> <kbd>k</kbd> <kbd>l</kbd>, <kbd>Shift</kbd>+arrows | drag, wheel, <kbd>Shift</kbd>+wheel | Pan the graph, scroll the other pages |
| <kbd>c</kbd> | click an edge | Centre the current block, or the one the edge leads to |
| <kbd>Space</kbd> | | Graph or listing |
| <kbd>g</kbd> | `<go to>` | Go to an address, an offset from the image base, or a name |
| <kbd>/</kbd> | | Find in the list or on the page |
| <kbd>x</kbd> | `<references>` | What refers to the thing under the cursor |
| <kbd>m</kbd> | click a menu | Open the menus |
| <kbd>o</kbd>, <kbd>?</kbd>, <kbd>q</kbd> | | Open another file, list the keys, leave |

References, strings and switch targets need the deep pass, which runs in the background on
the first open; until it is done those pages say so. A graph shows at most 1024 blocks, the
ones nearest the entry, and says how many it left out. The listing has them all.

## Building

Needs CMake 3.25+, Ninja, and **Clang/LLVM** (C11 + C++17). That is the primary
toolchain on Windows and Linux.

```console
$ cmake --preset clang-release         # -O2 + LTO; RE_ENABLE_DISASM=ON
$ cmake --build --preset clang-release
$ ctest --preset clang-release
```

On Windows with the MSVC SDK, prefer `clang-cl-release` (static CRT). Primary
presets: `clang-release`, `clang-debug`, `clang-asan`, `clang-cl-release`,
`clang-cl-debug`. Second compiler: `gcc-debug`. Legacy only (not the ship path):
`msvc-release`, `msvc-debug`, `msvc-asan`. The native x86-64 decoder needs only a
C11 compiler. With `RE_ENABLE_CAPSTONE` (default ON when disasm is enabled),
CMake fetches Capstone 5.0.3 for ARM-64 behind `re_disasm`. Use
`-DRE_ENABLE_DISASM=OFF` for a parse-only build, or `-DRE_ENABLE_CAPSTONE=OFF`
to keep native x86 without Capstone.

## Commands

Every command also works as a plain command, so nothing is locked inside a session.

| Command | What it answers |
|---|---|
| `gui [file]` | Full screen view of the functions, in the terminal |
| `shell` | Line oriented prompt for driving the report commands |
| `triage <file>` | One call ingest view: layout, imports, devices, risk, capabilities |
| `info <file>` | Format, architecture, hashes and layout summary |
| `sections <file>` | Section table with per section entropy |
| `imports <file>` | Imported modules and symbols, delay-loaded ones too, demangled when possible |
| `exports <file>` | Exported symbols, demangled when possible |
| `strings <file>` | ASCII and UTF-16 strings, with a regex filter |
| `search <file>` | Find text, an immediate value, or a hex pattern with wildcards. A bare pattern that cannot be hex pairs is searched as text; `text:`, `imm:` or `sym:` prefix the pattern to force a mode |
| `funcs <file>` | Recovered functions with size, frame and call counts |
| `xrefs <file>` | Cross references, with imports, exports and strings named |
| `jtables <file>` | The jump table behind every indirect branch, with case targets. A function can have any number |
| `disasm <file>` | Disassemble a function or an address range |
| `decompile <file>` | One function as C-like source, with its calls named |
| `cfg <file>` | Control flow graph of one function: blocks, terminators, edges. An edge is `fall`, `taken`, `tail` (leaves the function) or `case` (jump table entries). A `call` block without an edge never returns. The whole graph, unless `--limit` or `--offset` asks for a page; a page adds `shown` and `more` |
| `regions <file>` | Classify each window as code, data, rdata or pad, with evidence |
| `vtables <file>` | C++ class tables, named from the image's own RTTI where it has any |
| `entropy <file>` | Windowed entropy, to locate packed or encrypted regions |
| `algos <file> [name]` | Ciphers, hashes, checksums and compression formats, with the tables, constants or instructions that give each away and the functions that use them |
| `rules <file>` | Capability findings, with the evidence that fired each rule |
| `analyze <file>` | Every pass, with per pass timing and what it could not tell. Uses `<file>.asdb` when one matches this file |
| `deep <file>` | The deep tier, in the foreground, written to `<file>.asdb` |
| `hexdump <file>` | Raw bytes at a file offset or an rva |
| `demangle` | Demangle one C++ symbol, no file needed |
| `mcp` | Run the MCP server over stdio |

### Flags

| Flag | Meaning |
|---|---|
| `--format json\|text` | Output shape. JSON is the default; `text` is the framed report |
| `--no-color` | Plain output. The `NO_COLOR` convention is honoured regardless |
| `--limit N` | Cap the rows. Default 200, which is also the agent context guard. `cfg` has no default and caps only when asked |
| `--offset N` | Skip the first N rows |
| `--off N`, `--rva N` | Hexdump: start at a file offset or at a relative virtual address |
| `--len N` | Hexdump: how many bytes |

## The database

`<file>.asdb` sits beside the binary, the way an IDA database sits beside its input.
It is versioned, keyed to that file by size and SHA-256, and read only through a
mapped view with every access bounds-checked. A file that has changed, or a database
that is truncated or from another format version, is refused and the entry pass runs
instead.

`deep` writes it. The full screen view starts the same pass in the background after
the entry pass and swaps to the database when the write finishes, and so does the
[MCP server](#as-an-mcp-server). `decompile` reads the precomputed text when the
sidecar is present, and decompiles live when it is not.
Renames live in the database's user section, or in the `.alt` sidecar when no database
exists yet.

The deep pass also records what it will not invent: packed or encrypted ranges, a
flattened dispatcher, a virtualized function, and an API resolved from a hash. Encrypted
bytes are marked. They are not unpacked.

## Output

Two shapes, chosen by a person or by the thing on the other end.

A person gets a framed report, drawn with box characters and picked out in colour:

```
+-Image---------------+ +-Layout--------------+
| architecture   x64   | sections        7    |
| image base   0x140000000 | imports       1    |
| entry       0x140041610 | exports       0    |
+----------------+-----+-------------------+
```

A program gets JSON, one object per call, always carrying `schema` and `tool`:

```json
{"schema":"antistrefo/1","tool":"funcs","functions":[{"va":"0x140001000","size":68,
 "insns":22,"cc":"ms64","arg_regs":["rcx"],"flags":["returns","unwind"]}],"total":829}
```

The same shape is what the MCP server speaks, so nothing has to be re-parsed to move
between them.

## As an MCP server

```console
$ antistrefo mcp
```

Speaks MCP over stdio, one JSON-RPC frame per line. Cursor (and other MCP clients)
spawn that command and keep the process for tool calls. Every report command that is
marked for MCP is available as a tool, so an assistant can run the passes and read
the same fields the CLI prints. Every argument a tool's schema advertises is
honoured - `addr`, `pattern`, `symbol`, `regex`, `--len`, paging and the rest reach
the command exactly as the CLI would pass them - and `--limit` stays the guard that
keeps a whole-file answer from filling a context window. A failing tool call returns
the command's own error, so "no disassembler for arm in this build" reaches the
caller instead of a silent empty answer. The full screen view and the shell prompt
are not tools: they need the terminal stdio lives on.

The server analyses a file once and answers every later call from that analysis. The
first call about a file pays for the entry pass; `open_database` starts the deep pass in
the background, and when it finishes the server writes `<file>.asdb` and carries on from
that. The next server, the view and the CLI all load the same sidecar. A rename shows in
the next answer, and a binary that changed on disk is analysed again. The server holds a
copy of the file rather than a view of it, so a linker can still overwrite the binary.

| Variable | Meaning |
|---|---|
| `RE_MCP_DEEP=0` | Never start the deep pass from MCP, and so never write a sidecar |
| `RE_MEM_MAX` | Memory the analyses kept between calls may use, in bytes. Default is a quarter of installed memory. The same value caps the deep pass |

To attach an agent to a **running GUI** instead of starting a fresh stdio server,
use `antistrefo mcp --attach [<endpoint>]`. The GUI hosts a side channel
(`tcp:127.0.0.1:<port>` or a unix socket); `--attach` only bridges stdin/stdout to
that endpoint. Pass the endpoint explicitly, set `ANTISTREFO_MCP`, or let it read
the path file the GUI wrote. Do not hardcode a port from another machine.

### Agent-host onboarding

Stdio `antistrefo mcp` is the portable entry for Cursor, Claude Code, Codex, Devin,
Freebuff, and similar MCP hosts. Portable snippets and a multi-host skill live at
[`.cursor/skills/antistrefo-mcp/`](.cursor/skills/antistrefo-mcp/SKILL.md)
(see `references/hosts.md`). Checked-in project examples:

| Host | Project config |
|---|---|
| Cursor | `.cursor/mcp.json` |
| Claude Code | `.mcp.json` |
| Codex | `.codex/config.toml` |
| Devin CLI | `.devin/mcp_config.json` |
| Freebuff | `.agents/mcp.json` |

Agents can run the skill to find or fetch a release/local binary, write the matching
entry, and smoke-check `tools/list`. You may still need to enable, trust, or approve
the server once in the host UI.


## Development

```console
$ powershell -NoProfile -ExecutionPolicy Bypass -File scripts\format.ps1
$ python scripts\check.py .
$ cmake --build --preset clang-release
$ ctest  --preset clang-release
```

The product version is the `RE_VERSION` line in `src/re_version.h`. Usage text, the
screen mark, the MCP server version, and the CMake project version all read that line.
The release tag is `v` plus that same number.

The gate is mechanical and it is not advisory. 41 CTest targets, and a set of rules
covering line and function caps, file banners, ASCII-only source, arena-only
allocation, and where output is allowed to be written. Two of those cost real time the
first time and are written down in `.cursor/rules/`:

- Source is **ASCII only**. Box and bullet glyphs go in as byte escapes.
- The formatter **reflows long banner lines**, which can push the fourth line of a file
  banner off the top and fail the build.

`tests/` is exempt from the output and string-call rules, so tests may use `printf` and
`strcmp`. Everything else is expected to hold.

## Licence

MIT. See [LICENSE](LICENSE).
