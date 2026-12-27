# flirt-signatures.md - the pattern language, the built in database and its provenance.
# Module: docs (Markdown).
# Owns: what a signature means, what was verified, and what is deliberately not claimed.
# Depends: src/features/lib/re_flirt.h, src/features/lib/re_sigfile.h, .rules/rules.md.

## What a signature is

A signature is a byte pattern, a name, and a module. It is compared against the first
bytes of a function that recursive descent already recovered. A match on the opening
bytes is evidence about what a function is, and a function that matches nothing is left
unnamed; it is never given a name that a pattern did not earn.

## The pattern language

Tokens, separated by optional spaces:

| Token | Meaning |
|---|---|
| `hh` | exactly this byte |
| `??` | any byte |
| `h?` | high nibble fixed, low nibble any |
| `?h` | low nibble any, high nibble fixed |
| `!hh` | any byte except this one |
| `@` | four bytes of a relative displacement |

A pattern that is malformed, longer than 256 bytes, or whose slack covers every byte it
claims is refused at compile time rather than loaded. That matters more than it looks:
a signature that cannot match anything still counts as a loaded signature, so a file
that does nothing reads exactly like a database that found nothing.

An optional trailing slack field says how many bytes at the end of the pattern the
signature makes no claim about. It is how one pattern covers a prologue whose final
stack adjustment is not known in advance.

Wildcarded bytes are worth thinking about before they are written. A pattern wildcarded
down to something generic earns a confident wrong name, which is worse than no name at
all, so the built in entries below keep their claim as wide as the verification allowed.

## Signature files

The native format, one signature per line, `#` starting a comment:

    memcpy : vcruntime : 488bc14c8d15@4983f80f0f87@
    memset : vcruntime : 488bc14c8bc94c8d15@ : 4
    PLH::x64Detour::hook : polyhook2 : 48895c2408@4883ec20

A `::` belongs to the field it is in, so a C++ name needs no quoting.

The IDA `.pat` dialect is read as well, chosen by the file's suffix. The subset supported
is: entries separated by a line of eight or more dashes, a header line of
`<crc16> <length> <name>`, the pattern in hex with `.` or `?` for a wildcard half byte
and two of them for a whole one, then a line of three dashes, then tail bytes.

Two limits in that reader are deliberate and stated rather than hidden:

- The **crc16 is read and not enforced.** The polynomial behind it is not reproducible
  from the format's documentation, and checking against a guessed one would reject valid
  signatures while looking like a real check.
- The **length field is checked for shape only**, for the same reason.
- **Tail bytes are read past, not applied.** They are for matching functions whose
  pattern does not start at the entry, which this matcher does not do, so an entry that
  needs them contributes its pattern and not its tail.
- Binary `.sig` files are **not** read. The format is not documented reliably enough to
  implement without guessing, and shipping vendor signature files is not an option.

The reader was built from the format's description and is covered by hand written
fixtures. It has **not** been run against a vendor produced `.pat` file, because none was
available. A file outside the subset is counted as refused, so the failure mode is a
refusal count rather than a wrong match.

## How the built in database was built

Nothing in the table was written from memory. The procedure was:

1. Compile a small program with `/MT /O2` so the static runtime is linked in, and with
   `/MAP` so the linker states the address of every public symbol.
2. Read the map to get the true address of each function to be covered.
3. Read the bytes at those addresses out of the built image.
4. Write a pattern from those bytes, with `@` over the displacements that a link decides.
5. Verify by running the tool over that image and checking that each signature named the
   function **at exactly the address the map states**, and that no other function was
   named.

Step 5 is the part that makes the rest more than an assertion. The run reported 9 named
functions out of 349 recovered: the 9 expected ones, at the 9 expected addresses, and
nothing else. Each one was also confirmed by hand from its disassembly; the security
cookie check, for example, disassembles to compare, rotate, test, return, and then a jump
to the failure report, which is what that function is.

A second check was run on unrelated binaries. On a 12.8 KB x64 driver the only built in
signature that fires is `__security_check_cookie`, which is correct: that driver links
the static runtime's `/GS` check and nothing else from the CRT. A signature that had fired
on unrelated code would have been deleted before it was committed.

### Provenance

| Entry | Source | Verified against |
|---|---|---|
| `gs_cookie_init`, `guard_dispatch_icall` | compiler idioms | their own shape; they are named for what they are |
| `__security_check_cookie` | MSVC x64 static runtime | linker map address, plus hand reading of the disassembly |
| `__chkstk` | MSVC x64 static runtime | linker map address |
| `memcpy`, `memset`, `memcmp`, `strlen`, `strcat`, `strcpy`, `strcmp` | MSVC 14.51 x64 `libvcruntime` and `libucrt` | linker map address |
| `__security_check_cookie` (also) | as above | fires on two independent real drivers at a plausible address |

`memcpy` and `memmove` share one implementation in this runtime, so the address resolves
to whichever name the linker chose; only `memcpy` is listed, and a reader whose runtime
differs can load that runtime's patterns as a file.

`scripts/gen_flirt.py` reads the CRT archives that are installed and writes
`scripts/flirt/crt.sig`. A missing archive is a skip line. An import thunk whose
bytes are shared, or shorter than twelve bytes, is skipped rather than named.
The MinGW lines in that file are the opening bytes of `cabs`, `cabsf`, and
`___chkstk_ms` from the archives on this machine. glibc is not installed, and
the file says so.

## What is compiled into the program

The files under `scripts/flirt` are built in, so every command, the view and MCP use them
and nothing has to be loaded. There is one file per set and processor, such as
`runtime-x64.sig`. A name found this way carries the library in the report's `module` field.

| Set | Library | Functions | Patterns | Read from |
|---|---|---|---|---|
| runtime | vcruntime | 1346 | 5269 | the static runtimes of MSVC 14.29, 14.34, 14.38, 14.44 and 14.51 |
| runtime | ucrt | 2084 | 6892 | the Windows SDK's static C library |
| runtime | msvcp, concrt | 2655 | 10820 | the static C++ library and concurrency runtime of the same five toolsets |
| runtime | stl | 1304 | 16886 | the C++ templates of both compilers, compiled from `stl.cpp` |
| runtime | mingw | 1357 | 2327 | mingw-w64, libgcc and winpthreads, GCC 14.2 and 16.2 |
| runtime | libstdcxx | 1141 | 3712 | libstdc++ and libsupc++, GCC 14.2 and 16.2 |
| crypto | openssl | 7707 | 7769 | MSYS2's static libcrypto and libssl |
| crypto | gmp | 779 | 1316 | MSYS2's static library |
| crypto | mbedtls | 2056 | 13244 | 82e6999 (v3.6.8), v2.28.8, v3.4.1 |
| crypto | libsodium | 589 | 2594 | b31e160 (1.0.23), 1.0.18, 1.0.20 |
| crypto | cryptopp | 1908 | 7544 | 843d74c (8.9.0), 8.6.0 |
| crypto | blake3 | 80 | 266 | 3d2992d (1.8.9), 1.5.4 |
| crypto | tinyaes, cryptoalgs | 68 | 774 | 2385675 and cfbde48 |
| crypto | zstd | 1146 | 4635 | 916e8e7 (v1.6.0), v1.5.2, v1.5.7 and MSYS2's static library |
| crypto | lzma | 399 | 1533 | 4ff438e (v5.8.5), v5.4.6 and MSYS2's static library |
| crypto | sevenzip | 629 | 2632 | d3296e3 (26.06), 23.01: the C part of 7-Zip, which is the LZMA SDK |
| crypto | brotli | 510 | 1884 | db24a98 (v1.2.1), v1.0.9, v1.1.0 and MSYS2's static library |
| crypto | lz4 | 240 | 1297 | aa4647f (v1.11.1), v1.9.4, v1.10.0 |
| crypto | miniz | 145 | 728 | 77d0dce (3.1.2), 2.2.0, 3.0.2 |
| crypto | libdeflate | 146 | 560 | d168ceb (v1.27), v1.19 |
| crypto | snappy | 96 | 444 | 9c28114 (1.3.1), 1.1.10 |
| crypto | bzip2 | 54 | 152 | 6a8690f (1.0.8) and MSYS2's static library |
| crypto | xxhash | 137 | 440 | c87183a (v0.8.4), v0.8.1 and MSYS2's static library |
| crypto | smhasher | 34 | 387 | 07bb4de: MurmurHash, CityHash, SpookyHash, SuperFastHash, lookup3 |
| hooks | minhook | 37 | 530 | 6c159f4, v1.3.3, v1.3.4 |
| hooks | detours | 222 | 2045 | 8ec4770, v4.0.1 |
| hooks | polyhook2 | 148 | 1207 | 49883b3 |
| hooks | dynohook | 161 | 1191 | 3167aea |
| hooks | safetyhook | 89 | 943 | 2d7ce04, v0.6.9, v0.7.0 |
| hooks | easyhook | 158 | 1283 | 16f641c |
| hooks | funchook | 44 | 530 | b499170 |
| hooks | subhook | 17 | 117 | 83d4e1e |
| hooks | hooklib | 29 | 226 | 2b1038c |
| hooks | kiero | 3 | 22 | 5539f06 |
| hooks | blackbone | 435 | 2316 | 5ede6ce |
| libs | zydis, zycore | 358 | 2123 | 4dccded, v4.0.0, v4.1.0 |
| libs | asmjit | 1522 | 3008 | c5e044a and the copies in polyhook2 and dynohook |
| libs | asmtk | 8 | 23 | the copies in polyhook2 and dynohook |
| libs | imgui | 1462 | 14879 | 34e18a4, v1.89.9, v1.90.9, v1.91.9b |
| libs | zlib | 164 | 1198 | 3a4e515, v1.2.11, v1.2.13, v1.3.1 |
| libs | lua | 1179 | 7788 | v5.1.1, v5.3.6, v5.4.6 |
| kernel | kcrt | 335 | 485 | the WDK's C runtime and stack cookie libraries, 10.0.26100 and 10.0.28000 |
| kernel | wdk | 275 | 385 | its other static libraries: safe strings, wdmsec, aux_klib, USB, the arbiter and more |
| kernel | rdbss | 350 | 598 | its redirector libraries, rdbsslib and rxce |
| kernel | wdf | 7 | 18 | the startup code KMDF links into a driver, 1.15 to 1.35 |
| kernel | blackbone | 124 | 373 | the driver in 5ede6ce, x64 only |
| kernel | hooklib | 67 | 326 | 2b1038c, compiled for the kernel |
| kernel | zydis | 196 | 1238 | 4dccded, compiled for the kernel |

The runtime set, and the crypto rows that say MSYS2, are read out of the static libraries a
toolchain installs. A linker copies functions out of those files unchanged, so the patterns
are the code that ends up in programs. Everything else is the projects' own sources, compiled
for x64 and x86 with MSVC 14.51 at up to six settings and with GCC where the code allows it.
zstd, lzma, brotli, bzip2 and xxhash have both: MSYS2's copies for GCC, the sources for MSVC.

The older MSVC runtimes are the `Microsoft.VC.<version>.CRT.<arch>.Desktop.base` packages the
Visual Studio Installer downloads, listed with their hashes in Microsoft's release manifest.
Unpacked under `<work>/vc/<version>/lib/<arch>`, they are read like an installed toolset.
They are covered by the Visual Studio licence and are not part of this repository; only the
patterns read out of them are.

The kernel set comes from an installed WDK. Its static libraries are read like a runtime, and
the three projects are compiled with `/kernel` and the flags of a WDK project; `kernel.py`
holds both lists. The WDKs read here have no 32 bit libraries besides KMDF's, so a 32 bit
driver gets names from that and from HookLib and Zydis only. Where a runtime library has the
same bytes, the name keeps the runtime's module.

### How they were made

    python scripts/siglib/build.py <work>             # compile every library and setting
    python scripts/siglib/harvest.py <work>           # write the .sig files
    python scripts/siglib/verify.py <work> <antistrefo.exe>    # mark its answers

`harvest.py` reads names, bytes and relocations out of the object files, opens every byte a
link decides, and cuts a pattern at 96 bytes or later. A function is left out when what
remains is too short, when another name in any of the libraries opens with the same bytes,
or when it is a destructor or an assignment, which say what the members are and not whose
they are. A function that only moves its arguments about and makes a call is left out as
well, by `forward.py`, however long its argument list makes it: any program that has a call
of that shape has those bytes. So is an opening that saves registers and nothing else,
unless the pattern can be made long enough to reach what the function does. `drop.txt` lists
the patterns that passed all of that and still named something else in a check.

`<work>/src/<library>` holds a clone per library, and `libs.py` and `cryptolibs.py` say how
each is compiled. Some need a header under `<work>/gen` that their own build would have written:
`dynohook_export.h`, funchook's and xz's `config.h`, libsodium's `version.h`, Snappy's
`snappy-stubs-public.h` and `miniz_export.h`. Crypto++ needs one that brings back an iterator
MSVC 14.51 no longer has. None of its constructors has a signature: they store the addresses
of tables, and those of a hundred classes differ in nothing else.

`verify.py` links each library into a DLL without exports and compares every name with
the linker's own map, so nobody judges a match by looking at it. Its settings come in
three groups: the ones patterns are made from, the ones a wrong pattern is dropped after,
and with `--final` the ones that are only ever used to report. A group that has taught
something is spent and joins the second; that has happened once.

### What was measured

| Check | Functions found | Right | Wrong |
|---|---|---|---|
| x64, unseen settings, first group | 109,268 | 35,325 | 31 |
| x86, unseen settings, first group | 160,738 | 35,176 | 46 |
| x64, unseen settings, second group | 105,713 | 31,400 | 141 |
| x86, unseen settings, second group | 137,994 | 25,264 | 92 |
| 39 Windows files with none of the libraries outside the runtime set in them, Microsoft's own cryptography among them | 279,403 | | 0 |

So between one name in 900 and one in 240 was wrong, and which settings a program was built
with decides where in that range it falls: the worst was GCC at `-O3`, with 93 of 8,579. Most
of the wrong names are another function of the same library, such as `BERDecode` for a `Load`
that does nothing else. These are the first answers for settings that had been used for
nothing. The patterns that were wrong have been dropped since, and asked again the set makes
none of these mistakes, which only says that they are gone. Three small images are missing
from the second group, because an antivirus removed them.

The runtimes were measured by leaving one toolset out and asking how many of its functions
the patterns of the others name:

| Toolset left out | Functions | Named with 14.51 alone | With the other four | Wrong |
|---|---|---|---|---|
| 14.29, x64 | 7,554 | 930 | 2,617 | 6 |
| 14.34, x64 | 7,778 | 952 | 2,898 | 2 |
| 14.38, x64 | 7,834 | 1,095 | 2,822 | 8 |
| 14.44, x64 | 8,680 | 1,473 | 2,382 | 166 |
| 14.29, x86 | 7,456 | 840 | 2,483 | 6 |
| 14.34, x86 | 7,694 | 875 | 2,809 | 2 |
| 14.38, x86 | 7,754 | 1,008 | 2,738 | 10 |
| 14.44, x86 | 8,587 | 1,315 | 2,171 | 180 |

Most of the wrong ones for 14.44 are helpers of the vector algorithms, which Microsoft moved
to another namespace after that version. Where the same bytes have had two names, the shipped
set, which has read both, gives neither.

These builds share a compiler with the patterns. Libraries that other people compiled are
the harder question, and their export tables give the true names. With the table hidden from
the tool, none of the names it gave an exported function was wrong, and it named:

| Build | Exports named |
|---|---|
| libsodium, x64, MSVC 14.43 and 14.16 | 25 of 373, 20 of 352 |
| liblzma, lz4, zstd, x64, MSVC 14.38 to 14.41 | 17 of 114, 16 of 93, 10 of 179 |
| bzip2, xxHash, Snappy, x64, MSVC 14.38 to 14.41 | 5 of 24, 3 of 48, 8 of 221 |
| Brotli, x64, MSVC 14.41 | 0 of 14, and 6 functions behind them |
| liblzma, bzip2, zstd, x64 MinGW | 78 of 114, 23 of 35, 121 of 598 |
| lz4, zstd, x64 MSYS | 38 of 100, 149 of 598 |

Three wrong names did turn up in these files before the set was finished, and the patterns
behind them are gone. An earlier version of the set was asked the same about zlib, Lua and
MinHook, and of the exports it had a pattern for it matched:

| Build | Matched |
|---|---|
| zlib, fourteen x64 DLLs, MSVC 14.14 to 14.44 and MinGW | 10 to 31 of 78 to 90 |
| Lua 5.4.6, x64, MSVC 14.39 | 36 of 135 |
| Lua 5.3.0, x64 and x86, MSVC 14.16 | 0 of 131 |
| zlib, x86 MinGW | 0 of 97 |
| MinHook 1.3.2 and 1.3.3, x64 debug builds, MSVC 9.0 to 14.1 | none of its functions |

The kernel set was asked separately, before the rest of the program was built with it:

| Check | Functions | Named | Wrong |
|---|---|---|---|
| Blackbone's driver, HookLib and Zydis, x64, final settings | 908 | 405 | 0 |
| HookLib and Zydis, x86, final settings | 648 | 354 | 0 |
| 2,400 user mode Windows files, all but `kcrt` | 2,658,937 | | 0 after 13 patterns were dropped |
| 12 files of 32 bit Windows | 102,829 | | 0 |

Export tables and two file system drivers gave 8 more patterns away, among them `_makepath`
for `_wmakepath`, and those are dropped as well. Of the 203 exports the set names now, none is
wrong, which only says that those are gone. On 483 kernel files of one Windows 11 machine the
named functions went from 766 to 4,771 of 256,781. Most of them are the C runtime, and without
symbols nobody has checked each one. User mode code has the same safe string functions under
other names, `StringCbCopyW` for `RtlStringCbCopyW`, so the patterns that fired there are
dropped and some of those functions stay unnamed in drivers.

So a name is good evidence that a library is there, and a missing name is no evidence that
it is not. Code that comes ready made, the C runtime above all, is recognised far better
than code everyone compiles for themselves. C++ templates carry over poorly from one
toolset to the next, debug builds are close to one compiler version each, and Clang has
not been tried. For Linux there are no signatures yet: a Linux file's names come from its
own symbols and from the shapes below.

## Names that need no signature

Some functions are written by the compiler or the linker, and what they are follows from
their own few instructions or from a table in the file. `src/features/stub` names them
after the signatures have run, and only what still has no name.

| Name | What it is |
|---|---|
| `j_<name>` | one jump, to an import or to another function |
| `__imp_load_<name>` | the first call of a delay-loaded import |
| `<name>@plt`, `plt_bind_<n>` | a Linux import stub, and the step that has the loader look it up |
| `sys_<name>` | a wrapper around one Linux system call |
| `syscall_0x<n>` | the same on Windows, where a number means another call in every build |
| ``<method>`adjustor{n}'`` | corrects `this` by n bytes and jumps to the method |
| `<function>$catch$<n>`, `$dtor$`, `$filt$`, `$fin$`, `$except$` | a piece of that function which an exception table points at |
| `__std_terminate` | the shared step that ends a program on an exception it promised not to throw |

## Algorithms

`algos <file>` answers a different question: not which library a function came from, but
which published algorithm a file carries, whoever wrote it. `src/features/algo` knows 100
of them, from AES, SHA-2, RSA paddings and elliptic curves to CRCs, Deflate, LZMA,
Zstandard and Mersenne Twister, and looks for three kinds of evidence:

- **a constant table in the data**, compared byte by byte, with the functions that use it;
- **constants inside one function's instructions**, where several of a set have to be in the
  same function, and each has to be a real operand once that function is decoded;
- **processor instructions made for it**, such as `aesenc` or `sha256rnds2`.

A table found this way has a label, `AES_S_box` or `CRC_32_table`, wherever its address is
printed: in the listing, in pseudo-code and in the view's name search.

`python scripts/algo/build.py` writes the data. It works the tables out from each
algorithm's definition wherever there is one. `borrowed.txt` holds the rest, tables that no
formula gives, and says where they were read from.

What it does not see: an algorithm whose code has neither tables nor telling constants, an
LZMA decoder for one; a 64-bit constant that 32-bit code loads in two halves; and which
functions use a table that is only reached through the address of its neighbour.

## What is not claimed

- **The CRT entries are version specific on purpose.** They were verified against the
  runtime of the toolchain that built this project, and a different runtime version may
  use different bytes. That is what per version signature files exist for, and why a file
  can be loaded over the built in set.
- **A match is evidence, not a fact.** A pattern is compared against the opening bytes of
  a function, which is what FLIRT has always done and why a match carries its module and
  its signature text in the report rather than just a name.
- **Coverage is measured, not promised.** The honest summary is the one produced by
  running the tool over a binary: `funcs` reports `named`, and `analyze` reports the
  signature pass count, so a claim about coverage can be checked rather than believed.
