#!/usr/bin/env python3
# forward.py - tell a function that only passes its arguments on from one that does work.
# Module: tool (Python 3).
# Owns: a length decoder for the few instructions such a function is made of.
# Depends: coff.py for what a token is.
"""`f(a, b) { return g(a, b, 0, 0); }` is the same bytes in every program that has a call of
that shape, however long the argument list makes it. Its length is no evidence of a name. What
is evidence is where it reads and writes in a structure, so three fields clear it."""
from __future__ import annotations

import coff

PREFIX = {0x66, 0xF2, 0xF3}
SINGLE = {*range(0x50, 0x60), 0x90, 0xC3, 0xC9, 0xCC}  # push, pop, nop, ret, leave, int3
# Moves with a ModRM byte: mov, lea, movsxd, movzx, movsx and the vector ones.
MOVES = {0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x63, *(0x0F00 | b for b in (
    0x10, 0x11, 0x12, 0x13, 0x16, 0x17, 0x28, 0x29, 0x6E, 0x6F, 0x7E, 0x7F, 0xB6, 0xB7, 0xBE,
    0xBF, 0xD6))}
IMMEDIATE = {0xC6: 1, 0xC7: 4, 0x83: 1, 0x81: 4}
STACK = 4  # the number of rsp in a ModRM byte
FRAME = {4, 5}  # and of the two registers that arguments and locals are reached through
ALIAS = {(0x48, 0x8B, 0xC4): 0, (0x8B, 0xC4): 0, (0x4C, 0x8B, 0xDC): 11}  # a copy of rsp, first
FIELDS = 3
SHORT = 40  # fixed bytes under which a second call adds nothing either
GUARD = 10  # of them, the ones that each half of a stack check takes
COOKIE = ((0x48, 0x33, 0xC4), (0x33, 0xC4), (0x33, 0xC5))  # the /GS stack check: xor rax, rsp
CHECK = ((0x48, 0x33, 0xCC, 0xE8), (0x33, 0xCC, 0xE8), (0x33, 0xCD, 0xE8))  # and at the end


def small(tokens, at: int, size: int) -> bool:
    """A number that turns up anywhere, or one the linker writes. The other kind, such as
    the first word of a hash, is what a pattern is for."""
    part = tokens[at:at + size]
    if any(t >= coff.WILD for t in part):
        return True
    value = int.from_bytes(bytes(part), "little")
    return value < 0x10000 or value >= (1 << 8 * size) - 0x10000


def field(tokens, at: int, high: int, stack: set[int]) -> bool:
    """True when a ModRM byte reaches into a structure, further than its first members.
    What lies below a register is a local, since nobody keeps members there."""
    mod, base = tokens[at] >> 6, tokens[at] & 7
    if base == 4 and mod != 3:
        at += 1
        base = tokens[at] & 7
    return mod in (1, 2) and base + high not in stack and (mod == 2 or 8 < tokens[at + 1] < 0x80)


def operand(tokens, at: int) -> int:
    """Where the instruction goes on after a ModRM byte, its SIB and its displacement."""
    mod, rm = tokens[at] >> 6, tokens[at] & 7
    at += 1
    if mod == 3:
        return at
    if rm == 4:
        rm = 5 if mod == 0 and tokens[at] & 7 == 5 else 4
        at += 1
    return at + (4 if mod == 2 or (mod == 0 and rm == 5) else mod)


def step(tokens, at: int, x86: bool, stack: set[int]) -> tuple[int, int, int]:
    """The next instruction, whether this one is a call and whether it uses a field. The
    first is -1 when it does work of its own."""
    while tokens[at] in PREFIX:
        at += 1
    wide = not x86 and 0x40 <= tokens[at] <= 0x4F
    big, high = wide and tokens[at] & 8, 8 * (wide and tokens[at] & 1)
    at += wide
    op = tokens[at]
    at += 1
    if op == 0x0F:
        op = 0x0F00 | tokens[at]
        at += 1
    if op in SINGLE:
        return at, 0, 0
    if op in (0xE8, 0xE9):
        return at + 4, 1, 0
    if op in (0x68, 0x6A, 0xC2) or 0xB8 <= op <= 0xBF:
        size = {0x6A: 1, 0xC2: 2}.get(op, 8 if big and op != 0x68 else 4)
        return (at + size if small(tokens, at, size) else -1), 0, 0
    reg, same = tokens[at] >> 3 & 7, tokens[at] >> 6 == 3
    if op in MOVES:
        return operand(tokens, at), 0, field(tokens, at, high, stack)
    if op == 0xFF and reg in (2, 4, 6):  # call, jump and push through memory
        return operand(tokens, at), int(reg != 6), field(tokens, at, high, stack)
    if op in (0x31, 0x33) and same and reg == tokens[at] & 7:  # a register set to zero
        return at + 1, 0, 0
    clears = op == 0x83 and reg == 4 and tokens[operand(tokens, at)] == 0  # and [x], 0
    if op in (0xC6, 0xC7) or clears or (op in IMMEDIATE and same and tokens[at] & 7 == STACK):
        end = operand(tokens, at)
        size = IMMEDIATE[op]
        return (end + size if small(tokens, end, size) else -1), 0, field(tokens, at, high, stack)
    return -1, 0, 0


def guard(tokens, at: int) -> int:
    """How long the piece of a /GS stack check at this place is, or 0."""
    for code in CHECK:
        if tuple(tokens[at:at + len(code)]) == code:
            return len(code) + 4
    return next((len(c) for c in COOKIE if tuple(tokens[at:at + len(c)]) == c), 0)


def forwards(tokens, x86: bool) -> bool:
    """True when these bytes only move values about, and make one call at most, or two in little
    space. Without any call they are the start of a larger function: registers being saved."""
    at = calls = fields = 0
    size = sum(t < coff.WILD for t in tokens)
    stack = FRAME | {reg for code, reg in ALIAS.items() if tuple(tokens[:len(code)]) == code}
    while at < len(tokens):
        skip = guard(tokens, at)
        if skip:
            at, size = at + skip, size - GUARD
            continue
        try:
            at, call, one = step(tokens, at, x86, stack)
        except IndexError:  # the opening was cut inside an instruction
            break
        calls, fields = calls + call, fields + one
        if at < 0 or fields >= FIELDS:
            return False
    return calls <= 1 + (size < SHORT)
