# definitions.py - recognize and rename one emitted C-like function definition.
# Module: tool (Python 3).
# Owns: definition checks, including lexical masking of comments and literals.
# Depends: Antistrefo's single plain declarator output; not a full C parser.
from __future__ import annotations

import re

from harness import IDENTIFIER

TOKEN = re.compile(
    r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\\n])*"|'
    r"'(?:\\[\s\S]|[^'\\\n])*'|[A-Za-z_][A-Za-z_0-9]*|\S"
)
BAD_PREFIX = frozenset({"if", "while", "for", "switch", "return", "goto", "else", "do"})
ATTRIBUTES = frozenset({"__attribute__", "__attribute", "__declspec"})


def tokens(text: str) -> list[re.Match]:
    return [t for t in TOKEN.finditer(text) if not t[0].startswith(("//", "/*"))]


def closing(ts: list[re.Match], start: int, left: str, right: str) -> int | None:
    depth = 0
    for i in range(start, len(ts)):
        if ts[i][0] == left:
            depth += 1
        elif ts[i][0] == right:
            depth -= 1
            if not depth:
                return i
    return None


def signature_tokens(ts: list[re.Match]) -> list[re.Match]:
    """Ignore GNU/MS attributes while recognizing the declarator, keeping their text."""
    filtered, i = [], 0
    while i < len(ts) and ts[i][0] != "{":
        if ts[i][0] in ATTRIBUTES and i + 1 < len(ts) and ts[i + 1][0] == "(":
            end = closing(ts, i + 1, "(", ")")
            if end is None:
                return []
            i = end + 1
        else:
            filtered.append(ts[i])
            i += 1
    return filtered + ts[i:]


def definition_name(ts: list[re.Match]) -> int | None:
    paren = next((i for i, t in enumerate(ts) if t[0] == "("), -1)
    if paren < 2 or not IDENTIFIER.fullmatch(ts[paren - 1][0]):
        return None
    prefix = [t[0] for t in ts[:paren - 1]]
    if prefix[0] in BAD_PREFIX or not IDENTIFIER.fullmatch(prefix[0]):
        return None
    if any(v != "*" and not IDENTIFIER.fullmatch(v) for v in prefix):
        return None
    params = closing(ts, paren, "(", ")")
    if params is None or params + 1 >= len(ts) or ts[params + 1][0] != "{":
        return None
    end = closing(ts, params + 1, "{", "}")
    if end is None or end != len(ts) - 1:
        return None
    return paren - 1


def rename_definition(text: str, name: str) -> str:
    """Reject prose, declarations, fragments, and multi-function blobs."""
    ts = signature_tokens(tokens(text))
    pos = definition_name(ts)
    if pos is None or not IDENTIFIER.fullmatch(name):
        raise ValueError("not a single function definition with a plain declarator")
    old = ts[pos][0]
    # Rename the definition and direct self calls, without touching comments or strings.
    for i in range(len(ts) - 2, pos - 1, -1):
        token = ts[i]
        if token[0] == old and ts[i + 1][0] == "(":
            text = text[:token.start()] + name + text[token.end():]
    return text.rstrip() + "\n"
