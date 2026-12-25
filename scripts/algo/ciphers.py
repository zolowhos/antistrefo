#!/usr/bin/env python3
# ciphers.py - the lookup tables of block and stream ciphers.
# Module: tool (Python 3).
# Owns: AES, DES, Blowfish, Twofish, Whirlpool, RC2 and the constants of ChaCha and Salsa20.
# Depends: number.py. A table is a (algorithm, kind, what, values, widths, options) row.
from __future__ import annotations

from number import gmul, pi_bits, rol

DES_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11,
           3, 60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53,
           45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
DES_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
           41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36,
           29, 32]
DES_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9,
         19, 13, 30, 6, 22, 11, 4, 25]
DES_S = (
    "e4d12fb83a6c5907" "0f74e2d1a6cb9538" "41e8d62bfc973a50" "fc8249175b3ea06d",
    "f18e6b34972dc05a" "3d47f28ec01a69b5" "0e7ba4d158c6932f" "d8a13f42b67c05e9",
    "a09e63f51dc7b428" "d709346a285ecbf1" "d6498f30b12c5ae7" "1ad069874fe3b52c",
    "7de3069a1285bc4f" "d8b56f03472c1ae9" "a690cb7df13e5284" "3f06a1d8945bc72e",
    "2c417ab6853fd0e9" "eb2c47d150fa3986" "421bad78f9c5630e" "b8c71e2d6f09a453",
    "c1af92680d34e75b" "af427c9561de0b38" "9ef528c3704a1db6" "432c95fabe17608d",
    "4b2ef08d3c975a61" "d0b7491ae35c2f86" "14bdc37eaf680592" "6bd814a7950fe23c",
    "d2846fb1a93e50c7" "1fd8a374c56b0e92" "7b419ce206adf358" "21e74a8dfc90356b",
)


def aes() -> tuple[list[int], list[int]]:
    box = [0] * 256
    p = q = 1
    while True:
        p = gmul(p, 3, 0x11B)
        q = gmul(q, 0xF6, 0x11B)  # the inverse of 3
        box[p] = q ^ rol(q, 1, 8) ^ rol(q, 2, 8) ^ rol(q, 3, 8) ^ rol(q, 4, 8) ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(box):
        inv[v] = i
    return box, inv


def mix(box: list[int], column: tuple[int, ...], poly: int) -> list[int]:
    """The first lookup table of a cipher that mixes a column after its S-box."""
    return [sum(gmul(v, c, poly) << 8 * i for i, c in enumerate(column)) for v in box]


def twofish(t: list[str]) -> list[int]:
    rows = [[int(c, 16) for c in r] for r in t]

    def ror4(v: int) -> int:
        return (v >> 1 | v << 3) & 15

    out = []
    for x in range(256):
        a, b = x >> 4, x & 15
        for t0, t1 in (rows[:2], rows[2:]):
            a, b = a ^ b, (a ^ ror4(b) ^ 8 * a) & 15
            a, b = t0[a], t1[b]
        out.append(b << 4 | a)
    return out


def whirlpool() -> list[int]:
    e = [int(c, 16) for c in "1b9cd6f3e874a250"]
    r = [int(c, 16) for c in "7cbde49f638a2510"]
    back = [e.index(i) for i in range(16)]
    out = []
    for x in range(256):
        u, low = e[x >> 4], back[x & 15]
        m = r[u ^ low]
        out.append(e[u ^ m] << 4 | back[low ^ m])
    return out


def rows():
    box, inv = aes()
    yield "AES", "cipher", "S-box", box, (1, 4), {}
    yield "AES", "cipher", "inverse S-box", inv, (1, 4), {}
    for what, b, col in (("round table", box, (2, 1, 1, 3)),
                         ("inverse round table", inv, (14, 9, 13, 11))):
        te = mix(b, col, 0x11B)
        for turn in range(4):
            name = f"{what} {turn}"
            yield "AES", "cipher", name, [rol(v, 8 * turn, 32) for v in te], (4,), {}
            swapped = [int.from_bytes(rol(v, 8 * turn, 32).to_bytes(4, "little"), "big") for v in te]
            yield "AES", "cipher", name, swapped, (4,), {}
    rcon = [1]
    while len(rcon) < 10:
        rcon.append(gmul(rcon[-1], 2, 0x11B))
    yield "AES", "cipher", "round constants", rcon, (4,), {}
    yield "AES", "cipher", "round constants", [v << 24 for v in rcon], (4,), {}
    frac = pi_bits(32 * 1100) & ((1 << 32 * 1100) - 1)
    pi = [frac >> 32 * (1099 - i) & 0xFFFFFFFF for i in range(18 + 1024)]
    yield "Blowfish", "cipher", "P-array", pi[:18], (4,), {}
    for i in range(4):
        yield "Blowfish", "cipher", f"S-box {i + 1}", pi[18 + 256 * i:][:256], (4,), {}
    yield "Twofish", "cipher", "q0 permutation", twofish(
        ["817d6f320b59eca4", "ecb81235f4a6709d", "ba5e6d90c8f32471", "d7f4126e9b3085ca"]), (1,), {}
    yield "Twofish", "cipher", "q1 permutation", twofish(
        ["28bdf76e31940ac5", "1e2b4c376da5f908", "4c75169a0ed82b3f", "b951c3de647f208a"]), (1,), {}
    wbox = whirlpool()
    yield "Whirlpool", "hash", "S-box", wbox, (1,), {}
    order = (1, 1, 4, 1, 8, 5, 2, 9)
    for turned in (order, order[::-1]):
        yield "Whirlpool", "hash", "round table", mix(wbox, turned, 0x11D), (8,), {}
    for text in (b"expand 32-byte k", b"expand 16-byte k"):
        yield "ChaCha20 or Salsa20", "cipher", "key setup text", list(text), (1,), {}
    yield "bcrypt", "hash", "magic text", list(b"OrpheanBeholderScryDoubt"), (1,), {}
    yield "bcrypt", "hash", "magic text", [int.from_bytes(b"OrpheanBeholderScryDoubt"[i:i + 4], "big")
                                             for i in range(0, 24, 4)], (4,), {}
    yield from des()


def des():
    ip = [58 + 2 * (r % 4) - (1 if r > 3 else 0) - 8 * c for r in range(8) for c in range(8)]
    fp = [ip.index(i + 1) + 1 for i in range(64)]
    for what, t in (("initial permutation", ip), ("final permutation", fp),
                    ("key permutation 1", DES_PC1), ("key permutation 2", DES_PC2),
                    ("round permutation", DES_P)):
        yield "DES", "cipher", what, t, (1, 4), {}
        yield "DES", "cipher", what, [v - 1 for v in t], (1, 4), {}
    for i, text in enumerate(DES_S):
        yield "DES", "cipher", f"S-box {i + 1}", [int(c, 16) for c in text], (1, 4), {}
