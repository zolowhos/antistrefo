#!/usr/bin/env python3
# others.py - constants of compression, public key, encoding and image code.
# Module: tool (Python 3).
# Owns: deflate, LZMA, LZX, LZ4, Snappy, Zstandard, primes, curves, lattices, base64, JPEG.
# Depends: number.py. See ciphers.py for what a row is.
from __future__ import annotations

from number import bitrev, e_bits, pi_bits, primes

UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER = UPPER.lower()
DIGITS = "0123456789"


def growing(first: int, extra: list[int]) -> list[int]:
    """Where each code starts when code i carries extra[i] more bits."""
    out = [first]
    for bits in extra:
        out.append(out[-1] + (1 << bits))
    return out


def compression():
    order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]
    len_extra = [0] * 8 + [b for b in range(1, 6) for _ in range(4)]
    dist_extra = [0, 0, 0, 0] + [b for b in range(1, 14) for _ in range(2)]
    lzx_extra = [0, 0, 0, 0] + [b for b in range(1, 17) for _ in range(2)] + [17] * 14
    lens = growing(3, len_extra)[:28]
    kind, weak = "compression", {"weak": True}
    yield "Deflate", kind, "code length order", order, (1, 2, 4), {}
    yield "Deflate", kind, "length base", lens + [258], (2, 4), {}
    yield "Deflate", kind, "length base", [v - 3 for v in lens], (1, 2, 4), {}
    yield "Deflate", kind, "length extra bits", len_extra + [0], (1, 2, 4), weak
    yield "Deflate", kind, "length extra bits", [16 + b for b in len_extra + [0]], (2,), weak
    yield "Deflate", kind, "distance base", growing(1, dist_extra)[:30], (2, 4), {}
    yield "Deflate", kind, "distance base", growing(0, dist_extra)[:30], (2, 4), {}
    yield "Deflate", kind, "distance extra bits", dist_extra, (1, 2, 4), weak
    yield "Deflate", kind, "distance extra bits", [16 + b for b in dist_extra], (2,), weak
    fixed = [v for i in range(144) for v in (bitrev(0x30 + i, 8), 8)]
    yield "Deflate", kind, "fixed code", fixed, (2,), {}
    yield "LZX", kind, "position base", growing(0, lzx_extra)[:50], (4,), {}
    yield "LZX", kind, "extra bits", lzx_extra, (1, 4), {}
    slots = [0, 1] + [2 * b + h for b in range(1, 13) for h in (0, 1) for _ in range(1 << (b - 1))]
    near = slots[:256]
    yield "LZMA", kind, "distance slots", slots[:2048], (1,), {"from": 2, "cmp": 255}
    yield "Deflate", kind, "distance codes", near + [0, 0, 16, 17, 18, 18] + [19, 19], (1,), {
        "from": 192, "cmp": 72}
    yield "LZ4", kind, "short offset steps", [0, 1, 2, 1, 0, 4, 4, 4], (4,), {}
    yield "LZ4", kind, "short offset steps back", [0, 0, 0, -1, -4, 1, 2, 3], (4,), {}
    yield "Zstandard", kind, "short offset steps", [0, 1, 2, 1, 4, 4, 4, 4], (4,), {}
    yield "Zstandard", kind, "short offset steps back", [8, 8, 8, 7, 8, 9, 10, 11], (4,), {}
    lit = [4, 3] + [2] * 11 + [1] * 3 + [2] * 9 + [3, 2] + [1] * 5 + [-1] * 4
    yield "Zstandard", kind, "literal length counts", lit, (2,), {}
    match = [1, 4, 3] + [2] * 6 + [1] * 37 + [-1] * 7
    yield "Zstandard", kind, "match length counts", match, (2,), {}
    yield "Zstandard", kind, "offset counts", [1] * 6 + [2] * 3 + [1] * 15 + [-1] * 5, (2,), {}
    lz_extra = [0] * 16 + [1] * 4 + [2, 2, 3, 3, 4] + list(range(6, 17))
    yield "Zstandard", kind, "literal length base", growing(0, lz_extra)[:36], (4,), {}
    tags = []
    for t in range(256):
        size, high = (t >> 2) + 1, t >> 5
        if t & 3 == 0:
            tags.append(size if size <= 60 else (size - 60) << 11 | 1)
        else:
            tags.append((1 << 11 | high << 8 | (t >> 2 & 7) + 4) if t & 3 == 1 else
                        (2 if t & 3 == 2 else 4) << 11 | size)
    yield "Snappy", kind, "tag table", tags, (2,), {}
    yield "xz", kind, "stream magic", list(b"\xfd7zXZ\0"), (1,), {}
    yield "LZO", kind, "file magic", list(b"\x89LZO\0\r\n\x1a\n"), (1,), {}


def modp():
    """The Diffie-Hellman primes of RFC 2409, 3526 and 7919, from pi and from e."""
    table = [("RFC 2409", pi_bits, 768, 149686), ("RFC 2409", pi_bits, 1024, 129093)]
    table += [("RFC 3526", pi_bits, n, c) for n, c in (
        (1536, 741804), (2048, 124476), (3072, 1690314), (4096, 240904), (6144, 929484),
        (8192, 4743158))]
    table += [("RFC 7919", e_bits, n, c) for n, c in (
        (2048, 560316), (3072, 2625351), (4096, 5736041), (6144, 15705020), (8192, 10965728))]
    for rfc, digits, n, c in table:
        yield rfc, n, (1 << n) - (1 << (n - 64)) - 1 + ((digits(n - 130) + c) << 64)


def public_key():
    kind = "public key"
    for rfc, n, p in modp():
        big = list(p.to_bytes(n // 8, "big"))
        what = f"{n}-bit prime ({rfc})"
        yield "Diffie-Hellman", kind, what, big, (1,), {"from": n // 8 - 48, "cmp": 40}
        yield "Diffie-Hellman", kind, what, big[::-1], (1,), {"from": 8, "cmp": 40}
    small = primes(256)
    yield "prime search", kind, "small primes", small, (2, 4), {"cmp": 116}
    yield "prime search", kind, "small primes", small[1:], (2, 4), {"cmp": 112}
    yield "prime search", kind, "small primes", small[1:54], (1,), {}
    steps = [b - a for a, b in zip(small, small[1:])]
    yield "prime search", kind, "gaps between primes", steps, (1,), {}
    p25519 = 2**255 - 19
    d = -121665 * pow(121666, -1, p25519) % p25519
    yield "Ed25519", kind, "curve constant d", list(d.to_bytes(32, "little")), (1,), {}
    yield "Ed25519", kind, "curve constant 2d", list((2 * d % p25519).to_bytes(32, "little")), (1,), {}
    limbs, rest = [], d
    for i in range(10):
        width = 25 if i & 1 else 26
        limbs.append(rest & ((1 << width) - 1))
        rest >>= width
    for i in range(10):  # centred, the way the reference code writes them
        width = 25 if i & 1 else 26
        if limbs[i] >= 1 << (width - 1):
            limbs[i] -= 1 << width
            limbs[(i + 1) % 10] += 1 if i < 9 else 19
    yield "Ed25519", kind, "curve constant d", limbs, (4,), {}
    order = 2**252 + 27742317777372353535851937790883648493
    yield "Ed25519", kind, "group order", list(order.to_bytes(32, "little")), (1,), {}
    for name, oid, size in (("MD5", "2a864886f70d0205", 16), ("SHA-1", "2b0e03021a", 20),
                            ("SHA-256", "608648016503040201", 32),
                            ("SHA-384", "608648016503040202", 48),
                            ("SHA-512", "608648016503040203", 64),
                            ("SHA-224", "608648016503040204", 28)):
        o = bytes.fromhex(oid)
        inner = bytes([0x30, len(o) + 4, 6, len(o)]) + o + bytes([5, 0, 4, size])
        head = bytes([0x30, len(inner) + size]) + inner
        yield "RSA (PKCS #1)", kind, f"{name} signature prefix", list(head), (1,), {}
    root = [pow(17, bitrev(i, 7), 3329) for i in range(128)]
    mont = [v * 2**16 % 3329 for v in root]
    for t in (root, mont):
        yield "ML-KEM (Kyber)", kind, "roots of unity", t, (2,), {}
        yield "ML-KEM (Kyber)", kind, "roots of unity", [v - 3329 if v > 1664 else v for v in t], (
            2,), {}
    q = 8380417
    zeta = [pow(1753, bitrev(i, 8), q) * 2**32 % q for i in range(256)]
    half = [v - q if v > q // 2 else v for v in zeta]
    for t in (zeta[1:], half[1:], [pow(1753, bitrev(i, 8), q) for i in range(1, 256)]):
        yield "ML-DSA (Dilithium)", kind, "roots of unity", t, (4,), {}


def encoding():
    std = UPPER + LOWER + DIGITS
    kind = "encoding"
    for name, letters in (("base64", std + "+/"), ("base64 (URL)", std + "-_"),
                          ("base32", UPPER + "234567"),
                          ("base32 (Crockford)", "0123456789ABCDEFGHJKMNPQRSTVWXYZ"),
                          ("base58", "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"),
                          ("base64 (bcrypt)", "./" + std),
                          ("base64 (crypt)", "./" + DIGITS + UPPER + LOWER)):
        yield name, kind, "alphabet", list(letters.encode()), (1, 2), {}
    for pad in (0xFF, 0x40, 0x80, 0x7F, 0x64, 0x00):
        t = [pad] * 256
        for i, c in enumerate(std + "+/"):
            t[ord(c)] = i
        yield "base64", kind, "decoding table", t, (1, 4), {"from": 58, "cmp": 65}


def image():
    zigzag = sorted(range(64), key=lambda i: (i // 8 + i % 8, i // 8 if (i // 8 + i % 8) & 1 else i % 8))
    back = [zigzag.index(i) for i in range(64)]
    yield "JPEG", "image", "zigzag order", zigzag, (1, 4), {}
    yield "JPEG", "image", "zigzag order, inverse", back, (1, 4), {}
    light = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57,
             69, 56, 14, 17, 22, 29, 51, 87, 80, 62]
    yield "JPEG", "image", "brightness quantisation", light, (1, 2, 4), {}
    huff = [0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61,
            0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08]
    yield "JPEG", "image", "standard Huffman symbols", huff, (1,), {}


def rows():
    yield from compression()
    yield from public_key()
    yield from encoding()
    yield from image()
