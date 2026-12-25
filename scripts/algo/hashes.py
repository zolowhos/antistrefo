#!/usr/bin/env python3
# hashes.py - the constants of hash functions, checksums and random generators.
# Module: tool (Python 3).
# Owns: the MD, SHA, RIPEMD, BLAKE2 and Keccak tables, the CRC tables, and the code rules.
# Depends: number.py. See ciphers.py for what a row is.
from __future__ import annotations

from math import floor, sin

from number import cbrt_frac, pi_bits, primes, sqrt_frac

P = primes(80)
MD5_T = [floor(abs(sin(i + 1)) * 2**32) for i in range(64)]
SHA1_K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]
SHA256_K = [cbrt_frac(p, 32) for p in P[:64]]
SHA512_K = [cbrt_frac(p, 64) for p in P]
MD_IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
SHA256_IV = [sqrt_frac(p, 32) for p in P[:8]]
SHA512_IV = [sqrt_frac(p, 64) for p in P[:8]]
SHA384_IV = [sqrt_frac(p, 64) for p in P[8:16]]
SHA224_IV = [v & 0xFFFFFFFF for v in SHA384_IV]
SIGMA = ["0123456789abcdef", "ea489fd61c02b753", "b8c052fdae367194", "7931dcbe265a40f8"]
KECCAK_ROT = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20,
              44]
KECCAK_PI = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
CRCS = (  # name, polynomial, width, whether the low bit goes first
    ("CRC-32", 0xEDB88320, 32, True), ("CRC-32", 0x04C11DB7, 32, False),
    ("CRC-32C", 0x82F63B78, 32, True), ("CRC-32C", 0x1EDC6F41, 32, False),
    ("CRC-32K", 0xEB31D82E, 32, True), ("CRC-32K", 0x741B8CD7, 32, False),
    ("CRC-32Q", 0x814141AB, 32, False), ("CRC-24 (OpenPGP)", 0x864CFB, 24, False),
    ("CRC-16 (Modbus, USB)", 0xA001, 16, True), ("CRC-16 (Modbus, USB)", 0x8005, 16, False),
    ("CRC-16-CCITT", 0x8408, 16, True), ("CRC-16-CCITT", 0x1021, 16, False),
    ("CRC-16-DNP", 0xA6BC, 16, True), ("CRC-16-T10-DIF", 0x8BB7, 16, False),
    ("CRC-64 (ECMA, xz)", 0xC96C5795D7870F42, 64, True),
    ("CRC-64 (ECMA, xz)", 0x42F0E1EBA9EA3693, 64, False),
    ("CRC-64 (ISO)", 0xD800000000000000, 64, True), ("CRC-64 (ISO)", 0x1B, 64, False),
    ("CRC-64 (Jones, Redis)", 0x95AC9329AC4BC9B5, 64, True),
    ("CRC-64 (NVMe, Rocksoft)", 0x9A6C9329AC4BC9B5, 64, True),
    ("CRC-8", 0x07, 8, False), ("CRC-8 (Maxim)", 0x8C, 8, True), ("CRC-8 (Maxim)", 0x31, 8, False),
)


def keccak() -> list[int]:
    out, reg = [], 1
    for _ in range(24):
        v = 0
        for j in range(7):
            reg = (reg << 1 ^ (reg >> 7) * 0x171) & 0xFF
            v ^= (reg >> 1 & 1) << ((1 << j) - 1)
        out.append(v)
    return out


def md2() -> list[int]:
    """The digits of pi, dealt out as the reference shuffles them."""
    digits = iter(str(pi_bits(4000) * 10**1100 >> 4000))

    def below(n: int) -> int:
        while True:
            x, y = int(next(digits)), 10
            while n > y:
                x, y = x * 10 + int(next(digits)), y * 10
            if x < n * (y // n):
                return x % n

    s = list(range(256))
    for i in range(2, 257):
        j = below(i)
        s[j], s[i - 1] = s[i - 1], s[j]
    return s


def crc(poly: int, width: int, low_first: bool, size: int = 256) -> list[int]:
    out = []
    steps = 8 if size == 256 else 4
    for v in range(size):
        if not low_first:
            v <<= width - steps
        for _ in range(steps):
            if low_first:
                v = v >> 1 ^ (poly if v & 1 else 0)
            else:
                v = (v << 1 ^ (poly if v >> (width - 1) & 1 else 0)) & ((1 << width) - 1)
        out.append(v)
    return out


def ripemd() -> tuple[list[int], list[int]]:
    rho = [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8]
    left = [list(range(16))]
    right = [[(9 * i + 5) % 16 for i in range(16)]]
    for lane in (left, right):
        while len(lane) < 5:
            lane.append([rho[v] for v in lane[-1]])
    return sum(left, []), sum(right, [])


def rows():
    yield "MD5", "hash", "round constants", MD5_T, (4,), {}
    turns = [t for r in ((7, 12, 17, 22), (5, 9, 14, 20), (4, 11, 16, 23), (6, 10, 15, 21))
             for t in r * 4]
    yield "MD5", "hash", "rotation amounts", turns, (1, 4), {}
    yield "MD2", "hash", "S-box", md2(), (1,), {}
    for times in (1, 4, 8):
        yield "SHA-1", "hash", "round constants", [k for k in SHA1_K for _ in range(times)], (4,), {}
    yield "SHA-1", "hash", "last round constant", SHA1_K[3:] * 4, (4,), {}
    yield "SHA-1", "hash", "initial state", MD_IV + [0xC3D2E1F0], (4,), {"be": True}
    yield "MD5 or SHA-1", "hash", "initial state", MD_IV, (4,), {"be": True}
    for name, k, width, group in (("SHA-256", SHA256_K, 4, 4), ("SHA-512", SHA512_K, 8, 2)):
        yield name, "hash", "round constants", k, (width,), {"be": True}
        twice = [v for i in range(0, len(k), group) for v in k[i:i + group] * 2]
        yield name, "hash", "round constants", twice, (width,), {}
    shared = {"SHA-256": "initial state (BLAKE2s and BLAKE3 share it)",
              "SHA-512": "initial state (BLAKE2b shares it)"}
    for name, iv, width in (("SHA-224", SHA224_IV, 4), ("SHA-256", SHA256_IV, 4),
                            ("SHA-384", SHA384_IV, 8), ("SHA-512", SHA512_IV, 8)):
        yield name, "hash", shared.get(name, "initial state"), iv, (width,), {"be": True}
    order = [5, 4, 1, 0]  # abef, cdgh: how the SHA instructions want it
    yield "SHA-256", "hash", "initial state", [SHA256_IV[i] for i in order + [7, 6, 3, 2]], (4,), {}
    left, right = ripemd()
    yield "RIPEMD-160", "hash", "word order", left, (1, 4), {}
    yield "RIPEMD-160", "hash", "word order, second line", right, (1, 4), {}
    yield "BLAKE2", "hash", "message schedule", [int(c, 16) for r in SIGMA for c in r], (1, 4), {}
    blake3 = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
    yield "BLAKE3", "hash", "message schedule", list(range(16)) + blake3, (1, 4), {}
    yield "SHA-3 (Keccak)", "hash", "round constants", keccak(), (8,), {}
    yield "SHA-3 (Keccak)", "hash", "rotation amounts", KECCAK_ROT, (1, 4), {}
    yield "SHA-3 (Keccak)", "hash", "lane order", KECCAK_PI, (1, 4), {}
    yield "SipHash", "mac", "key setup text", list(b"somepseudorandomlygeneratedbytes"), (1,), {}
    yield "Mersenne Twister", "random", "twist matrix", [0, 0x9908B0DF], (4, 8), {}
    for name, poly, width, low in CRCS:
        for size, what in ((256, "table"), (16, "nibble table")):
            if size == 256 or width >= 32:
                wide = {8: (1,), 16: (2, 4), 24: (4,), 32: (4,), 64: (8,)}[width]
                yield name, "checksum", what, crc(poly, width, low, size), wide, {}


def rules():
    """What is recognised by constants inside the code: (algorithm, kind, what, values, how many
    must be there, one that must, one that must not). A value may be 32 or 64 bits wide."""
    yield "MD5", "hash", "round constants", MD5_T, 8, None, None
    yield "SHA-1", "hash", "round constants", SHA1_K, 3, SHA1_K[3], None
    yield "MD4", "hash", "round constants", SHA1_K[:2], 2, None, SHA1_K[2]
    ripe = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0xA953FD4E] + SHA1_K[:3]
    yield "RIPEMD-160", "hash", "round constants", ripe, 4, 0xA953FD4E, None
    yield "SHA-256", "hash", "round constants", SHA256_K, 8, None, None
    yield "SHA-512", "hash", "round constants", SHA512_K, 8, None, None
    yield "SHA-1", "hash", "initial state", MD_IV + [0xC3D2E1F0], 4, 0xC3D2E1F0, None
    yield "MD5 or MD4", "hash", "initial state", MD_IV, 3, None, 0xC3D2E1F0
    yield "SHA-224", "hash", "initial state", SHA224_IV, 4, None, None
    yield ("SHA-256", "hash", "initial state (BLAKE2s and BLAKE3 share it)", SHA256_IV, 4, None,
           None)
    yield "SHA-384", "hash", "initial state", SHA384_IV, 4, None, None
    yield "SHA-512", "hash", "initial state (BLAKE2b shares it)", SHA512_IV, 4, None, None
    sm3 = [0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D,
           0xB0FB0E4E]
    yield "SM3", "hash", "initial state", sm3, 4, None, None
    yield "SHA-3 (Keccak)", "hash", "round constants", [k for k in keccak() if k >> 32], 4, None, None
    yield "HMAC", "mac", "key padding", [0x36363636, 0x5C5C5C5C, 0x6A6A6A6A], 2, 0x36363636, None
    yield ("Poly1305", "mac", "key mask", [0x0FFFFFFC0FFFFFFC, 0x0FFFFFFC0FFFFFFF], 2, None, None)
    yield ("Poly1305", "mac", "key mask", [0x3FFFF03, 0x3FFC0FF, 0x3F03FFF], 2, None, None)
    yield "GCM", "mac", "GHASH polynomial", [0xE100000000000000], 1, None, None
    sip = [0x736F6D6570736575, 0x646F72616E646F6D, 0x6C7967656E657261, 0x7465646279746573]
    yield "SipHash", "mac", "key setup", sip, 2, None, None
    for text in (b"expand 32-byte k", b"expand 16-byte k"):
        words = [int.from_bytes(text[i:i + 4], "little") for i in range(0, 16, 4)]
        yield "ChaCha20 or Salsa20", "cipher", "key setup", words, 3, words[1], None
    yield "TEA, XTEA or XXTEA", "cipher", "round sums", [0x9E3779B9, 0xC6EF3720], 2, None, None
    yield "TEA, XTEA or XXTEA", "cipher", "round sums", [0x61C88647, 0xC6EF3720], 2, None, None
    yield "RC5 or RC6", "cipher", "key setup", [0xB7E15163, 0x9E3779B9, 0x61C88647], 2, 0xB7E15163, None
    yield from mixers()
    yield from checksums()


def mixers():
    """Hashes for tables rather than for security, and random generators."""
    fast = "fast hash"
    yield "MurmurHash3", fast, "block mix", [0xCC9E2D51, 0x1B873593], 2, None, None
    yield ("MurmurHash3", fast, "block mix (128-bit)", [0x87C37B91114253D5, 0x4CF5AD432745937F], 2,
           None, None)
    yield "MurmurHash3", fast, "finalizer", [0x85EBCA6B, 0xC2B2AE35], 2, None, None
    yield ("MurmurHash3", fast, "finalizer (64-bit)", [0xFF51AFD7ED558CCD, 0xC4CEB9FE1A85EC53], 2,
           None, None)
    yield "MurmurHash2", fast, "multiplier", [0x5BD1E995], 1, None, None
    yield "MurmurHash2", fast, "multiplier (64-bit)", [0xC6A4A7935BD1E995], 1, None, None
    x32 = [0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1]
    x64 = [0x9E3779B185EBCA87, 0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9, 0x85EBCA77C2B2AE63,
           0x27D4EB2F165667C5]
    yield "xxHash", fast, "primes (32-bit)", x32, 2, None, None
    yield "xxHash", fast, "primes (64-bit)", x64, 2, None, None
    yield "FNV-1", fast, "offset and prime (32-bit)", [0x811C9DC5, 0x01000193], 2, None, None
    yield ("FNV-1", fast, "offset and prime (64-bit)", [0xCBF29CE484222325, 0x100000001B3], 2,
           None, None)
    wy = [0xA0761D6478BD642F, 0xE7037ED1A0B428DB, 0x8EBC6AF09C88C6E3, 0x589965CC75374CC3]
    yield "wyhash", fast, "secret", wy, 2, None, None
    city = [0xC3A5C85C97CB3127, 0xB492B66FBE98F273, 0x9AE16A3B2F90404F, 0x9DDFEA08EB382D69]
    yield "CityHash or FarmHash", fast, "primes", city, 2, None, None
    split = [0x9E3779B97F4A7C15, 0xBF58476D1CE4E5B9, 0x94D049BB133111EB]
    yield "SplitMix64", "random", "mix", split, 2, split[1], None
    yield "Mersenne Twister", "random", "twist", [0x9908B0DF], 1, None, None
    yield "Mersenne Twister", "random", "tempering", [0x9D2C5680, 0xEFC60000], 2, None, None
    yield "Mersenne Twister", "random", "seeding", [0x6C078965], 1, None, None
    yield ("Mersenne Twister (64-bit)", "random", "twist", [0xB5026F5AA96619E9, 0x5851F42D4C957F2D],
           1, 0xB5026F5AA96619E9, None)
    yield "PCG or 64-bit LCG", "random", "multiplier", [0x5851F42D4C957F2D], 1, None, 0xB5026F5AA96619E9
    yield "rand (Microsoft C)", "random", "step", [0x343FD, 0x269EC3], 2, None, None
    yield "rand (ANSI C)", "random", "step", [0x41C64E6D, 0x3039], 2, None, None


def checksums():
    for name, poly, width, _ in CRCS:
        if width >= 32 and poly.bit_count() > 8:
            yield name, "checksum", "polynomial", [poly], 1, None, None
    for name, poly in (("CRC-32", 0x1DB710641), ("CRC-32C", 0x105EC76F1)):
        yield name, "checksum", "carry-less multiply", [poly], 1, None, None
    yield "Adler-32", "checksum", "division by 65521", [0x80078071], 1, None, None
    yield "LZ4 or Zstandard", "compression", "match hash", [
        0xCF1BBCDCBB, 0xCF1BBCDCBB000000, 0xCF1BBCDCBF9B, 0xCF1BBCDCBF9B0000, 0xCF1BBCDCBFA563,
        0xCF1BBCDCB7A56463], 1, None, None
    yield "Snappy or Brotli", "compression", "match hash", [0x1E35A7BD], 1, None, None
    yield "LZ4", "compression", "frame magic", [0x184D2204], 1, None, None
    yield "Zstandard", "compression", "frame magic", [0xFD2FB528], 1, None, None
