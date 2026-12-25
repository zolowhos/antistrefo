#!/usr/bin/env python3
# number.py - pi, e, prime roots and finite fields: what the published constants are made of.
# Module: tool (Python 3).
# Owns: the arithmetic behind tables.py, in exact integers only.
# Depends: stdlib only.
from __future__ import annotations

from math import isqrt


def pi_bits(n: int) -> int:
    """floor(pi * 2**n), by Machin's formula."""
    one = 1 << (n + 64)

    def atan(x: int) -> int:
        total = term = one // x
        k = 1
        while term:
            term //= x * x
            total += (-term if k & 1 else term) // (2 * k + 1)
            k += 1
        return total

    return 4 * (4 * atan(5) - atan(239)) >> 64


def e_bits(n: int) -> int:
    """floor(e * 2**n)."""
    term = total = 1 << (n + 64)
    k = 1
    while term:
        term //= k
        total += term
        k += 1
    return total >> 64


def primes(count: int) -> list[int]:
    out: list[int] = []
    n = 2
    while len(out) < count:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def icbrt(n: int) -> int:
    lo, hi = 0, 1 << (n.bit_length() // 3 + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        lo, hi = (mid, hi) if mid**3 <= n else (lo, mid - 1)
    return lo


def sqrt_frac(p: int, bits: int) -> int:
    return isqrt(p << 2 * bits) & ((1 << bits) - 1)


def cbrt_frac(p: int, bits: int) -> int:
    return icbrt(p << 3 * bits) & ((1 << bits) - 1)


def gmul(a: int, b: int, poly: int) -> int:
    """Multiply in the field of 256 elements that poly defines."""
    out = 0
    while b:
        out ^= a if b & 1 else 0
        a <<= 1
        a ^= poly if a & 0x100 else 0
        b >>= 1
    return out


def rol(v: int, n: int, w: int) -> int:
    n %= w
    return (v << n | v >> (w - n)) & ((1 << w) - 1)


def bitrev(v: int, n: int) -> int:
    return int(format(v, f"0{n}b")[::-1], 2)


def probable_prime(n: int) -> bool:
    return all(pow(a, n - 1, n) == 1 for a in (2, 3, 5))
