#!/usr/bin/env python3
# cryptolibs.py - the cryptography, compression and hashing libraries, compiled from source.
# Module: tool (Python 3).
# Owns: one row per library, in the form libs.py describes.
# Depends: libs.py. Nothing is downloaded here; docs/flirt-signatures.md says how.
"""MinGW ships six of these compiled, and libs.CRYPTO reads those copies. A row here with
the same name adds the code Visual Studio makes of the same sources."""
from __future__ import annotations

from libs import CLIB, PLAIN, Lib

SODIUM = "src/libsodium"
SODIUM_HAVE = ("EMMINTRIN PMMINTRIN TMMINTRIN SMMINTRIN AVXINTRIN AVX2INTRIN AVX512FINTRIN"
               " WMMINTRIN")
XZ = "lzma/src/liblzma"
# What Crypto++'s own makefile gives each file that uses vector instructions.
CRYPTOPP_FILES = (
    (r"(chacha|lsh\d+)_avx\.cpp", "-mavx2"), (r"(blake2[bs])_simd\.cpp", "-msse4.1"),
    (r"(aria|cham|keccak|lea|simon128|speck128)_simd\.cpp|lsh\d+_sse\.cpp", "-mssse3"),
    (r"crc_simd\.cpp", "-msse4.2"), (r"gcm_simd\.cpp", "-mssse3 -mpclmul"),
    (r"gf2n_simd\.cpp", "-mpclmul"), (r"rijndael_simd\.cpp", "-msse4.1 -maes"),
    (r"sha(cal2)?_simd\.cpp", "-msse4.2 -msha"), (r"sm4_simd\.cpp", "-mssse3 -maes"))
# Its constructors store the addresses of a dozen tables, and those of a hundred classes
# differ in nothing else, so none of them is asked for.
CRYPTOPP_OWN = r"CryptoPP::(?!.*\b(\w+)(<.*>)?::\1(<.*>)?$).+"

CODECS = {
    "mbedtls": Lib(["library/*.c"], ["mbedtls/include", "mbedtls/library"], CLIB, gcc=True,
                   tags=("v2.28.8", "v3.4.1"), **PLAIN),
    "libsodium": Lib([SODIUM + "/**/*.c"],
                     [f"libsodium/{SODIUM}/include", "gen/libsodium", "gen/libsodium/sodium",
                      f"libsodium/{SODIUM}/include/sodium"], CLIB,
                     defs="SODIUM_STATIC NATIVE_LITTLE_ENDIAN _CRT_SECURE_NO_WARNINGS",
                     gdefs=" ".join(f"HAVE_{x}_H" for x in SODIUM_HAVE.split())
                     + " HAVE_INTRIN_H", gdefs64="HAVE_TI_MODE", gcc=True,
                     tags=("1.0.18-RELEASE", "1.0.20-RELEASE"), **PLAIN),
    "cryptopp": Lib(["*.cpp"], ["cryptopp"], CRYPTOPP_OWN,
                    skip=r"/(bench\d|validat\d+|regtest\d|datatest|test|dlltest|dll|fips\w+|pch"
                    r"|simple|adhoc|darn|\w*ppc\w*|neon_simd|mqueue)\.cpp",
                    gcc=True, gfiles=CRYPTOPP_FILES, pre="gen/cryptopp/stdext.h",
                    tags=("CRYPTOPP_8_6_0",), **PLAIN),
    "tinyaes": Lib(["aes.c"], ["tinyaes"], CLIB, gcc=True),
    "cryptoalgs": Lib(["*.c"], ["cryptoalgs"], CLIB, skip=r"_test\.c", gcc=True),
    "blake3": Lib(["c/blake3*.c"], ["blake3/c"], CLIB, skip=r"_neon\.c", gcc=True,
                  gfiles=((r"_sse2\.c", "-msse2"), (r"_sse41\.c", "-msse4.1"),
                          (r"_avx2\.c", "-mavx2"), (r"_avx512\.c", "-mavx512f -mavx512vl")),
                  tags=("1.5.4",), **PLAIN),
    "sevenzip": Lib(["C/*.c"], ["sevenzip/C"], CLIB, gcc=True, tags=("23.01",), **PLAIN),
    # The hash that lz4 and zstd carry is xxHash under another name, and code that has two
    # names has none here, so it is left to the row that owns it.
    "lz4": Lib(["lib/*.c"], ["lz4/lib"], CLIB, defs="XXH_NAMESPACE=LZ4_", skip=r"/xxhash\.c",
               gcc=True, tags=("v1.9.4", "v1.10.0"), **PLAIN),
    "zstd": Lib([f"lib/{d}/*.c" for d in ("common", "compress", "decompress", "dictBuilder")],
                ["zstd/lib", "zstd/lib/common"], CLIB, skip=r"/xxhash\.c",
                tags=("v1.5.2", "v1.5.7"), **PLAIN),
    "brotli": Lib([f"c/{d}/*.c" for d in ("common", "dec", "enc")], ["brotli/c/include"], CLIB,
                  tags=("v1.0.9", "v1.1.0"), **PLAIN),
    "lzma": Lib(["src/liblzma/**/*.c", "src/common/tuklib_physmem.c",
                 "src/common/tuklib_cpucores.c"],
                ["gen/lzma", "lzma/src/common", XZ + "/api", XZ,
                 *(f"{XZ}/{d}" for d in ("common", "check", "lz", "rangecoder", "lzma", "delta",
                                         "simple"))], CLIB,
                defs="HAVE_CONFIG_H LZMA_API_STATIC", skip=r"_small\.c|_tablegen\.c|crc32_arm64",
                tags=("v5.4.6",), **PLAIN),
    "bzip2": Lib(["*.c"], ["bzip2"], CLIB,
                 skip=r"/(bzip2|bzip2recover|dlltest|mk251|spewG|unzcrash)\.c", **PLAIN),
    "snappy": Lib(["snappy.cc", "snappy-c.cc", "snappy-sinksource.cc",
                   "snappy-stubs-internal.cc"], ["snappy", "gen/snappy"], r"snappy(::|_).+",
                  gdefs="HAVE_BUILTIN_CTZ=1 HAVE_BUILTIN_EXPECT=1 HAVE_BUILTIN_PREFETCH=1"
                  " HAVE_ATTRIBUTE_ALWAYS_INLINE=1", gcc=True, tags=("1.1.10",), **PLAIN),
    "miniz": Lib(["miniz*.c"], ["miniz", "gen/miniz"], CLIB, gcc=True, tags=("2.2.0", "3.0.2"),
                 **PLAIN),
    "libdeflate": Lib(["lib/*.c", "lib/x86/*.c"], ["libdeflate"], CLIB, gcc=True, lang="/std:c11",
                      tags=("v1.19",), **PLAIN),
    "xxhash": Lib(["xxhash.c", "xxh_x86dispatch.c"], ["xxhash"], CLIB, tags=("v0.8.1",),
                  **PLAIN),
    "smhasher": Lib(["src/MurmurHash*.cpp", "src/PMurHash.c", "src/City.cpp", "src/Spooky.cpp",
                     "src/SuperFastHash.cpp", "src/lookup3.cpp"], ["smhasher/src"],
                    r"Murmur\w+|PMur\w+|City\w+|SpookyHash::\w+|SuperFastHash|lookup3\w*"
                    r"|hashlittle\w*", gcc=True),
}
