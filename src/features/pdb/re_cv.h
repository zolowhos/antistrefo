// re_cv.h - CodeView record kinds the PDB reader accepts.
// Module: feature (C11).
// Owns: the leaf and symbol constants, and nothing that parses them.
// Depends: none. Values are the ones cvinfo.h publishes, not guesses.
#pragma once

#define RE_CV_LF_MODIFIER 0x1001u
#define RE_CV_LF_POINTER 0x1002u
#define RE_CV_LF_PROCEDURE 0x1008u
#define RE_CV_LF_MFUNCTION 0x1009u
#define RE_CV_LF_ARGLIST 0x1201u
#define RE_CV_LF_FIELDLIST 0x1203u
#define RE_CV_LF_BITFIELD 0x1205u
#define RE_CV_LF_ARRAY 0x1503u
#define RE_CV_LF_CLASS 0x1504u
#define RE_CV_LF_STRUCTURE 0x1505u
#define RE_CV_LF_UNION 0x1506u
#define RE_CV_LF_ENUM 0x1507u
#define RE_CV_LF_MEMBER 0x150Du

#define RE_CV_LF_CHAR 0x8000u
#define RE_CV_LF_SHORT 0x8001u
#define RE_CV_LF_USHORT 0x8002u
#define RE_CV_LF_LONG 0x8003u
#define RE_CV_LF_ULONG 0x8004u

#define RE_CV_S_END 0x0006u
#define RE_CV_S_FRAMEPROC 0x1012u
#define RE_CV_S_BPREL32 0x110Bu
#define RE_CV_S_LDATA32 0x110Cu
#define RE_CV_S_GDATA32 0x110Du
#define RE_CV_S_PUB32 0x110Eu
#define RE_CV_S_LPROC32 0x110Fu
#define RE_CV_S_GPROC32 0x1110u
#define RE_CV_S_REGREL32 0x1111u
#define RE_CV_S_LOCAL 0x113Eu
#define RE_CV_S_LPROC32_ID 0x1146u
#define RE_CV_S_GPROC32_ID 0x1147u
