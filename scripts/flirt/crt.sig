# crt.sig - patterns hashed from CRT archives that are installed.
# A library that is not on this machine is listed as a skip, not filled in.
# skip vcrt memset: no function bytes in libvcruntime.lib
# skip vcrt memcpy: no function bytes in libvcruntime.lib
# skip vcrt memmove: no function bytes in libvcruntime.lib
# skip vcrt memcmp: no function bytes in libvcruntime.lib
# skip msvc-vcruntime: no unique function body
# skip ucrt strcat: no function bytes in libucrt.lib
# skip ucrt strcpy: no function bytes in libucrt.lib
# skip ucrt strcmp: no function bytes in libucrt.lib
# skip ucrt strlen: no function bytes in libucrt.lib
cabsf : ucrt : 4883ec480f2974243066480f6ef166480f7ef10f297c2420
cabs : ucrt : 4883ec580f1001488d4c24200f297424400f294424200f29
# skip mingw memset: no function bytes in libmsvcrt.a
# skip mingw strcat: no function bytes in libmsvcrt.a
# skip mingw strcmp: no function bytes in libmsvcrt.a
# skip mingw strcpy: no function bytes in libmsvcrt.a
# skip mingw strlen: no function bytes in libmsvcrt.a
# skip mingw memcmp: no function bytes in libmsvcrt.a
# skip mingw memcpy: no function bytes in libmsvcrt.a
# skip mingw memmove: no function bytes in libmsvcrt.a
# skip mingw cabs: no function bytes in libmsvcrt.a
# skip mingw cabsf: no function bytes in libmsvcrt.a
# skip mingw-crt: no unique function body
cabs : mingw : 55534883ec38488d6c24304889cbf20f1003f20f1145f0f2
cabsf : mingw : 554889e54883ec2048894d10f30f1045148b45100f28c866
___chkstk_ms : mingw : 5150483d00100000488d4c241872194881e9001000004883
# skip glibc: not installed
