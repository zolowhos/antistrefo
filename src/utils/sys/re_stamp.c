// re_stamp.c - size and modification time of a path, on both platforms.
// Module: util (C11).
// Owns: the body behind re_stamp.h.
// Depends: re_stamp.h, windows.h or stat. No globals, no file contents.
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#    define _POSIX_C_SOURCE 200809L
#endif
#include "utils/sys/re_stamp.h"

#include <string.h>

#if defined(_WIN32)
#    include <windows.h>
#else
#    include <sys/stat.h>
#endif

re_stamp_t re_stamp_of(const char *path) {
    re_stamp_t s;
    memset(&s, 0, sizeof(s));
    if (!path || !path[0])
        return s;
#if defined(_WIN32)
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &d) ||
        (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return s;
    s.size = ((uint64_t)d.nFileSizeHigh << 32) | d.nFileSizeLow;
    s.mtime = ((uint64_t)d.ftLastWriteTime.dwHighDateTime << 32) | d.ftLastWriteTime.dwLowDateTime;
#else
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return s;
    s.size = (uint64_t)st.st_size;
    s.mtime = (uint64_t)st.st_mtim.tv_sec * 1000000000u + (uint64_t)st.st_mtim.tv_nsec;
#endif
    s.exists = true;
    return s;
}
