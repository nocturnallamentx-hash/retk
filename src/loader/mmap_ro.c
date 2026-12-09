/* SPDX-License-Identifier: Apache-2.0 */
#include <stdlib.h>
#include <string.h>

#include "loader/internal.h"

#ifdef _WIN32
#include <windows.h>

retk_status_t retk_loader_read_file(const char *path, uint8_t **out,
                                    size_t *out_size)
{
    HANDLE file;
    LARGE_INTEGER size;
    uint8_t *buffer;
    size_t total = 0;

    if (path == NULL || out == NULL || out_size == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_size = 0;

    file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        retk_error_set(RETK_E_IO, "cannot open '%s' (win32 error %lu)", path,
                       (unsigned long)GetLastError());
        return RETK_E_IO;
    }

    if (!GetFileSizeEx(file, &size)) {
        retk_error_set(RETK_E_IO, "cannot stat '%s' (win32 error %lu)", path,
                       (unsigned long)GetLastError());
        CloseHandle(file);
        return RETK_E_IO;
    }
    if (size.QuadPart <= 0) {
        retk_error_set(RETK_E_FORMAT, "'%s' is empty", path);
        CloseHandle(file);
        return RETK_E_FORMAT;
    }
    if ((uint64_t)size.QuadPart > RETK_LOADER_MAX_FILE_SIZE) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "'%s' exceeds the %u MiB loader limit", path,
                       (unsigned)(RETK_LOADER_MAX_FILE_SIZE / (1024u * 1024u)));
        CloseHandle(file);
        return RETK_E_UNSUPPORTED;
    }

    buffer = (uint8_t *)malloc((size_t)size.QuadPart);
    if (buffer == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "loader buffer allocation failed");
        CloseHandle(file);
        return RETK_E_OUT_OF_MEMORY;
    }

    while (total < (size_t)size.QuadPart) {
        DWORD chunk = (DWORD)((size_t)size.QuadPart - total);
        DWORD moved = 0;

        if (chunk > 0x10000000u) {
            chunk = 0x10000000u;
        }
        if (!ReadFile(file, buffer + total, chunk, &moved, NULL)) {
            retk_error_set(RETK_E_IO, "read of '%s' failed (win32 error %lu)",
                           path, (unsigned long)GetLastError());
            free(buffer);
            CloseHandle(file);
            return RETK_E_IO;
        }
        if (moved == 0) {
            retk_error_set(RETK_E_IO, "short read on '%s'", path);
            free(buffer);
            CloseHandle(file);
            return RETK_E_IO;
        }
        total += moved;
    }

    CloseHandle(file);
    *out = buffer;
    *out_size = total;
    return RETK_OK;
}
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

retk_status_t retk_loader_read_file(const char *path, uint8_t **out,
                                    size_t *out_size)
{
    int fd;
    struct stat st;
    void *mapping;
    uint8_t *buffer;

    if (path == NULL || out == NULL || out_size == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    *out_size = 0;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        retk_error_set(RETK_E_IO, "cannot open '%s'", path);
        return RETK_E_IO;
    }
    if (fstat(fd, &st) != 0 || st.st_size <= 0) {
        retk_error_set(RETK_E_FORMAT, "'%s' is empty or unreadable", path);
        (void)close(fd);
        return RETK_E_FORMAT;
    }
    if ((uint64_t)st.st_size > RETK_LOADER_MAX_FILE_SIZE) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "'%s' exceeds the %u MiB loader limit", path,
                       (unsigned)(RETK_LOADER_MAX_FILE_SIZE / (1024u * 1024u)));
        (void)close(fd);
        return RETK_E_UNSUPPORTED;
    }

    mapping = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) {
        retk_error_set(RETK_E_IO, "cannot map '%s'", path);
        (void)close(fd);
        return RETK_E_IO;
    }

    buffer = (uint8_t *)malloc((size_t)st.st_size);
    if (buffer == NULL) {
        retk_error_set(RETK_E_OUT_OF_MEMORY, "loader buffer allocation failed");
        (void)munmap(mapping, (size_t)st.st_size);
        (void)close(fd);
        return RETK_E_OUT_OF_MEMORY;
    }

    memcpy(buffer, mapping, (size_t)st.st_size);
    (void)munmap(mapping, (size_t)st.st_size);
    (void)close(fd);

    *out = buffer;
    *out_size = (size_t)st.st_size;
    return RETK_OK;
}
#endif
