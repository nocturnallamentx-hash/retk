/* SPDX-License-Identifier: Apache-2.0 */
#include "loader/internal.h"

#ifdef _WIN32
#include <windows.h>

retk_status_t retk_loader_map_file(const char *path, const uint8_t **out,
                                   size_t *out_size)
{
    HANDLE file;
    HANDLE mapping;
    LARGE_INTEGER size;
    const uint8_t *view;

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
    if ((uint64_t)size.QuadPart > (uint64_t)SIZE_MAX) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "'%s' is too large for this process address space", path);
        CloseHandle(file);
        return RETK_E_UNSUPPORTED;
    }

    mapping = CreateFileMappingA(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (mapping == NULL) {
        retk_error_set(RETK_E_IO, "cannot create read-only mapping for '%s' (win32 error %lu)",
                       path, (unsigned long)GetLastError());
        CloseHandle(file);
        return RETK_E_IO;
    }
    view = (const uint8_t *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    if (view == NULL) {
        retk_error_set(RETK_E_IO, "cannot map '%s' (win32 error %lu)", path,
                       (unsigned long)GetLastError());
        CloseHandle(mapping);
        CloseHandle(file);
        return RETK_E_IO;
    }

    CloseHandle(mapping);
    CloseHandle(file);
    *out = view;
    *out_size = (size_t)size.QuadPart;
    return RETK_OK;
}

void retk_loader_unmap_file(const uint8_t *data, size_t size)
{
    (void)size;
    if (data != NULL) {
        (void)UnmapViewOfFile(data);
    }
}
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

retk_status_t retk_loader_map_file(const char *path, const uint8_t **out,
                                   size_t *out_size)
{
    int fd;
    struct stat st;
    void *mapping;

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
    if ((uint64_t)st.st_size > (uint64_t)SIZE_MAX) {
        retk_error_set(RETK_E_UNSUPPORTED,
                       "'%s' is too large for this process address space", path);
        (void)close(fd);
        return RETK_E_UNSUPPORTED;
    }

    mapping = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (mapping == MAP_FAILED) {
        retk_error_set(RETK_E_IO, "cannot map '%s'", path);
        (void)close(fd);
        return RETK_E_IO;
    }

    (void)close(fd);

    *out = (const uint8_t *)mapping;
    *out_size = (size_t)st.st_size;
    return RETK_OK;
}

void retk_loader_unmap_file(const uint8_t *data, size_t size)
{
    if (data != NULL) {
        (void)munmap((void *)(uintptr_t)data, size);
    }
}
#endif
