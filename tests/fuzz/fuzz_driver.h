/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Entry-point contract for the fuzz targets.
 *
 * libFuzzer owns main() and calls LLVMFuzzerTestOneInput() itself, so a
 * RETK_WITH_FUZZERS build only needs the two prototypes below. Every other
 * build (MSVC, gcc, any CI job without clang) compiles the same target with
 * -DRETK_FUZZ_STANDALONE and this driver feeds it seed files from the
 * command line, which keeps the corpus running through the identical entry
 * point everywhere.
 */
#ifndef RETK_FUZZ_DRIVER_H
#define RETK_FUZZ_DRIVER_H

#include <stddef.h>
#include <stdint.h>

/* Called once per process, before the first input. Returns 0 on success. */
int LLVMFuzzerInitialize(int *argc, char ***argv);
/* Returns 0 on success; a non-zero value is reported as a failing seed. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#ifdef RETK_FUZZ_STANDALONE

#include <stdio.h>
#include <stdlib.h>

/* Seeds are repository fixtures; anything larger is a mistake, not input. */
#define RETK_FUZZ_STANDALONE_MAX_INPUT (4u * 1024u * 1024u)

static int retk_fuzz_run_file(const char *path)
{
    FILE *file;
    long length;
    uint8_t *buffer;
    size_t got;
    int result;

    file = fopen(path, "rb");
    if (file == NULL) {
        (void)fprintf(stderr, "fuzz: cannot open seed '%s'\n", path);
        return 1;
    }
    if (fseek(file, 0, SEEK_END) != 0 || (length = ftell(file)) < 0 ||
        (unsigned long)length > RETK_FUZZ_STANDALONE_MAX_INPUT ||
        fseek(file, 0, SEEK_SET) != 0) {
        (void)fprintf(stderr, "fuzz: seed '%s' is unreadable or too large\n",
                      path);
        (void)fclose(file);
        return 1;
    }
    buffer = (uint8_t *)malloc(length > 0 ? (size_t)length : 1u);
    if (buffer == NULL) {
        (void)fprintf(stderr, "fuzz: out of memory reading '%s'\n", path);
        (void)fclose(file);
        return 1;
    }
    got = fread(buffer, 1u, (size_t)length, file);
    (void)fclose(file);
    if (got != (size_t)length) {
        (void)fprintf(stderr, "fuzz: short read on seed '%s'\n", path);
        free(buffer);
        return 1;
    }
    result = LLVMFuzzerTestOneInput(buffer, got);
    free(buffer);
    return result != 0;
}

int main(int argc, char **argv)
{
    int failures = 0;
    int index;

    if (LLVMFuzzerInitialize(&argc, &argv) != 0) {
        (void)fprintf(stderr, "fuzz: initialization failed\n");
        return 1;
    }
    if (argc < 2) {
        (void)fprintf(stderr, "usage: %s <seed> [seed ...]\n", argv[0]);
        return 2;
    }
    for (index = 1; index < argc; ++index) {
        failures += retk_fuzz_run_file(argv[index]);
    }
    return failures == 0 ? 0 : 1;
}

#endif /* RETK_FUZZ_STANDALONE */
#endif /* RETK_FUZZ_DRIVER_H */
