/* SPDX-License-Identifier: Apache-2.0 */
#ifndef RETK_TEST_H
#define RETK_TEST_H

#include <stdio.h>

static int retk_test_failures;

#define RETK_CHECK(condition)                                              \
    do {                                                                   \
        if (!(condition)) {                                                \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,  \
                          #condition);                                     \
            retk_test_failures++;                                          \
        }                                                                  \
    } while (0)

#define RETK_REQUIRE(condition)                                            \
    do {                                                                   \
        if (!(condition)) {                                                \
            (void)fprintf(stderr, "FATAL %s:%d: %s\n", __FILE__, __LINE__, \
                          #condition);                                     \
            return 1;                                                      \
        }                                                                  \
    } while (0)

#define RETK_TEST_END() return retk_test_failures == 0 ? 0 : 1

#endif /* RETK_TEST_H */
