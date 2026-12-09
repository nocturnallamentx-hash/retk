/* SPDX-License-Identifier: Apache-2.0 */
#include "core/internal.h"

#ifdef _WIN32
uint64_t retk_now_ns(void)
{
    LARGE_INTEGER frequency;
    LARGE_INTEGER counter;
    uint64_t counts;
    uint64_t freq;

    if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0) {
        return 0;
    }
    if (!QueryPerformanceCounter(&counter)) {
        return 0;
    }

    counts = (uint64_t)counter.QuadPart;
    freq = (uint64_t)frequency.QuadPart;

    /*
     * Split the conversion so counts * 1e9 never runs in 64-bit arithmetic:
     * QPC counts reach 2^63 after ~30 years at 10 MHz, but counts * 1e9
     * overflows after ~15 minutes of uptime.
     */
    return (counts / freq) * 1000000000ULL +
           ((counts % freq) * 1000000000ULL) / freq;
}
#else
#include <time.h>

uint64_t retk_now_ns(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

uint64_t retk_now_ms(void)
{
    return retk_now_ns() / 1000000ULL;
}
