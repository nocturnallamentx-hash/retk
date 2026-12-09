#include "internal/supervisor_internal.h"

#if !defined(_WIN32)
#include <sys/resource.h>
#include <sys/types.h>
#include <unistd.h>

retk_status_t retk_sidecar_spawn_process(const char *python_path,
                                         const char *script_path,
                                         const char *socket_path,
                                         uint64_t max_memory_bytes,
                                         uint32_t max_cpu_seconds)
{
    pid_t pid;

    if (python_path == NULL || script_path == NULL || socket_path == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    pid = fork();
    if (pid < 0) {
        return RETK_E_IO;
    }
    if (pid == 0) {
        if (max_memory_bytes > 0u) {
            struct rlimit memory;

            memory.rlim_cur = (rlim_t)max_memory_bytes;
            memory.rlim_max = (rlim_t)max_memory_bytes;
            (void)setrlimit(RLIMIT_AS, &memory);
        }
        if (max_cpu_seconds > 0u) {
            struct rlimit cpu;

            cpu.rlim_cur = (rlim_t)max_cpu_seconds;
            cpu.rlim_max = (rlim_t)max_cpu_seconds + 1u;
            (void)setrlimit(RLIMIT_CPU, &cpu);
        }
        (void)setsid();
        (void)execl(python_path, python_path, script_path,
                    "--socket", socket_path, (char *)NULL);
        _exit(127);
    }
    return RETK_OK;
}
#else
retk_status_t retk_sidecar_spawn_process(const char *python_path,
                                         const char *script_path,
                                         const char *socket_path,
                                         uint64_t max_memory_bytes,
                                         uint32_t max_cpu_seconds)
{
    (void)python_path;
    (void)script_path;
    (void)socket_path;
    (void)max_memory_bytes;
    (void)max_cpu_seconds;
    /* The Windows host supplies the sandboxed process; ADR-0001 §8 assumes a
       POSIX isolation surface (RLIMIT_AS/CPU, empty network namespace). */
    return RETK_E_UNSUPPORTED;
}
#endif
