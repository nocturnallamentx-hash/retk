#include "internal/debug_internal.h"

#include <stdlib.h>
#include <string.h>

/*
 * The register mapping below is x86-64 Linux. Android/Termux and aarch64
 * Linux expose registers through PTRACE_GETREGSET, not PTRACE_GETREGS, so
 * this backend degrades to RETK_E_UNSUPPORTED on those targets instead of
 * compiling a register table that would lie. The stub branch is shared with
 * Windows.
 */
#if defined(__linux__) && !defined(__ANDROID__) && defined(__x86_64__)
#include <errno.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    pid_t pid;
    int attached;
} ptrace_state_t;

static retk_status_t ptrace_launch(void *user, const char *path,
                                   const char *const argv[])
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    char **args = NULL;
    size_t argc = 0;
    size_t i;
    pid_t pid;
    int status;

    if (s == NULL || path == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    while (argv != NULL && argv[argc] != NULL) {
        ++argc;
    }
    args = (char **)calloc(argc + 1u, sizeof(*args));
    if (args == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < argc; ++i) {
        args[i] = strdup(argv[i]);
        if (args[i] == NULL) {
            while (i > 0u) {
                free(args[--i]);
            }
            free(args);
            return RETK_E_OUT_OF_MEMORY;
        }
    }
    pid = fork();
    if (pid < 0) {
        for (i = 0; i < argc; ++i) {
            free(args[i]);
        }
        free(args);
        return RETK_E_IO;
    }
    if (pid == 0) {
        (void)ptrace(PTRACE_TRACEME, 0, 0, 0);
        (void)execv(path, args);
        _exit(127);
    }
    for (i = 0; i < argc; ++i) {
        free(args[i]);
    }
    free(args);
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
        return RETK_E_IO;
    }
    s->pid = pid;
    s->attached = 1;
    return RETK_OK;
}

static retk_status_t ptrace_attach(void *user, int pid)
{
    ptrace_state_t *s = (ptrace_state_t *)user;

    if (s == NULL || pid <= 0) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (ptrace(PTRACE_SEIZE, pid, 0, 0) != 0) {
        return errno == EPERM || errno == EACCES ? RETK_E_PERMISSION
                                                 : RETK_E_IO;
    }
    if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) != 0) {
        (void)ptrace(PTRACE_DETACH, pid, 0, 0);
        return RETK_E_IO;
    }
    s->pid = (pid_t)pid;
    s->attached = 1;
    return RETK_OK;
}

static retk_status_t ptrace_detach(void *user)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    retk_status_t st = RETK_OK;

    if (s == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (s->attached && ptrace(PTRACE_DETACH, s->pid, 0, 0) != 0) {
        st = RETK_E_IO;
    }
    s->attached = 0;
    return st;
}

static retk_status_t ptrace_step(void *user, int over)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    int status;

    (void)over; /* step-over needs disassembler support; step is exact */
    if (s == NULL || !s->attached) {
        return RETK_E_STATE;
    }
    if (ptrace(PTRACE_SINGLESTEP, s->pid, 0, 0) != 0) {
        return RETK_E_IO;
    }
    if (waitpid(s->pid, &status, 0) != s->pid) {
        return RETK_E_IO;
    }
    return RETK_OK;
}

static retk_status_t ptrace_continue_run(void *user)
{
    ptrace_state_t *s = (ptrace_state_t *)user;

    if (s == NULL || !s->attached) {
        return RETK_E_STATE;
    }
    return ptrace(PTRACE_CONT, s->pid, 0, 0) == 0 ? RETK_OK : RETK_E_IO;
}

static unsigned long long *reg_slot(struct user_regs_struct *regs,
                                    const char *name)
{
    if (strcmp(name, "rip") == 0) { return &regs->rip; }
    if (strcmp(name, "rsp") == 0) { return &regs->rsp; }
    if (strcmp(name, "rbp") == 0) { return &regs->rbp; }
    if (strcmp(name, "rax") == 0) { return &regs->rax; }
    if (strcmp(name, "rbx") == 0) { return &regs->rbx; }
    if (strcmp(name, "rcx") == 0) { return &regs->rcx; }
    if (strcmp(name, "rdx") == 0) { return &regs->rdx; }
    if (strcmp(name, "rsi") == 0) { return &regs->rsi; }
    if (strcmp(name, "rdi") == 0) { return &regs->rdi; }
    if (strcmp(name, "r8") == 0) { return &regs->r8; }
    if (strcmp(name, "r9") == 0) { return &regs->r9; }
    return NULL;
}

static retk_status_t ptrace_reg_get(void *user, int32_t tid, const char *name,
                                    uint64_t *out)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    struct user_regs_struct regs;
    unsigned long long *slot;

    (void)tid;
    if (s == NULL || name == NULL || out == NULL || !s->attached) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (ptrace(PTRACE_GETREGS, s->pid, 0, &regs) != 0) {
        return RETK_E_IO;
    }
    slot = reg_slot(&regs, name);
    if (slot == NULL) {
        return RETK_E_UNSUPPORTED;
    }
    *out = (uint64_t)*slot;
    return RETK_OK;
}

static retk_status_t ptrace_reg_set(void *user, int32_t tid, const char *name,
                                    uint64_t value)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    struct user_regs_struct regs;
    unsigned long long *slot;

    (void)tid;
    if (s == NULL || name == NULL || !s->attached) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (ptrace(PTRACE_GETREGS, s->pid, 0, &regs) != 0) {
        return RETK_E_IO;
    }
    slot = reg_slot(&regs, name);
    if (slot == NULL) {
        return RETK_E_UNSUPPORTED;
    }
    *slot = (unsigned long long)value;
    return ptrace(PTRACE_SETREGS, s->pid, 0, &regs) == 0 ? RETK_OK
                                                        : RETK_E_IO;
}

static retk_status_t ptrace_mem_read(void *user, uint64_t addr, void *buf,
                                     size_t len)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    unsigned char *out = (unsigned char *)buf;
    size_t done = 0;

    if (s == NULL || buf == NULL || !s->attached) {
        return RETK_E_INVALID_ARGUMENT;
    }
    while (done < len) {
        errno = 0;
        {
            long word = ptrace(PTRACE_PEEKDATA, s->pid,
                               (void *)(uintptr_t)(addr + done), 0);
            size_t chunk = len - done;

            if (errno != 0) {
                return RETK_E_IO;
            }
            if (chunk > sizeof(word)) {
                chunk = sizeof(word);
            }
            memcpy(out + done, &word, chunk);
            done += chunk;
        }
    }
    return RETK_OK;
}

static retk_status_t ptrace_mem_write(void *user, uint64_t addr,
                                      const void *buf, size_t len)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    const unsigned char *in = (const unsigned char *)buf;
    size_t done = 0;

    if (s == NULL || buf == NULL || !s->attached) {
        return RETK_E_INVALID_ARGUMENT;
    }
    while (done < len) {
        long word = 0;
        size_t chunk = len - done;

        if (chunk > sizeof(word)) {
            chunk = sizeof(word);
        }
        memcpy(&word, in + done, chunk);
        if (ptrace(PTRACE_POKEDATA, s->pid,
                   (void *)(uintptr_t)(addr + done), (void *)word) != 0) {
            return RETK_E_IO;
        }
        done += chunk;
    }
    return RETK_OK;
}

static retk_status_t ptrace_threads(void *user, int32_t **tids, size_t *n)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    int32_t *one;

    if (s == NULL || tids == NULL || n == NULL || !s->attached) {
        return RETK_E_INVALID_ARGUMENT;
    }
    one = (int32_t *)malloc(sizeof(*one));
    if (one == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    one[0] = (int32_t)s->pid;
    *tids = one;
    *n = 1u;
    return RETK_OK;
}

static retk_status_t ptrace_wait_event(void *user, retk_debug_event_t *ev,
                                       uint32_t timeout_ms)
{
    ptrace_state_t *s = (ptrace_state_t *)user;
    int status = 0;
    pid_t pid;

    (void)timeout_ms;
    if (s == NULL || ev == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(ev, 0, sizeof(*ev));
    pid = waitpid(s->pid, &status, WNOHANG | __WALL);
    if (pid == 0) {
        return RETK_E_TIMEOUT;
    }
    if (pid < 0) {
        ev->type = RETK_DBG_ERROR;
        ev->status = RETK_E_IO;
        return RETK_E_IO;
    }
    ev->tid = (int32_t)pid;
    if (WIFEXITED(status) || WIFSIGNALED(status)) {
        ev->type = RETK_DBG_EXITED;
        ev->signal = WIFSIGNALED(status) ? WTERMSIG(status) : 0;
        s->attached = 0;
    } else if (WIFSTOPPED(status)) {
        int sig = WSTOPSIG(status);

        ev->type = sig == SIGTRAP ? RETK_DBG_BREAKPOINT : RETK_DBG_SIGNAL;
        ev->signal = sig;
    } else {
        ev->type = RETK_DBG_ERROR;
        ev->status = RETK_E_STATE;
    }
    return RETK_OK;
}

void retk_ptrace_backend_init(retk_debug_backend_vtable_t *vtable,
                              void **user)
{
    ptrace_state_t *s = (ptrace_state_t *)calloc(1, sizeof(*s));

    vtable->launch = ptrace_launch;
    vtable->attach = ptrace_attach;
    vtable->detach = ptrace_detach;
    vtable->step = ptrace_step;
    vtable->continue_run = ptrace_continue_run;
    vtable->reg_get = ptrace_reg_get;
    vtable->reg_set = ptrace_reg_set;
    vtable->mem_read = ptrace_mem_read;
    vtable->mem_write = ptrace_mem_write;
    vtable->threads = ptrace_threads;
    vtable->wait_event = ptrace_wait_event;
    vtable->done = retk_ptrace_backend_done;
    *user = s;
}

void retk_ptrace_backend_done(void *user)
{
    free(user);
}
#else
static retk_status_t unsupported(void)
{
    return RETK_E_UNSUPPORTED;
}

static retk_status_t unsupported_launch(void *u, const char *p,
                                        const char *const a[])
{
    (void)u; (void)p; (void)a; return unsupported();
}
static retk_status_t unsupported_attach(void *u, int pid)
{
    (void)u; (void)pid; return unsupported();
}
static retk_status_t unsupported_detach(void *u)
{
    (void)u; return unsupported();
}
static retk_status_t unsupported_step(void *u, int over)
{
    (void)u; (void)over; return unsupported();
}
static retk_status_t unsupported_plain(void *u)
{
    (void)u; return unsupported();
}
static retk_status_t unsupported_reg_get(void *u, int32_t t,
                                         const char *n, uint64_t *o)
{
    (void)u; (void)t; (void)n; (void)o; return unsupported();
}
static retk_status_t unsupported_reg_set(void *u, int32_t t,
                                         const char *n, uint64_t v)
{
    (void)u; (void)t; (void)n; (void)v; return unsupported();
}
static retk_status_t unsupported_mem(void *u, uint64_t a, void *b, size_t l)
{
    (void)u; (void)a; (void)b; (void)l; return unsupported();
}
static retk_status_t unsupported_mem_write(void *u, uint64_t a,
                                           const void *b, size_t l)
{
    (void)u; (void)a; (void)b; (void)l; return unsupported();
}
static retk_status_t unsupported_threads(void *u, int32_t **t, size_t *n)
{
    (void)u; (void)t; (void)n; return unsupported();
}
static retk_status_t unsupported_event(void *u, retk_debug_event_t *e,
                                       uint32_t t)
{
    (void)u; (void)e; (void)t; return unsupported();
}

void retk_ptrace_backend_init(retk_debug_backend_vtable_t *vtable,
                              void **user)
{
    memset(vtable, 0, sizeof(*vtable));
    vtable->launch = unsupported_launch;
    vtable->attach = unsupported_attach;
    vtable->detach = unsupported_detach;
    vtable->step = unsupported_step;
    vtable->continue_run = unsupported_plain;
    vtable->reg_get = unsupported_reg_get;
    vtable->reg_set = unsupported_reg_set;
    vtable->mem_read = unsupported_mem;
    vtable->mem_write = unsupported_mem_write;
    vtable->threads = unsupported_threads;
    vtable->wait_event = unsupported_event;
    vtable->done = retk_ptrace_backend_done;
    *user = NULL;
}

void retk_ptrace_backend_done(void *user)
{
    (void)user;
}
#endif
