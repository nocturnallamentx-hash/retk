#include "internal/debug_internal.h"

#include <stdlib.h>
#include <string.h>

retk_status_t retk_debugger_create_with_backend(
    const retk_debug_backend_vtable_t *vtable, void *user,
    retk_debugger_t **out)
{
    retk_debugger_t *d;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (vtable == NULL || vtable->launch == NULL || vtable->detach == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    d = (retk_debugger_t *)calloc(1, sizeof(*d));
    if (d == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    d->vtable = *vtable;
    d->user = user;
    *out = d;
    return RETK_OK;
}

retk_status_t retk_debugger_create(retk_debug_backend_t backend,
                                   const char *arch, retk_debugger_t **out)
{
    retk_debug_backend_vtable_t vtable;
    void *user = NULL;

    (void)arch;
    /* Validate before the backend allocates: init() puts state in user that
     * only the returned debugger would ever release. */
    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    memset(&vtable, 0, sizeof(vtable));
    if (backend == RETK_DBG_PTRACE) {
        retk_ptrace_backend_init(&vtable, &user);
    } else if (backend == RETK_DBG_UNICORN) {
        retk_unicorn_backend_init(&vtable, &user);
    } else {
        return RETK_E_INVALID_ARGUMENT;
    }
    return retk_debugger_create_with_backend(&vtable, user, out);
}

void retk_debugger_destroy(retk_debugger_t *d)
{
    if (d == NULL) {
        return;
    }
    if (d->attached && d->vtable.detach != NULL) {
        (void)d->vtable.detach(d->user);
    }
    if (d->vtable.done != NULL) {
        d->vtable.done(d->user);
    }
    free(d);
}

int retk_debugger_available(void)
{
#if defined(__linux__) && !defined(__ANDROID__) && defined(__x86_64__)
    return 1;
#else
    return 0;
#endif
}

retk_status_t retk_debug_launch(retk_debugger_t *d, const char *path,
                                const char *const argv[])
{
    retk_status_t st;

    if (d == NULL || path == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = d->vtable.launch(d->user, path, argv);
    if (st == RETK_OK) {
        d->attached = 1;
    }
    return st;
}

retk_status_t retk_debug_attach(retk_debugger_t *d, int pid)
{
    retk_status_t st;

    if (d == NULL || pid <= 0 || d->vtable.attach == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = d->vtable.attach(d->user, pid);
    if (st == RETK_OK) {
        d->attached = 1;
    }
    return st;
}

retk_status_t retk_debug_detach(retk_debugger_t *d)
{
    retk_status_t st;

    if (d == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = d->vtable.detach(d->user);
    if (st == RETK_OK) {
        d->breakpoint_count = 0u;
        d->event_count = 0u;
        d->event_head = 0u;
        d->event_tail = 0u;
        d->attached = 0;
    }
    return st;
}

retk_status_t retk_debug_step(retk_debugger_t *d)
{
    if (d == NULL || d->vtable.step == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.step(d->user, 0);
}

retk_status_t retk_debug_step_over(retk_debugger_t *d)
{
    if (d == NULL || d->vtable.step == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.step(d->user, 1);
}

retk_status_t retk_debug_continue(retk_debugger_t *d)
{
    if (d == NULL || d->vtable.continue_run == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.continue_run(d->user);
}

retk_status_t retk_debug_reg_get(retk_debugger_t *d, int32_t tid,
                                 const char *name, uint64_t *out)
{
    if (d == NULL || name == NULL || out == NULL ||
        d->vtable.reg_get == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = 0u;
    return d->vtable.reg_get(d->user, tid, name, out);
}

retk_status_t retk_debug_reg_set(retk_debugger_t *d, int32_t tid,
                                 const char *name, uint64_t value)
{
    if (d == NULL || name == NULL || d->vtable.reg_set == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.reg_set(d->user, tid, name, value);
}

retk_status_t retk_debug_mem_read(retk_debugger_t *d, uint64_t addr,
                                  void *buf, size_t len)
{
    if (d == NULL || buf == NULL || d->vtable.mem_read == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.mem_read(d->user, addr, buf, len);
}

retk_status_t retk_debug_mem_write(retk_debugger_t *d, uint64_t addr,
                                   const void *buf, size_t len)
{
    if (d == NULL || buf == NULL || d->vtable.mem_write == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    return d->vtable.mem_write(d->user, addr, buf, len);
}

retk_status_t retk_debug_threads(retk_debugger_t *d, int32_t **tids,
                                 size_t *n)
{
    if (d == NULL || tids == NULL || n == NULL ||
        d->vtable.threads == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *tids = NULL;
    *n = 0u;
    return d->vtable.threads(d->user, tids, n);
}

retk_status_t retk_debug_wait_event(retk_debugger_t *d,
                                    retk_debug_event_t *ev,
                                    uint32_t timeout_ms)
{
    retk_status_t st;

    if (d == NULL || ev == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    st = retk_debug_event_pop(d, ev);
    if (st == RETK_OK) {
        return RETK_OK;
    }
    if (d->vtable.wait_event == NULL) {
        return RETK_E_UNSUPPORTED;
    }
    st = d->vtable.wait_event(d->user, ev, timeout_ms);
    if (st == RETK_OK && ev->type == RETK_DBG_EXITED) {
        d->attached = 0;
    }
    return st;
}
