#include "internal/debug_internal.h"

#include <string.h>

/* ADR-0006 D-4: Unicorn executes in isolated virtual memory and never touches
   the host. The engine library is not linked in this build, so every operation
   degrades explicitly to RETK_E_UNSUPPORTED instead of falling back to native
   execution. No callback here can run target bytes on the host. */
static retk_status_t unsupported(void)
{
    return RETK_E_UNSUPPORTED;
}

static retk_status_t u_launch(void *u, const char *p, const char *const a[])
{
    (void)u; (void)p; (void)a; return unsupported();
}
static retk_status_t u_attach(void *u, int pid)
{
    (void)u; (void)pid; return unsupported();
}
static retk_status_t u_detach(void *u)
{
    (void)u; return unsupported();
}
static retk_status_t u_step(void *u, int over)
{
    (void)u; (void)over; return unsupported();
}
static retk_status_t u_reg_get(void *u, int32_t t, const char *n, uint64_t *o)
{
    (void)u; (void)t; (void)n; (void)o; return unsupported();
}
static retk_status_t u_reg_set(void *u, int32_t t, const char *n, uint64_t v)
{
    (void)u; (void)t; (void)n; (void)v; return unsupported();
}
static retk_status_t u_mem(void *u, uint64_t a, void *b, size_t l)
{
    (void)u; (void)a; (void)b; (void)l; return unsupported();
}
static retk_status_t u_mem_write(void *u, uint64_t a, const void *b, size_t l)
{
    (void)u; (void)a; (void)b; (void)l; return unsupported();
}
static retk_status_t u_plain(void *u)
{
    (void)u; return unsupported();
}
static retk_status_t u_threads(void *u, int32_t **t, size_t *n)
{
    (void)u; (void)t; (void)n; return unsupported();
}
static retk_status_t u_event(void *u, retk_debug_event_t *e, uint32_t t)
{
    (void)u; (void)e; (void)t; return unsupported();
}

void retk_unicorn_backend_init(retk_debug_backend_vtable_t *vtable,
                               void **user)
{
    memset(vtable, 0, sizeof(*vtable));
    vtable->launch = u_launch;
    vtable->attach = u_attach;
    vtable->detach = u_detach;
    vtable->step = u_step;
    vtable->continue_run = u_plain;
    vtable->reg_get = u_reg_get;
    vtable->reg_set = u_reg_set;
    vtable->mem_read = u_mem;
    vtable->mem_write = u_mem_write;
    vtable->threads = u_threads;
    vtable->wait_event = u_event;
    vtable->done = retk_unicorn_backend_done;
    *user = NULL;
}

void retk_unicorn_backend_done(void *user)
{
    /* The stub backend owns no state; kept so a future allocating backend
     * only has to fill this in. */
    (void)user;
}
