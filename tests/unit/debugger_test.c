#include "debug/internal/debug_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "FAIL: %s (line %d)\n", #expr, __LINE__);      \
            return 1;                                                      \
        }                                                                  \
    } while (0)

typedef struct {
    int launched;
    int attached;
    int detached;
    int steps;
    int continues;
    uint64_t register_value;
    unsigned char memory[8];
} fake_t;

static retk_status_t f_launch(void *u, const char *p, const char *const a[])
{
    (void)p; (void)a; ++((fake_t *)u)->launched; return RETK_OK;
}
static retk_status_t f_attach(void *u, int pid)
{
    (void)pid; ++((fake_t *)u)->attached; return RETK_OK;
}
static retk_status_t f_detach(void *u)
{
    ++((fake_t *)u)->detached; return RETK_OK;
}
static retk_status_t f_step(void *u, int over)
{
    (void)over; ++((fake_t *)u)->steps; return RETK_OK;
}
static retk_status_t f_continue(void *u)
{
    ++((fake_t *)u)->continues; return RETK_OK;
}
static retk_status_t f_reg_get(void *u, int32_t t, const char *n, uint64_t *o)
{
    (void)t; (void)n; *o = ((fake_t *)u)->register_value; return RETK_OK;
}
static retk_status_t f_reg_set(void *u, int32_t t, const char *n, uint64_t v)
{
    (void)t; (void)n; ((fake_t *)u)->register_value = v; return RETK_OK;
}
static retk_status_t f_mem_read(void *u, uint64_t a, void *b, size_t l)
{
    (void)a; memcpy(b, ((fake_t *)u)->memory, l); return RETK_OK;
}
static retk_status_t f_mem_write(void *u, uint64_t a, const void *b, size_t l)
{
    (void)a; memcpy(((fake_t *)u)->memory, b, l); return RETK_OK;
}
static retk_status_t f_threads(void *u, int32_t **t, size_t *n)
{
    (void)u;
    *t = (int32_t *)malloc(sizeof(**t));
    if (*t == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    (*t)[0] = 4242;
    *n = 1u;
    return RETK_OK;
}
static retk_status_t f_event(void *u, retk_debug_event_t *ev, uint32_t t)
{
    fake_t *f = (fake_t *)u;

    (void)t;
    memset(ev, 0, sizeof(*ev));
    ev->type = f->attached == 0 ? RETK_DBG_EXITED : RETK_DBG_BREAKPOINT;
    return RETK_OK;
}

int main(void)
{
    retk_debug_backend_vtable_t vt;
    fake_t f;
    retk_debugger_t *d = NULL;
    retk_debug_event_t ev;
    uint64_t value = 0;
    int32_t *tids = NULL;
    size_t n = 0;
    unsigned char bytes[4] = { 1, 2, 3, 4 };
    unsigned char back[4] = { 0 };
    retk_status_t st;

    memset(&f, 0, sizeof(f));
    memset(&vt, 0, sizeof(vt));
    vt.launch = f_launch;
    vt.attach = f_attach;
    vt.detach = f_detach;
    vt.step = f_step;
    vt.continue_run = f_continue;
    vt.reg_get = f_reg_get;
    vt.reg_set = f_reg_set;
    vt.mem_read = f_mem_read;
    vt.mem_write = f_mem_write;
    vt.threads = f_threads;
    vt.wait_event = f_event;

    CHECK(retk_debugger_create_with_backend(&vt, &f, &d) == RETK_OK);
    CHECK(retk_debug_launch(d, "/bin/true", NULL) == RETK_OK);
    CHECK(f.launched == 1);
    CHECK(retk_debug_bp_add(d, 0x1000u, 0) == RETK_OK);
    CHECK(retk_debug_bp_add(d, 0x1000u, 1) == RETK_OK); /* dedupe */
    CHECK(retk_bp_count(d) == 1u);
    CHECK(retk_debug_bp_add(d, 0x2000u, 1) == RETK_OK);
    CHECK(retk_bp_count(d) == 2u);
    CHECK(retk_debug_bp_remove(d, 0x1000u) == RETK_OK);
    CHECK(retk_debug_bp_remove(d, 0x1000u) == RETK_E_NOT_FOUND);
    CHECK(retk_bp_count(d) == 1u);

    CHECK(retk_debug_step(d) == RETK_OK);
    CHECK(retk_debug_step_over(d) == RETK_OK);
    CHECK(retk_debug_continue(d) == RETK_OK);
    CHECK(f.steps == 2 && f.continues == 1);
    CHECK(retk_debug_reg_set(d, 0, "rip", 0x1234u) == RETK_OK);
    CHECK(retk_debug_reg_get(d, 0, "rip", &value) == RETK_OK);
    CHECK(value == 0x1234u);
    CHECK(retk_debug_mem_write(d, 0u, bytes, sizeof(bytes)) == RETK_OK);
    CHECK(retk_debug_mem_read(d, 0u, back, sizeof(back)) == RETK_OK);
    CHECK(memcmp(bytes, back, sizeof(bytes)) == 0);
    CHECK(retk_debug_threads(d, &tids, &n) == RETK_OK);
    CHECK(n == 1u && tids != NULL && tids[0] == 4242);
    free(tids);

    memset(&ev, 0, sizeof(ev));
    ev.type = RETK_DBG_STOPPED;
    ev.tid = 7;
    CHECK(retk_debug_event_push(d, &ev) == RETK_OK);
    ev.type = RETK_DBG_SIGNAL;
    ev.tid = 9;
    CHECK(retk_debug_event_push(d, &ev) == RETK_OK);
    CHECK(retk_debug_wait_event(d, &ev, 10u) == RETK_OK);
    CHECK(ev.type == RETK_DBG_STOPPED && ev.tid == 7);
    CHECK(retk_debug_wait_event(d, &ev, 10u) == RETK_OK);
    CHECK(ev.type == RETK_DBG_SIGNAL && ev.tid == 9);
    CHECK(retk_debug_wait_event(d, &ev, 10u) == RETK_OK);
    CHECK(ev.type == RETK_DBG_EXITED);

    CHECK(retk_debug_attach(d, 4242) == RETK_OK);
    CHECK(f.attached == 1);
    CHECK(retk_debug_detach(d) == RETK_OK);
    CHECK(f.detached == 1 && retk_bp_count(d) == 0u);
    retk_debugger_destroy(d);

    CHECK(retk_debugger_create(RETK_DBG_UNICORN, "x86_64", &d) == RETK_OK);
    CHECK(retk_debug_launch(d, "/bin/true", NULL) == RETK_E_UNSUPPORTED);
    CHECK(retk_debug_mem_read(d, 0u, back, sizeof(back)) ==
          RETK_E_UNSUPPORTED);
    retk_debugger_destroy(d);

    CHECK(retk_debugger_create(RETK_DBG_PTRACE, "x86_64", &d) == RETK_OK);
    st = retk_debug_launch(d, "/bin/true", NULL);
    CHECK(st == RETK_OK || st == RETK_E_UNSUPPORTED);
    retk_debugger_destroy(d);

    puts("debugger_test: ok");
    return 0;
}
