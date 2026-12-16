#ifndef RETK_DEBUG_INTERNAL_H
#define RETK_DEBUG_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#define RETK_DEBUG_MAX_BREAKPOINTS 256u
#define RETK_DEBUG_MAX_EVENTS 256u

typedef enum {
    RETK_DBG_PTRACE = 0,
    RETK_DBG_UNICORN
} retk_debug_backend_t;

typedef enum {
    RETK_DBG_STOPPED = 0,
    RETK_DBG_BREAKPOINT,
    RETK_DBG_SIGNAL,
    RETK_DBG_EXITED,
    RETK_DBG_ERROR
} retk_debug_event_type_t;

typedef struct {
    retk_debug_event_type_t type;
    int32_t tid;
    uint64_t address;
    int32_t signal;
    retk_status_t status;
} retk_debug_event_t;

typedef struct {
    retk_status_t (*launch)(void *user, const char *path,
                            const char *const argv[]);
    retk_status_t (*attach)(void *user, int pid);
    retk_status_t (*detach)(void *user);
    retk_status_t (*step)(void *user, int over);
    retk_status_t (*continue_run)(void *user);
    retk_status_t (*reg_get)(void *user, int32_t tid, const char *name,
                             uint64_t *out);
    retk_status_t (*reg_set)(void *user, int32_t tid, const char *name,
                             uint64_t value);
    retk_status_t (*mem_read)(void *user, uint64_t addr, void *buf,
                              size_t len);
    retk_status_t (*mem_write)(void *user, uint64_t addr, const void *buf,
                               size_t len);
    retk_status_t (*threads)(void *user, int32_t **tids, size_t *n);
    retk_status_t (*wait_event)(void *user, retk_debug_event_t *ev,
                                uint32_t timeout_ms);
    /* Releases whatever init() allocated into user. Optional: a backend that
     * owns no state, or a caller-built vtable, leaves it NULL. Called after
     * detach so the backend is still usable while tearing down. */
    void (*done)(void *user);
} retk_debug_backend_vtable_t;

typedef struct {
    uint64_t address;
    int hw;
    int enabled;
} retk_breakpoint_t;

typedef struct retk_debugger {
    retk_debug_backend_vtable_t vtable;
    void *user;
    retk_breakpoint_t breakpoints[RETK_DEBUG_MAX_BREAKPOINTS];
    size_t breakpoint_count;
    retk_debug_event_t events[RETK_DEBUG_MAX_EVENTS];
    size_t event_head;
    size_t event_tail;
    size_t event_count;
    int attached;
} retk_debugger_t;

retk_status_t retk_debugger_create(retk_debug_backend_t backend,
                                   const char *arch, retk_debugger_t **out);
retk_status_t retk_debugger_create_with_backend(
    const retk_debug_backend_vtable_t *vtable, void *user,
    retk_debugger_t **out);
void retk_debugger_destroy(retk_debugger_t *d);
retk_status_t retk_debug_launch(retk_debugger_t *d, const char *path,
                                const char *const argv[]);
retk_status_t retk_debug_attach(retk_debugger_t *d, int pid);
retk_status_t retk_debug_detach(retk_debugger_t *d);
retk_status_t retk_debug_step(retk_debugger_t *d);
retk_status_t retk_debug_step_over(retk_debugger_t *d);
retk_status_t retk_debug_continue(retk_debugger_t *d);
retk_status_t retk_debug_reg_get(retk_debugger_t *d, int32_t tid,
                                 const char *name, uint64_t *out);
retk_status_t retk_debug_reg_set(retk_debugger_t *d, int32_t tid,
                                 const char *name, uint64_t value);
retk_status_t retk_debug_mem_read(retk_debugger_t *d, uint64_t addr,
                                  void *buf, size_t len);
retk_status_t retk_debug_mem_write(retk_debugger_t *d, uint64_t addr,
                                   const void *buf, size_t len);
retk_status_t retk_debug_threads(retk_debugger_t *d, int32_t **tids,
                                 size_t *n);
retk_status_t retk_debug_wait_event(retk_debugger_t *d,
                                    retk_debug_event_t *ev,
                                    uint32_t timeout_ms);
retk_status_t retk_bp_add(retk_debugger_t *d, uint64_t address, int hw);
retk_status_t retk_debug_bp_add(retk_debugger_t *d, uint64_t address, int hw);
retk_status_t retk_bp_remove(retk_debugger_t *d, uint64_t address);
retk_status_t retk_debug_bp_remove(retk_debugger_t *d, uint64_t address);
size_t retk_bp_count(const retk_debugger_t *d);
retk_status_t retk_debug_event_push(retk_debugger_t *d,
                                    const retk_debug_event_t *ev);
retk_status_t retk_debug_event_pop(retk_debugger_t *d,
                                   retk_debug_event_t *ev);
void retk_ptrace_backend_init(retk_debug_backend_vtable_t *vtable, void **user);
void retk_ptrace_backend_done(void *user);

/* True when this build carries a backend that can actually stop a process. */
int retk_debugger_available(void);
void retk_unicorn_backend_init(retk_debug_backend_vtable_t *vtable,
                               void **user);
void retk_unicorn_backend_done(void *user);

#endif /* RETK_DEBUG_INTERNAL_H */
