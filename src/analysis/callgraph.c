#include "internal/analysis_internal.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    size_t func;
    size_t next;
} frame_t;

static size_t func_index_by_id(const retk_analysis_t *a, retk_func_id_t id)
{
    size_t i;

    for (i = 0; i < a->function_count; ++i) {
        if (a->functions[i].id == id) {
            return i;
        }
    }
    return a->function_count;
}

static size_t func_index_at(const retk_analysis_t *a, uint64_t address)
{
    size_t i;

    for (i = 0; i < a->function_count; ++i) {
        if (address >= a->functions[i].start &&
            address < a->functions[i].end) {
            return i;
        }
    }
    return a->function_count;
}

static size_t func_index_starting(const retk_analysis_t *a, uint64_t address)
{
    size_t i;

    for (i = 0; i < a->function_count; ++i) {
        if (a->functions[i].start == address) {
            return i;
        }
    }
    return a->function_count;
}

/* Iterative DFS with an explicit stack: no recursion over untrusted graphs.
   colour: 0 white, 1 grey (on stack), 2 black. */
static retk_status_t walk(const retk_analysis_t *a, size_t root,
                          uint8_t *colour, unsigned char *reachable,
                          unsigned char *cycle)
{
    frame_t *stack;
    size_t depth = 0;
    retk_status_t status = RETK_OK;

    if (root >= a->function_count || reachable[root]) {
        return RETK_OK;
    }
    stack = (frame_t *)malloc(a->function_count * sizeof(*stack));
    if (stack == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }

    colour[root] = 1u;
    reachable[root] = 1u;
    stack[depth].func = root;
    stack[depth].next = 0u;
    ++depth;

    while (depth > 0u) {
        frame_t *top = &stack[depth - 1u];
        int advanced = 0;
        size_t i;

        for (i = top->next; i < a->call_count; ++i) {
            const retk_call_edge_t *e = &a->calls[i];
            size_t caller = func_index_by_id(a, e->caller);
            size_t callee = func_index_by_id(a, e->callee);

            if (caller != top->func || callee >= a->function_count) {
                continue;
            }
            top->next = i + 1u;
            if (colour[callee] == 0u) {
                colour[callee] = 1u;
                reachable[callee] = 1u;
                stack[depth].func = callee;
                stack[depth].next = 0u;
                ++depth;
                advanced = 1;
                break;
            }
            if (colour[callee] == 1u) {
                size_t k;

                for (k = 0; k < depth; ++k) {
                    if (stack[k].func == callee) {
                        for (; k < depth; ++k) {
                            cycle[stack[k].func] = 1u;
                        }
                        break;
                    }
                }
            }
        }
        if (!advanced) {
            colour[top->func] = 2u;
            --depth;
        }
    }
    free(stack);
    return status;
}

retk_status_t retk_analysis_build_callgraph(retk_analysis_t *a)
{
    uint8_t *colour;
    unsigned char *reachable;
    unsigned char *cycle;
    size_t i;
    retk_status_t st = RETK_OK;

    if (a == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (a->callgraph_done) {
        return RETK_OK;
    }
    if (!a->functions_done) {
        st = retk_analysis_detect_functions(a);
        if (st != RETK_OK) {
            return st;
        }
    }
    if (!a->xrefs_done) {
        st = retk_analysis_build_xrefs(a);
        if (st != RETK_OK) {
            return st;
        }
    }
    if (a->function_count == 0u) {
        a->callgraph_done = 1;
        return RETK_OK;
    }

    colour = (uint8_t *)calloc(a->function_count, sizeof(*colour));
    reachable = (unsigned char *)calloc(a->function_count,
                                        sizeof(*reachable));
    cycle = (unsigned char *)calloc(a->function_count, sizeof(*cycle));
    if (colour == NULL || reachable == NULL || cycle == NULL) {
        free(colour);
        free(reachable);
        free(cycle);
        return RETK_E_OUT_OF_MEMORY;
    }

    for (i = 0; i < a->xref_count; ++i) {
        const retk_xref_t *x = &a->xrefs[i];
        size_t caller = func_index_at(a, x->from);
        size_t callee = func_index_starting(a, x->to);

        if (x->kind != RETK_XREF_CALL || caller >= a->function_count ||
            callee >= a->function_count) {
            continue;
        }
        st = retk_store_add_call(a, a->functions[caller].id,
                                 a->functions[callee].id, x->from);
        if (st != RETK_OK) {
            goto done;
        }
    }

    for (i = 0; i < a->function_count; ++i) {
        st = walk(a, i, colour, reachable, cycle);
        if (st != RETK_OK) {
            goto done;
        }
    }
    for (i = 0; i < a->function_count; ++i) {
        if (reachable[i]) {
            a->functions[i].flags |= RETK_FUNC_FLAG_REACHABLE;
        }
        if (cycle[i]) {
            a->functions[i].flags |= RETK_FUNC_FLAG_IN_CYCLE;
        }
    }
    a->callgraph_done = 1;

done:
    free(colour);
    free(reachable);
    free(cycle);
    return st;
}
