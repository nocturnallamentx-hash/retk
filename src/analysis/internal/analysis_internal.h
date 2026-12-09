#ifndef RETK_ANALYSIS_INTERNAL_H
#define RETK_ANALYSIS_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include <retk/retk.h>

#define RETK_ANALYSIS_MAX_ITEMS (1u << 20)
#define RETK_BLOCK_ID_INVALID   0u
#define RETK_BLOCK_ID_EXIT      UINT64_MAX

#define RETK_FUNC_FLAG_ENTRY       (1u << 0)
#define RETK_FUNC_FLAG_CALL_TARGET (1u << 1)
#define RETK_FUNC_FLAG_PROLOGUE    (1u << 2)
#define RETK_FUNC_FLAG_IN_CYCLE    (1u << 3)
#define RETK_FUNC_FLAG_REACHABLE   (1u << 4)

#define RETK_SIGNATURE_MAX_BYTES 64u
#define RETK_SCAN_MAX_BYTES      (1u << 20)

typedef uint64_t retk_func_id_t;
typedef uint64_t retk_block_id_t;

typedef struct {
    retk_func_id_t id;
    uint64_t start;
    uint64_t end; /* exclusive */
    uint32_t flags;
} retk_function_t;

typedef enum {
    RETK_EDGE_FALLTHROUGH = 0,
    RETK_EDGE_JUMP,
    RETK_EDGE_CONDITIONAL,
    RETK_EDGE_CALL,
    RETK_EDGE_RETURN
} retk_edge_kind_t;

typedef struct {
    retk_block_id_t from;
    retk_block_id_t to;
    retk_edge_kind_t kind;
} retk_cfg_edge_t;

typedef struct {
    retk_block_id_t id;
    retk_func_id_t function;
    uint64_t start;
    uint64_t end; /* exclusive */
    retk_cfg_edge_t *edges;
    size_t edge_count;
    size_t edge_cap;
} retk_basic_block_t;

typedef enum {
    RETK_XREF_CALL = 0,
    RETK_XREF_JUMP,
    RETK_XREF_READ,
    RETK_XREF_WRITE
} retk_xref_kind_t;

typedef struct {
    uint64_t from;
    uint64_t to;      /* 0 when the target address is not known */
    retk_xref_kind_t kind;
    uint16_t reg_id;  /* 0 when the xref is not through a register */
} retk_xref_t;

typedef struct {
    retk_func_id_t caller;
    retk_func_id_t callee;
    uint64_t site;
} retk_call_edge_t;

typedef struct {
    uint8_t bytes[RETK_SIGNATURE_MAX_BYTES];
    uint8_t mask[RETK_SIGNATURE_MAX_BYTES]; /* 1 = byte must match */
    size_t len;
} retk_signature_t;

typedef struct {
    retk_insn_t *insns; /* owned copy */
    size_t insn_count;
    uint64_t image_base;
    retk_function_t *functions;
    size_t function_count;
    size_t function_cap;
    retk_basic_block_t *blocks; /* sorted by start */
    size_t block_count;
    size_t block_cap;
    retk_xref_t *xrefs;
    size_t xref_count;
    size_t xref_cap;
    retk_call_edge_t *calls;
    size_t call_count;
    size_t call_cap;
    int callgraph_done;
    retk_func_id_t next_func_id;
    retk_block_id_t next_block_id;
    int functions_done;
    int blocks_done;
    int cfg_done;
    int xrefs_done;
} retk_analysis_t;

retk_status_t retk_analysis_create(const retk_insn_t *insns, size_t count,
                                   uint64_t image_base,
                                   retk_analysis_t **out);
void retk_analysis_destroy(retk_analysis_t *analysis);

retk_status_t retk_store_add_function(retk_analysis_t *a, uint64_t start,
                                      uint64_t end, uint32_t flags);
retk_status_t retk_store_add_block(retk_analysis_t *a, retk_func_id_t function,
                                   uint64_t start, uint64_t end,
                                   retk_block_id_t *out_id);
retk_status_t retk_store_add_edge(retk_analysis_t *a, retk_block_id_t from,
                                  retk_block_id_t to, retk_edge_kind_t kind);
retk_status_t retk_store_add_xref(retk_analysis_t *a, uint64_t from,
                                  uint64_t to, retk_xref_kind_t kind,
                                  uint16_t reg_id);
const retk_basic_block_t *retk_store_block_by_start(const retk_analysis_t *a,
                                                     uint64_t start);
retk_basic_block_t *retk_store_block_mut_by_id(retk_analysis_t *a,
                                               retk_block_id_t id);
const retk_basic_block_t *retk_store_block_by_id(const retk_analysis_t *a,
                                                  retk_block_id_t id);
const retk_function_t *retk_store_function_at(const retk_analysis_t *a,
                                              uint64_t address);
const retk_insn_t *retk_store_insn_at(const retk_analysis_t *a,
                                      uint64_t address);
int retk_insn_target(const retk_insn_t *insn, uint64_t *out);

retk_status_t retk_analysis_detect_functions(retk_analysis_t *a);
retk_status_t retk_analysis_build_blocks(retk_analysis_t *a);
retk_status_t retk_analysis_build_cfg(retk_analysis_t *a);
retk_status_t retk_analysis_build_xrefs(retk_analysis_t *a);

retk_status_t retk_store_add_call(retk_analysis_t *a, retk_func_id_t caller,
                                  retk_func_id_t callee, uint64_t site);
retk_status_t retk_analysis_build_callgraph(retk_analysis_t *a);

retk_status_t retk_signature_parse(const char *text, retk_signature_t *out);
retk_status_t retk_signature_scan(const uint8_t *code, size_t len,
                                  uint64_t base, const retk_signature_t *sig,
                                  uint64_t **out_hits, size_t *out_count);
retk_status_t retk_analysis_scan_signature(const retk_analysis_t *a,
                                           const retk_signature_t *sig,
                                           uint64_t **out_hits,
                                           size_t *out_count);
void retk_signature_free(uint64_t *hits);

retk_status_t retk_analysis_export_dot(const retk_analysis_t *a, char *buf,
                                       size_t cap, size_t *used);
retk_status_t retk_analysis_export_json(const retk_analysis_t *a, char *buf,
                                        size_t cap, size_t *used);

#endif /* RETK_ANALYSIS_INTERNAL_H */
