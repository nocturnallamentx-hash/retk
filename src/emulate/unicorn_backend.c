#include "retk/emulator.h"

#include <stdlib.h>
#include <string.h>

#include "core/internal.h"

#if defined(RETK_HAVE_UNICORN)
#include <ctype.h>
#include <unicorn/unicorn.h>
#include <unicorn/arm64.h>
#include <unicorn/x86.h>

#ifndef RETK_UNICORN_LIBRARY_PATH
#if defined(_WIN32)
#define RETK_UNICORN_LIBRARY_PATH "unicorn.dll"
#elif defined(__APPLE__)
#define RETK_UNICORN_LIBRARY_PATH "libunicorn.dylib"
#else
#define RETK_UNICORN_LIBRARY_PATH "libunicorn.so"
#endif
#endif

#if defined(_WIN32)
#include <windows.h>
typedef HMODULE retk_unicorn_library_t;
#else
#include <dlfcn.h>
typedef void *retk_unicorn_library_t;
#endif

#define RETK_EMULATOR_MEMORY_LIMIT ((size_t)134217728u)
#define RETK_EMULATOR_MAP_LIMIT 1024u
#define RETK_EMULATOR_INSTRUCTION_LIMIT ((size_t)10000000u)

typedef struct {
    uc_err (*open)(uc_arch arch, uc_mode mode, uc_engine **engine);
    uc_err (*close)(uc_engine *engine);
    uc_err (*query)(uc_engine *engine, uc_query_type type, size_t *result);
    uc_err (*hook_add)(uc_engine *engine, uc_hook *hook, int type,
                       void *callback, void *user_data, uint64_t begin,
                       uint64_t end, ...);
    uc_err (*emulate)(uc_engine *engine, uint64_t begin, uint64_t until,
                      uint64_t timeout, size_t count);
    uc_err (*memory_map)(uc_engine *engine, uint64_t address, uint64_t size,
                         uint32_t permissions);
    uc_err (*memory_read)(uc_engine *engine, uint64_t address, void *bytes,
                          uint64_t size);
    uc_err (*memory_write)(uc_engine *engine, uint64_t address,
                           const void *bytes, uint64_t size);
    uc_err (*register_read)(uc_engine *engine, int register_id, void *value);
    uc_err (*register_write)(uc_engine *engine, int register_id,
                             const void *value);
} retk_unicorn_api_t;

struct retk_emulator {
    retk_unicorn_library_t library;
    retk_unicorn_api_t api;
    uc_engine *engine;
    retk_arch_t arch;
    size_t page_size;
    size_t mapped_bytes;
    size_t instructions_executed;
    uint32_t mapping_count;
    uc_hook code_hook;
};

typedef union {
    uc_cb_hookcode_t function;
    void *pointer;
} retk_unicorn_callback_t;

static void *retk_unicorn_symbol(retk_unicorn_library_t library,
                                 const char *name)
{
#if defined(_WIN32)
    union {
        FARPROC function;
        void *pointer;
    } symbol;

    symbol.function = GetProcAddress(library, name);
    return symbol.pointer;
#else
    return dlsym(library, name);
#endif
}

static void retk_unicorn_unload(retk_unicorn_library_t library)
{
#if defined(_WIN32)
    if (library != NULL) {
        (void)FreeLibrary(library);
    }
#else
    if (library != NULL) {
        (void)dlclose(library);
    }
#endif
}

static retk_unicorn_library_t retk_unicorn_load_library(void)
{
    retk_unicorn_library_t library;

#if defined(_WIN32)
    library = LoadLibraryA(RETK_UNICORN_LIBRARY_PATH);
    if (library == NULL) {
        library = LoadLibraryA("unicorn.dll");
    }
#elif defined(__APPLE__)
    library = dlopen(RETK_UNICORN_LIBRARY_PATH, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        library = dlopen("libunicorn.dylib", RTLD_NOW | RTLD_LOCAL);
    }
#else
    library = dlopen(RETK_UNICORN_LIBRARY_PATH, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        library = dlopen("libunicorn.so.2", RTLD_NOW | RTLD_LOCAL);
    }
    if (library == NULL) {
        library = dlopen("libunicorn.so", RTLD_NOW | RTLD_LOCAL);
    }
#endif
    return library;
}

static int retk_unicorn_load_api(retk_emulator_t *emulator)
{
    void *symbol;

#define RETK_UNICORN_LOAD(member, symbol_name) \
    do { \
        symbol = retk_unicorn_symbol(emulator->library, symbol_name); \
        if (symbol == NULL || sizeof(symbol) != sizeof(emulator->api.member)) { \
            return 0; \
        } \
        memcpy(&emulator->api.member, &symbol, sizeof(symbol)); \
    } while (0)

    RETK_UNICORN_LOAD(open, "uc_open");
    RETK_UNICORN_LOAD(close, "uc_close");
    RETK_UNICORN_LOAD(query, "uc_query");
    RETK_UNICORN_LOAD(hook_add, "uc_hook_add");
    RETK_UNICORN_LOAD(emulate, "uc_emu_start");
    RETK_UNICORN_LOAD(memory_map, "uc_mem_map");
    RETK_UNICORN_LOAD(memory_read, "uc_mem_read");
    RETK_UNICORN_LOAD(memory_write, "uc_mem_write");
    RETK_UNICORN_LOAD(register_read, "uc_reg_read");
    RETK_UNICORN_LOAD(register_write, "uc_reg_write");
#undef RETK_UNICORN_LOAD
    return 1;
}

static void retk_emulator_count_instruction(uc_engine *engine,
                                            uint64_t address,
                                            uint32_t size, void *user_data)
{
    retk_emulator_t *emulator = (retk_emulator_t *)user_data;

    (void)engine;
    (void)address;
    (void)size;
    if (emulator->instructions_executed < SIZE_MAX) {
        emulator->instructions_executed++;
    }
}

static retk_status_t retk_emulator_status(uc_err error)
{
    switch (error) {
    case UC_ERR_OK:
        return RETK_OK;
    case UC_ERR_NOMEM:
        return RETK_E_OUT_OF_MEMORY;
    case UC_ERR_ARG:
        return RETK_E_INVALID_ARGUMENT;
    case UC_ERR_ARCH:
    case UC_ERR_MODE:
        return RETK_E_ARCH;
    case UC_ERR_READ_UNMAPPED:
    case UC_ERR_WRITE_UNMAPPED:
    case UC_ERR_FETCH_UNMAPPED:
        return RETK_E_NOT_FOUND;
    case UC_ERR_READ_PROT:
    case UC_ERR_WRITE_PROT:
    case UC_ERR_FETCH_PROT:
        return RETK_E_PERMISSION;
    case UC_ERR_INSN_INVALID:
        return RETK_E_FORMAT;
    default:
        return RETK_E_STATE;
    }
}

static int retk_emulator_name(char destination[16], const char *source)
{
    size_t index;
    size_t length;

    if (source == NULL) {
        return 0;
    }
    length = strlen(source);
    if (length == 0u || length >= 16u) {
        return 0;
    }
    for (index = 0u; index < length; index++) {
        destination[index] = (char)toupper((unsigned char)source[index]);
    }
    destination[length] = '\0';
    return 1;
}

static int retk_emulator_numbered_register(const char *name, char prefix,
                                           unsigned int maximum,
                                           unsigned int *out)
{
    unsigned int value = 0u;
    size_t index = 1u;

    if (name[0] != prefix || name[index] < '0' || name[index] > '9') {
        return 0;
    }
    while (name[index] >= '0' && name[index] <= '9') {
        value = value * 10u + (unsigned int)(name[index] - '0');
        if (value > maximum) {
            return 0;
        }
        index++;
    }
    if (name[index] != '\0') {
        return 0;
    }
    *out = value;
    return 1;
}

static int retk_emulator_register_id(const retk_emulator_t *emulator,
                                     const char *name, int *out)
{
    static const int arm64_general_registers[31] = {
        UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
        UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
        UC_ARM64_REG_X8, UC_ARM64_REG_X9, UC_ARM64_REG_X10, UC_ARM64_REG_X11,
        UC_ARM64_REG_X12, UC_ARM64_REG_X13, UC_ARM64_REG_X14, UC_ARM64_REG_X15,
        UC_ARM64_REG_X16, UC_ARM64_REG_X17, UC_ARM64_REG_X18, UC_ARM64_REG_X19,
        UC_ARM64_REG_X20, UC_ARM64_REG_X21, UC_ARM64_REG_X22, UC_ARM64_REG_X23,
        UC_ARM64_REG_X24, UC_ARM64_REG_X25, UC_ARM64_REG_X26, UC_ARM64_REG_X27,
        UC_ARM64_REG_X28, UC_ARM64_REG_X29, UC_ARM64_REG_X30
    };
    char normalized[16];
    unsigned int number;

    if (emulator == NULL || out == NULL ||
        !retk_emulator_name(normalized, name)) {
        return 0;
    }
    if (emulator->arch == RETK_ARCH_X86) {
        if (strcmp(normalized, "EAX") == 0) *out = UC_X86_REG_EAX;
        else if (strcmp(normalized, "EBX") == 0) *out = UC_X86_REG_EBX;
        else if (strcmp(normalized, "ECX") == 0) *out = UC_X86_REG_ECX;
        else if (strcmp(normalized, "EDX") == 0) *out = UC_X86_REG_EDX;
        else if (strcmp(normalized, "ESI") == 0) *out = UC_X86_REG_ESI;
        else if (strcmp(normalized, "EDI") == 0) *out = UC_X86_REG_EDI;
        else if (strcmp(normalized, "EBP") == 0) *out = UC_X86_REG_EBP;
        else if (strcmp(normalized, "ESP") == 0) *out = UC_X86_REG_ESP;
        else if (strcmp(normalized, "EIP") == 0) *out = UC_X86_REG_EIP;
        else if (strcmp(normalized, "EFLAGS") == 0) *out = UC_X86_REG_EFLAGS;
        else return 0;
        return 1;
    }
    if (emulator->arch == RETK_ARCH_X86_64) {
        if (strcmp(normalized, "RAX") == 0) *out = UC_X86_REG_RAX;
        else if (strcmp(normalized, "RBX") == 0) *out = UC_X86_REG_RBX;
        else if (strcmp(normalized, "RCX") == 0) *out = UC_X86_REG_RCX;
        else if (strcmp(normalized, "RDX") == 0) *out = UC_X86_REG_RDX;
        else if (strcmp(normalized, "RSI") == 0) *out = UC_X86_REG_RSI;
        else if (strcmp(normalized, "RDI") == 0) *out = UC_X86_REG_RDI;
        else if (strcmp(normalized, "RBP") == 0) *out = UC_X86_REG_RBP;
        else if (strcmp(normalized, "RSP") == 0) *out = UC_X86_REG_RSP;
        else if (strcmp(normalized, "RIP") == 0) *out = UC_X86_REG_RIP;
        else if (strcmp(normalized, "RFLAGS") == 0) *out = UC_X86_REG_RFLAGS;
        else if (retk_emulator_numbered_register(normalized, 'R', 15u,
                                                 &number) && number >= 8u) {
            *out = UC_X86_REG_R8 + (int)(number - 8u);
        } else {
            return 0;
        }
        return 1;
    }
    if (emulator->arch == RETK_ARCH_ARM64) {
        if (strcmp(normalized, "SP") == 0) *out = UC_ARM64_REG_SP;
        else if (strcmp(normalized, "PC") == 0) *out = UC_ARM64_REG_PC;
        else if (strcmp(normalized, "NZCV") == 0) *out = UC_ARM64_REG_NZCV;
        else if (retk_emulator_numbered_register(normalized, 'X', 30u,
                                                 &number)) {
            *out = arm64_general_registers[number];
        } else {
            return 0;
        }
        return 1;
    }
    return 0;
}

int retk_emulator_available(void)
{
    retk_emulator_t probe;
    int available;

    memset(&probe, 0, sizeof(probe));
    probe.library = retk_unicorn_load_library();
    available = probe.library != NULL && retk_unicorn_load_api(&probe);
    retk_unicorn_unload(probe.library);
    return available;
}

retk_status_t retk_emulator_create(retk_arch_t arch, retk_emulator_t **out)
{
    retk_emulator_t *emulator;
    uc_arch unicorn_arch;
    uc_mode unicorn_mode;
    uc_err error;
    size_t page_size = 0u;
    retk_unicorn_callback_t callback;

    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (arch == RETK_ARCH_X86) {
        unicorn_arch = UC_ARCH_X86;
        unicorn_mode = UC_MODE_32;
    } else if (arch == RETK_ARCH_X86_64) {
        unicorn_arch = UC_ARCH_X86;
        unicorn_mode = UC_MODE_64;
    } else if (arch == RETK_ARCH_ARM64) {
        unicorn_arch = UC_ARCH_ARM64;
        unicorn_mode = UC_MODE_ARM;
    } else {
        return RETK_E_ARCH;
    }
    emulator = (retk_emulator_t *)calloc(1u, sizeof(*emulator));
    if (emulator == NULL) {
        return RETK_E_OUT_OF_MEMORY;
    }
    emulator->library = retk_unicorn_load_library();
    if (emulator->library == NULL || !retk_unicorn_load_api(emulator)) {
        retk_unicorn_unload(emulator->library);
        free(emulator);
        return RETK_E_UNSUPPORTED;
    }
    error = emulator->api.open(unicorn_arch, unicorn_mode, &emulator->engine);
    if (error != UC_ERR_OK) {
        retk_unicorn_unload(emulator->library);
        free(emulator);
        return retk_emulator_status(error);
    }
    error = emulator->api.query(emulator->engine, UC_QUERY_PAGE_SIZE,
                                &page_size);
    if (error != UC_ERR_OK || page_size == 0u ||
        (page_size & (page_size - 1u)) != 0u) {
        (void)emulator->api.close(emulator->engine);
        retk_unicorn_unload(emulator->library);
        free(emulator);
        return error == UC_ERR_OK ? RETK_E_INTERNAL :
                                    retk_emulator_status(error);
    }
    emulator->arch = arch;
    emulator->page_size = page_size;
    callback.function = retk_emulator_count_instruction;
    error = emulator->api.hook_add(emulator->engine, &emulator->code_hook,
                                   UC_HOOK_CODE, callback.pointer, emulator,
                                   1u, 0u);
    if (error != UC_ERR_OK) {
        (void)emulator->api.close(emulator->engine);
        retk_unicorn_unload(emulator->library);
        free(emulator);
        return retk_emulator_status(error);
    }
    *out = emulator;
    return RETK_OK;
}

void retk_emulator_destroy(retk_emulator_t *emulator)
{
    if (emulator == NULL) {
        return;
    }
    if (emulator->engine != NULL) {
        (void)emulator->api.close(emulator->engine);
    }
    retk_unicorn_unload(emulator->library);
    free(emulator);
}

retk_status_t retk_emulator_map(retk_emulator_t *emulator, uint64_t address,
                                size_t size, uint32_t permissions)
{
    uint64_t end;
    uint64_t map_begin;
    uint64_t map_end;
    uint64_t map_size;
    uint64_t page_mask;
    uint32_t allowed = RETK_EMU_MEM_READ | RETK_EMU_MEM_WRITE |
                       RETK_EMU_MEM_EXEC;
    uc_err error;

    if (emulator == NULL || size == 0u ||
        (permissions & ~allowed) != 0u ||
        address > UINT64_MAX - (uint64_t)size) {
        return RETK_E_INVALID_ARGUMENT;
    }
    if (emulator->mapping_count >= RETK_EMULATOR_MAP_LIMIT) {
        return RETK_E_OUT_OF_MEMORY;
    }
    end = address + (uint64_t)size;
    page_mask = (uint64_t)emulator->page_size - 1u;
    map_begin = address & ~page_mask;
    if (end > UINT64_MAX - page_mask) {
        return RETK_E_INVALID_ARGUMENT;
    }
    map_end = (end + page_mask) & ~page_mask;
    map_size = map_end - map_begin;
    if (map_size > (uint64_t)(RETK_EMULATOR_MEMORY_LIMIT -
                              emulator->mapped_bytes)) {
        return RETK_E_OUT_OF_MEMORY;
    }
    error = emulator->api.memory_map(emulator->engine, map_begin, map_size,
                                     permissions);
    if (error != UC_ERR_OK) {
        return retk_emulator_status(error);
    }
    emulator->mapped_bytes += (size_t)map_size;
    emulator->mapping_count++;
    return RETK_OK;
}

retk_status_t retk_emulator_read(retk_emulator_t *emulator, uint64_t address,
                                 void *buffer, size_t size)
{
    uc_err error;

    if (emulator == NULL || buffer == NULL || size == 0u ||
        address > UINT64_MAX - (uint64_t)size) {
        return RETK_E_INVALID_ARGUMENT;
    }
    error = emulator->api.memory_read(emulator->engine, address, buffer,
                                      (uint64_t)size);
    return retk_emulator_status(error);
}

retk_status_t retk_emulator_write(retk_emulator_t *emulator, uint64_t address,
                                  const void *buffer, size_t size)
{
    uc_err error;

    if (emulator == NULL || buffer == NULL || size == 0u ||
        address > UINT64_MAX - (uint64_t)size) {
        return RETK_E_INVALID_ARGUMENT;
    }
    error = emulator->api.memory_write(emulator->engine, address, buffer,
                                       (uint64_t)size);
    return retk_emulator_status(error);
}

retk_status_t retk_emulator_register_get(retk_emulator_t *emulator,
                                        const char *name, uint64_t *out)
{
    int register_id;
    uc_err error;

    if (out == NULL || !retk_emulator_register_id(emulator, name,
                                                  &register_id)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = 0u;
    error = emulator->api.register_read(emulator->engine, register_id, out);
    return retk_emulator_status(error);
}

retk_status_t retk_emulator_register_set(retk_emulator_t *emulator,
                                        const char *name, uint64_t value)
{
    int register_id;
    uc_err error;

    if (!retk_emulator_register_id(emulator, name, &register_id)) {
        return RETK_E_INVALID_ARGUMENT;
    }
    error = emulator->api.register_write(emulator->engine, register_id,
                                         &value);
    return retk_emulator_status(error);
}

retk_status_t retk_emulator_run(retk_emulator_t *emulator, uint64_t begin,
                                uint64_t until, uint32_t timeout_ms,
                                size_t instruction_limit,
                                retk_emulator_result_t *out)
{
    uc_err error;
    size_t timed_out = 0u;
    retk_status_t status;
    const char *pc_name;

    if (emulator == NULL || out == NULL || instruction_limit == 0u ||
        instruction_limit > RETK_EMULATOR_INSTRUCTION_LIMIT) {
        return RETK_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    emulator->instructions_executed = 0u;
    error = emulator->api.emulate(emulator->engine, begin, until,
                                  (uint64_t)timeout_ms * UINT64_C(1000),
                                  instruction_limit);
    out->engine_error = (int32_t)error;
    out->instructions_executed = emulator->instructions_executed;
    if (emulator->api.query(emulator->engine, UC_QUERY_TIMEOUT,
                            &timed_out) == UC_ERR_OK) {
        out->timed_out = timed_out != 0u;
    }
    pc_name = emulator->arch == RETK_ARCH_X86 ? "EIP" :
              emulator->arch == RETK_ARCH_X86_64 ? "RIP" : "PC";
    (void)retk_emulator_register_get(emulator, pc_name, &out->program_counter);
    status = retk_emulator_status(error);
    if (status == RETK_OK && out->timed_out) {
        return RETK_E_TIMEOUT;
    }
    return status;
}

#else

struct retk_emulator {
    int unavailable;
};

int retk_emulator_available(void)
{
    return 0;
}

retk_status_t retk_emulator_create(retk_arch_t arch, retk_emulator_t **out)
{
    (void)arch;
    if (out == NULL) {
        return RETK_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    return RETK_E_UNSUPPORTED;
}

void retk_emulator_destroy(retk_emulator_t *emulator)
{
    (void)emulator;
}

retk_status_t retk_emulator_map(retk_emulator_t *emulator, uint64_t address,
                                size_t size, uint32_t permissions)
{
    (void)emulator;
    (void)address;
    (void)size;
    (void)permissions;
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_emulator_read(retk_emulator_t *emulator, uint64_t address,
                                 void *buffer, size_t size)
{
    (void)emulator;
    (void)address;
    (void)buffer;
    (void)size;
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_emulator_write(retk_emulator_t *emulator, uint64_t address,
                                  const void *buffer, size_t size)
{
    (void)emulator;
    (void)address;
    (void)buffer;
    (void)size;
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_emulator_register_get(retk_emulator_t *emulator,
                                        const char *name, uint64_t *out)
{
    (void)emulator;
    (void)name;
    (void)out;
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_emulator_register_set(retk_emulator_t *emulator,
                                        const char *name, uint64_t value)
{
    (void)emulator;
    (void)name;
    (void)value;
    return RETK_E_UNSUPPORTED;
}

retk_status_t retk_emulator_run(retk_emulator_t *emulator, uint64_t begin,
                                uint64_t until, uint32_t timeout_ms,
                                size_t instruction_limit,
                                retk_emulator_result_t *out)
{
    (void)emulator;
    (void)begin;
    (void)until;
    (void)timeout_ms;
    (void)instruction_limit;
    (void)out;
    return RETK_E_UNSUPPORTED;
}

#endif
