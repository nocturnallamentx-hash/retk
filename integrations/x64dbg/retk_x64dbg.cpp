#include <pluginsdk/bridgemain.h>
#include <pluginsdk/_plugins.h>

#include <retk/retk.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <memory>
#include <new>
#include <sstream>
#include <string>
#include <vector>

namespace {

constexpr char plugin_name[] = "RETK";
constexpr char command_name[] = "retkdisasm";
constexpr std::size_t max_selection_bytes = 4096u;
constexpr std::size_t max_instruction_count = 4096u;

int plugin_handle = 0;
bool command_registered = false;
retk_context_t* g_retk_context = nullptr;

struct instruction_deleter {
    void operator()(retk_insn_t* instructions) const
    {
        retk_disasm_free(instructions, 0u);
    }
};

struct text_deleter {
    void operator()(retk_disasm_text_t* texts) const
    {
        retk_disasm_format_free(texts);
    }
};

void log_error(const char* message, retk_status_t status)
{
    _plugin_logprintf("[RETK] %s (status %d)\n", message,
                      static_cast<int>(status));
}

bool retk_disasm_command(int argc, char** argv)
{
    SELECTIONDATA selection{};
    std::vector<std::uint8_t> bytes;
    retk_insn_t* raw_instructions = nullptr;
    retk_disasm_text_t* raw_texts = nullptr;
    std::unique_ptr<retk_insn_t, instruction_deleter> instructions;
    std::unique_ptr<retk_disasm_text_t, text_deleter> texts;
    std::size_t instruction_count = 0u;
    std::size_t byte_count;
    std::uint64_t span_minus_one;
    retk_arch_t arch;
    retk_status_t status;

    (void)argv;
    if (argc != 1) {
        _plugin_logprintf("[RETK] Usage: %s\n", command_name);
        return false;
    }
    if (!DbgIsDebugging()) {
        _plugin_logputs("[RETK] Start a debug session first.\n");
        return false;
    }
    if (DbgIsRunning()) {
        _plugin_logputs("[RETK] Pause the target before disassembling its memory.\n");
        return false;
    }
    if (!GuiSelectionGet(GUI_DISASSEMBLY, &selection) ||
        selection.end < selection.start) {
        _plugin_logputs("[RETK] Select a range in the disassembly view.\n");
        return false;
    }

    span_minus_one = static_cast<std::uint64_t>(selection.end) -
                     static_cast<std::uint64_t>(selection.start);
    byte_count = span_minus_one >= max_selection_bytes
                     ? max_selection_bytes
                     : static_cast<std::size_t>(span_minus_one + 1u);
    try {
        bytes.resize(byte_count);
    } catch (const std::bad_alloc&) {
        _plugin_logputs("[RETK] Could not allocate the selection buffer.\n");
        return false;
    }
    if (!DbgMemRead(selection.start, bytes.data(),
                    static_cast<duint>(byte_count))) {
        _plugin_logputs("[RETK] Could not read the selected process memory.\n");
        return false;
    }

    arch = sizeof(duint) == 8u ? RETK_ARCH_X86_64 : RETK_ARCH_X86;
    status = retk_disasm_bytes(g_retk_context, arch, bytes.data(), byte_count,
                               static_cast<std::uint64_t>(selection.start),
                               max_instruction_count, &raw_instructions,
                               &instruction_count);
    if (status != RETK_OK) {
        log_error("Disassembly failed", status);
        return false;
    }
    instructions.reset(raw_instructions);

    status = retk_disasm_format_arch(g_retk_context, arch, instructions.get(),
                                     instruction_count, &raw_texts);
    if (status != RETK_OK) {
        log_error("Formatting failed", status);
        return false;
    }
    texts.reset(raw_texts);

    for (std::size_t index = 0u; index < instruction_count; ++index) {
        const retk_insn_t& instruction = instructions.get()[index];
        const retk_disasm_text_t& text = texts.get()[index];
        std::ostringstream line;

        line << "[RETK] " << std::uppercase << std::hex << std::setfill('0')
             << std::setw(static_cast<int>(sizeof(duint) * 2u))
             << instruction.address << "  ";
        for (std::uint32_t byte_index = 0u; byte_index < instruction.size;
             ++byte_index) {
            line << std::setw(2)
                 << static_cast<unsigned>(instruction.raw[byte_index]) << ' ';
        }
        line << "  " << text.mnemonic;
        if (text.operand_text[0] != '\0') {
            line << ' ' << text.operand_text;
        }
        line << '\n';
        _plugin_logprintf("%s", line.str().c_str());
    }

    _plugin_logprintf("[RETK] Decoded %zu instruction(s) from %zu byte(s).\n",
                      instruction_count, byte_count);
    return true;
}

}

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* init_struct)
{
    retk_status_t status;

    if (init_struct == nullptr) {
        return false;
    }
    init_struct->pluginVersion = 1;
    init_struct->sdkVersion = PLUG_SDKVERSION;
    std::memcpy(init_struct->pluginName, plugin_name, sizeof(plugin_name));
    plugin_handle = init_struct->pluginHandle;

    status = retk_initialize(nullptr, &g_retk_context);
    if (status != RETK_OK) {
        log_error("RETK initialization failed", status);
        return false;
    }
    if (!retk_disasm_available()) {
        _plugin_logputs("[RETK] No disassembly backend is available.\n");
        retk_shutdown(g_retk_context);
        g_retk_context = nullptr;
        return false;
    }
    command_registered = _plugin_registercommand(
        plugin_handle, command_name, retk_disasm_command, true);
    if (!command_registered) {
        _plugin_logputs("[RETK] Could not register retkdisasm.\n");
        retk_shutdown(g_retk_context);
        g_retk_context = nullptr;
        return false;
    }
    _plugin_logputs("[RETK] Loaded. Use retkdisasm on a paused target.\n");
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    if (command_registered) {
        _plugin_unregistercommand(plugin_handle, command_name);
        command_registered = false;
    }
    if (g_retk_context != nullptr) {
        retk_shutdown(g_retk_context);
        g_retk_context = nullptr;
    }
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT*)
{
}
