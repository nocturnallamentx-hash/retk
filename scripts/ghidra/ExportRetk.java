import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeIterator;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.Iterator;

public class ExportRetk extends GhidraScript {
    private static final long MAX_REPORT_BYTES = 64L * 1024L * 1024L;
    private static final int MAX_BODY_RANGES = 4096;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args == null || args.length != 5) {
            throw new IllegalArgumentException(
                "usage: ExportRetk.java <output> <binary> <max-functions> <max-pseudocode-chars> <timeout-seconds>");
        }

        Path output = Paths.get(args[0]).toAbsolutePath();
        Path binary = Paths.get(args[1]).toAbsolutePath();
        int maxFunctions = boundedInt(args[2], 1, 1000000, "max-functions");
        int maxPseudocodeChars = boundedInt(args[3], 1, 1048576, "max-pseudocode-chars");
        int timeoutSeconds = boundedInt(args[4], 1, 300, "timeout-seconds");
        String sha256 = sha256(binary);
        String importedSha256 = currentProgram.getExecutableSHA256();
        if (importedSha256 != null && !importedSha256.equalsIgnoreCase(sha256)) {
            throw new IOException("SHA-256 of the imported program does not match the supplied binary path");
        }
        long binarySize = Files.size(binary);
        Path temporary = output.resolveSibling(output.getFileName().toString() + ".part");
        DecompInterface decompiler = new DecompInterface();
        long used = 0L;
        int exported = 0;
        boolean truncated = false;

        Files.createDirectories(output.getParent());
        Files.deleteIfExists(temporary);
        decompiler.setOptions(new DecompileOptions());
        if (!decompiler.openProgram(currentProgram)) {
            String message = decompiler.getLastMessage();
            decompiler.dispose();
            throw new IOException("Ghidra decompiler could not open the imported program: " + message);
        }

        try {
            try (BufferedWriter writer = Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
                String header = "{\"schema_version\":\"retk.ghidra.export.v1\",\"tool\":{\"name\":\"Ghidra\",\"version\":" +
                    quote(getGhidraVersion()) + "},\"binary\":{\"name\":" + quote(currentProgram.getName()) +
                    ",\"sha256\":" + quote(sha256) + ",\"size_bytes\":" + binarySize + ",\"format\":" +
                    quote(nullToEmpty(currentProgram.getExecutableFormat())) + ",\"language\":" +
                    quote(currentProgram.getLanguageID().getIdAsString()) + ",\"image_base\":" +
                    quote(currentProgram.getImageBase().toString()) + "},\"functions\":[";
                used = write(writer, header, used);

                Iterator<Function> functions = currentProgram.getFunctionManager().getFunctions(true);
                while (functions.hasNext() && exported < maxFunctions) {
                    monitor.checkCancelled();
                    Function function = functions.next();
                    DecompileResults result = decompiler.decompileFunction(function, timeoutSeconds, monitor);
                    String status;
                    String error = null;
                    String pseudocode = null;
                    boolean pseudocodeTruncated = false;

                    if (result == null) {
                        status = "failed";
                        error = "decompiler returned no result";
                    } else if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                        status = result.isTimedOut() ? "timeout" : result.isCancelled() ? "cancelled" : "failed";
                        error = result.getErrorMessage();
                    } else {
                        status = "complete";
                        pseudocode = result.getDecompiledFunction().getC();
                        if (pseudocode == null) {
                            pseudocode = "";
                        }
                        if (pseudocode.length() > maxPseudocodeChars) {
                            pseudocode = truncate(pseudocode, maxPseudocodeChars);
                            pseudocodeTruncated = true;
                        }
                    }

                    String record = functionJson(function, status, error, pseudocode, pseudocodeTruncated);
                    String separator = exported == 0 ? "" : ",";
                    long recordBytes = utf8Length(separator) + utf8Length(record);
                    if (used + recordBytes + 2048L > MAX_REPORT_BYTES) {
                        truncated = true;
                        break;
                    }
                    used = write(writer, separator, used);
                    used = write(writer, record, used);
                    ++exported;
                }

                if (functions.hasNext()) {
                    truncated = true;
                }
                String trailer = "],\"analysis\":{\"functions_exported\":" + exported +
                    ",\"function_limit\":" + maxFunctions +
                    ",\"pseudocode_char_limit\":" + maxPseudocodeChars +
                    ",\"decompile_timeout_seconds\":" + timeoutSeconds +
                    ",\"complete\":" + (!truncated) +
                    ",\"truncated\":" + truncated + "}}\n";
                used = write(writer, trailer, used);
            }
            try {
                Files.move(temporary, output, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException error) {
                Files.move(temporary, output, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (Exception error) {
            Files.deleteIfExists(temporary);
            throw error;
        } finally {
            decompiler.dispose();
        }
    }

    private static int boundedInt(String text, int minimum, int maximum, String name) {
        int value;
        try {
            value = Integer.parseInt(text);
        } catch (NumberFormatException error) {
            throw new IllegalArgumentException(name + " must be an integer", error);
        }
        if (value < minimum || value > maximum) {
            throw new IllegalArgumentException(name + " must be between " + minimum + " and " + maximum);
        }
        return value;
    }

    private static String sha256(Path path) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        try (java.io.InputStream input = Files.newInputStream(path)) {
            int count;
            while ((count = input.read(buffer)) != -1) {
                digest.update(buffer, 0, count);
            }
        }
        StringBuilder value = new StringBuilder(64);
        for (byte part : digest.digest()) {
            int unsigned = part & 0xff;
            value.append(Character.forDigit(unsigned >>> 4, 16));
            value.append(Character.forDigit(unsigned & 0x0f, 16));
        }
        return value.toString();
    }

    private static String functionJson(Function function, String status, String error,
                                       String pseudocode, boolean pseudocodeTruncated) {
        Address entry = function.getEntryPoint();
        AddressSetView body = function.getBody();
        StringBuilder json = new StringBuilder(1024);
        json.append("{\"name\":").append(quote(function.getName()));
        json.append(",\"signature\":").append(quote(function.getPrototypeString(false, true)));
        json.append(",\"entry_address\":").append(quote(entry.toString()));
        json.append(",\"entry_offset\":").append(quote("0x" + Long.toUnsignedString(entry.getOffset(), 16)));
        json.append(",\"address_space\":").append(quote(entry.getAddressSpace().getName()));
        json.append(",\"body_ranges\":[");
        AddressRangeIterator ranges = body.getAddressRanges(true);
        int count = 0;
        while (ranges.hasNext() && count < MAX_BODY_RANGES) {
            AddressRange range = ranges.next();
            if (count != 0) {
                json.append(',');
            }
            json.append("{\"start\":").append(addressJson(range.getMinAddress()));
            json.append(",\"end_inclusive\":").append(addressJson(range.getMaxAddress())).append('}');
            ++count;
        }
        json.append("],\"body_ranges_truncated\":").append(ranges.hasNext());
        json.append(",\"decompile_status\":").append(quote(status));
        json.append(",\"decompile_error\":").append(error == null ? "null" : quote(error));
        json.append(",\"pseudocode\":").append(pseudocode == null ? "null" : quote(pseudocode));
        json.append(",\"pseudocode_truncated\":").append(pseudocodeTruncated).append('}');
        return json.toString();
    }

    private static String addressJson(Address address) {
        return "{\"display\":" + quote(address.toString()) +
            ",\"offset\":" + quote("0x" + Long.toUnsignedString(address.getOffset(), 16)) +
            ",\"space\":" + quote(address.getAddressSpace().getName()) + "}";
    }

    private static String truncate(String text, int limit) {
        int end = limit;
        if (end > 0 && end < text.length() && Character.isHighSurrogate(text.charAt(end - 1))) {
            --end;
        }
        return text.substring(0, end);
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    private static String quote(String text) {
        StringBuilder value = new StringBuilder(text.length() + 2);
        value.append('"');
        for (int index = 0; index < text.length(); ++index) {
            char character = text.charAt(index);
            if (character == '"') {
                value.append("\\\"");
            } else if (character == '\\') {
                value.append("\\\\");
            } else if (character == '\b') {
                value.append("\\b");
            } else if (character == '\f') {
                value.append("\\f");
            } else if (character == '\n') {
                value.append("\\n");
            } else if (character == '\r') {
                value.append("\\r");
            } else if (character == '\t') {
                value.append("\\t");
            } else if (character < 0x20 || Character.isSurrogate(character)) {
                value.append("\\u");
                value.append(Character.forDigit((character >>> 12) & 0xf, 16));
                value.append(Character.forDigit((character >>> 8) & 0xf, 16));
                value.append(Character.forDigit((character >>> 4) & 0xf, 16));
                value.append(Character.forDigit(character & 0xf, 16));
            } else {
                value.append(character);
            }
        }
        value.append('"');
        return value.toString();
    }

    private static long utf8Length(String value) {
        return value.getBytes(StandardCharsets.UTF_8).length;
    }

    private static long write(BufferedWriter writer, String value, long used) throws IOException {
        long next = used + utf8Length(value);
        if (next > MAX_REPORT_BYTES) {
            throw new IOException("Ghidra export exceeded the 64 MiB report limit");
        }
        writer.write(value);
        return next;
    }
}
