package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shared static utility methods used by all service classes.
 * Methods are thread-safe. {@code parseAddress} maintains per-thread error state via a
 * {@link ThreadLocal}; see {@link #getLastParseError()}.
 */
public final class ServiceUtils {

    private ServiceUtils() {} // Prevent instantiation

    /**
     * Resolve a case-insensitive public {@link RefType} field name or emitted
     * {@link RefType#getName()} value.
     *
     * <p>Both forms matter for round-tripping: for example, Ghidra exposes the
     * field {@code EXTERNAL_REF}, while that constant's display name is
     * {@code EXTERNAL}.
     */
    public static RefType resolveRefType(String name) {
        if (name == null || name.trim().isEmpty()) {
            return null;
        }
        String wanted = name.trim().toUpperCase(Locale.ROOT);
        for (java.lang.reflect.Field field : RefType.class.getFields()) {
            if (!java.lang.reflect.Modifier.isStatic(field.getModifiers())
                    || !RefType.class.isAssignableFrom(field.getType())) {
                continue;
            }
            try {
                RefType candidate = (RefType) field.get(null);
                if (field.getName().equalsIgnoreCase(wanted)
                        || candidate.getName().equalsIgnoreCase(wanted)) {
                    return candidate;
                }
            }
            catch (IllegalAccessException error) {
                // Public fields are expected to be accessible; keep searching
                // so one unexpected field cannot hide the remaining types.
            }
        }
        return null;
    }

    public static boolean isUndefinedToUndefined(String oldType, String newType) {
        return oldType != null && newType != null
                && oldType.startsWith("undefined") && newType.startsWith("undefined");
    }

    // ========================================================================
    // JSON Encoding/Decoding
    // ========================================================================

    /**
     * Unescape JSON string escape sequences: \n -> newline, \" -> quote, \\ -> backslash, etc.
     */
    public static String unescapeJsonString(String s) {
        if (s == null || s.isEmpty()) return s;
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(i + 1);
                switch (next) {
                    case 'n':  sb.append('\n'); i++; break;
                    case 'r':  sb.append('\r'); i++; break;
                    case 't':  sb.append('\t'); i++; break;
                    case '"':  sb.append('"');  i++; break;
                    case '\\': sb.append('\\'); i++; break;
                    case '/':  sb.append('/');  i++; break;
                    case 'u':
                        if (i + 5 < s.length()) {
                            try {
                                int cp = Integer.parseInt(s.substring(i + 2, i + 6), 16);
                                sb.append((char) cp);
                                i += 5;
                            } catch (NumberFormatException e) {
                                sb.append(c);
                            }
                        } else {
                            sb.append(c);
                        }
                        break;
                    default:
                        sb.append(c);
                        break;
                }
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * Extract a JSON string value by key using regex.
     */
    public static String extractJsonString(String json, String key) {
        String pattern = "\"" + key + "\"\\s*:\\s*\"([^\"]*)\"";
        Pattern p = Pattern.compile(pattern);
        Matcher m = p.matcher(json);
        if (m.find()) {
            return m.group(1).replace("\\\"", "\"").replace("\\n", "\n");
        }
        // Check for null value
        pattern = "\"" + key + "\"\\s*:\\s*null";
        if (json.matches(".*" + pattern + ".*")) {
            return null;
        }
        return null;
    }

    /**
     * Extract a JSON array as a string by key using bracket matching.
     */
    public static String extractJsonArray(String json, String key) {
        int startIdx = json.indexOf("\"" + key + "\"");
        if (startIdx < 0) return null;

        int arrayStart = json.indexOf('[', startIdx);
        if (arrayStart < 0) return null;

        int depth = 1;
        int arrayEnd = arrayStart + 1;
        while (arrayEnd < json.length() && depth > 0) {
            char c = json.charAt(arrayEnd);
            if (c == '[') depth++;
            else if (c == ']') depth--;
            arrayEnd++;
        }

        return json.substring(arrayStart, arrayEnd);
    }

    // ========================================================================
    // Numeric/Boolean Parsing
    // ========================================================================

    /**
     * Parse an integer from a string, returning defaultValue if null or invalid.
     */
    public static int parseIntOrDefault(String val, int defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Integer.parseInt(val);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Parse a double from a string, returning defaultValue if null or invalid.
     */
    public static double parseDoubleOrDefault(String val, double defaultValue) {
        if (val == null) return defaultValue;
        try {
            return Double.parseDouble(val);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    /**
     * Parse a boolean from an Object (Boolean, String, or null), returning defaultValue if unrecognized.
     */
    public static boolean parseBoolOrDefault(Object obj, boolean defaultValue) {
        if (obj == null) return defaultValue;
        if (obj instanceof Boolean) return (Boolean) obj;
        if (obj instanceof String) return Boolean.parseBoolean((String) obj);
        return defaultValue;
    }

    // ========================================================================
    // Collection Utilities
    // ========================================================================

    /**
     * Convert a list of strings into a newline-delimited string, applying offset and limit.
     */
    public static String paginateList(List<String> items, int offset, int limit) {
        int start = Math.max(0, offset);
        int end = Math.min(items.size(), offset + limit);

        if (start >= items.size()) {
            return "";
        }
        List<String> sub = items.subList(start, end);
        return String.join("\n", sub);
    }

    /**
     * Safely downcast a List&lt;Object&gt; to List&lt;Map&lt;String,String&gt;&gt;.
     */
    public static List<Map<String, String>> convertToMapList(Object obj) {
        if (obj == null) {
            return null;
        }

        if (obj instanceof List<?>) {
            return JsonHelper.toMapStringList(obj);
        }

        if (obj instanceof String json) {
            String trimmed = json.trim();
            if (trimmed.isEmpty()) {
                return null;
            }

            Object parsed = JsonHelper.parseJson(trimmed);
            List<Map<String, String>> parsedList = JsonHelper.toMapStringList(parsed);
            if (parsedList != null) {
                return parsedList;
            }

            // Some providers stringify arrays directly; parseJson() only handles objects.
            if (trimmed.startsWith("[")) {
                try {
                    parsedList = JsonHelper.toMapStringList(
                        com.google.gson.JsonParser.parseString(trimmed));
                } catch (Exception ignored) {
                    // Fall through and return null below.
                }
            }

            return parsedList;
        }

        // A non-null value that is neither a list nor a JSON string is a shape error. Returning
        // null made it indistinguishable from "parameter absent", so passing an object where an
        // array belongs reported success having written nothing.
        throw new IllegalArgumentException(
            "expected a JSON array of objects, got " + obj.getClass().getSimpleName());
    }

    // ========================================================================
    // String Utilities
    // ========================================================================

    /**
     * Escape non-ASCII characters to \\xHH hex notation.
     */
    public static String escapeNonAscii(String input) {
        if (input == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c >= 32 && c < 127) {
                sb.append(c);
            } else {
                sb.append("\\x");
                sb.append(Integer.toHexString(c & 0xFF));
            }
        }
        return sb.toString();
    }

    /**
     * Escape special characters in a string for display.
     */
    public static String escapeString(String input) {
        if (input == null) return "";

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c >= 32 && c < 127) {
                sb.append(c);
            } else if (c == '\n') {
                sb.append("\\n");
            } else if (c == '\r') {
                sb.append("\\r");
            } else if (c == '\t') {
                sb.append("\\t");
            } else {
                sb.append(String.format("\\x%02x", (int) c & 0xFF));
            }
        }
        return sb.toString();
    }

    /**
     * Check if a string meets quality criteria: 4+ chars, 80%+ printable ASCII.
     */
    public static boolean isQualityString(String str) {
        if (str == null || str.length() < 4) {
            return false;
        }

        int printableCount = 0;
        for (int i = 0; i < str.length(); i++) {
            char c = str.charAt(i);
            if ((c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t') {
                printableCount++;
            }
        }

        double printableRatio = (double) printableCount / str.length();
        return printableRatio >= 0.80;
    }

    // ========================================================================
    // Function Utilities
    // ========================================================================

    // ========================================================================
    // Number Conversion
    // ========================================================================

    /**
     * Convert a number to different representations (decimal, hex, binary, octal).
     * Supports hex (0x), binary (0b), octal (0), and decimal input formats.
     *
     * @param text The number string to convert
     * @param size The byte size for masking (1, 2, 4, or 8)
     * @return Formatted string with all representations, or an error message
     */
    public static String convertNumber(String text, int size) {
        if (text == null || text.isEmpty()) {
            return "Error: No number provided";
        }

        try {
            long value;
            String inputType;

            // Determine input format and parse
            if (text.startsWith("0x") || text.startsWith("0X")) {
                value = Long.parseUnsignedLong(text.substring(2), 16);
                inputType = "hexadecimal";
            } else if (text.startsWith("0b") || text.startsWith("0B")) {
                value = Long.parseUnsignedLong(text.substring(2), 2);
                inputType = "binary";
            } else if (text.startsWith("0") && text.length() > 1 && text.matches("0[0-7]+")) {
                value = Long.parseUnsignedLong(text, 8);
                inputType = "octal";
            } else {
                value = Long.parseUnsignedLong(text);
                inputType = "decimal";
            }

            StringBuilder result = new StringBuilder();
            result.append("Input: ").append(text).append(" (").append(inputType).append(")\n");
            result.append("Size: ").append(size).append(" bytes\n\n");

            // Handle different sizes with proper masking
            long mask = (size == 8) ? -1L : (1L << (size * 8)) - 1L;
            long maskedValue = value & mask;

            result.append("Decimal (unsigned): ").append(Long.toUnsignedString(maskedValue)).append("\n");

            // Signed representation for appropriate sizes
            if (size <= 8) {
                long signedValue = maskedValue;
                if (size < 8) {
                    // Sign extend for smaller sizes
                    long signBit = 1L << (size * 8 - 1);
                    if ((maskedValue & signBit) != 0) {
                        signedValue = maskedValue | (~mask);
                    }
                }
                result.append("Decimal (signed): ").append(signedValue).append("\n");
            }

            result.append("Hexadecimal: 0x").append(Long.toHexString(maskedValue).toUpperCase()).append("\n");
            result.append("Binary: 0b").append(Long.toBinaryString(maskedValue)).append("\n");
            result.append("Octal: 0").append(Long.toOctalString(maskedValue)).append("\n");

            // Add size-specific hex representation
            String hexFormat = String.format("%%0%dX", size * 2);
            result.append("Hex (").append(size).append(" bytes): 0x").append(String.format(hexFormat, maskedValue)).append("\n");

            return result.toString();

        } catch (NumberFormatException e) {
            return "Error: Invalid number format: " + text;
        } catch (Exception e) {
            return "Error converting number: " + e.getMessage();
        }
    }

    /**
     * Check if a function name is auto-generated (not user-assigned).
     * Covers FUN_, Ordinal_, and thunk variants of both.
     */
    public static boolean isAutoGeneratedName(String name) {
        return name.startsWith("FUN_") || name.startsWith("Ordinal_") ||
               name.startsWith("thunk_FUN_") || name.startsWith("thunk_Ordinal_");
    }

    /**
     * Get a function at the given address, falling back to the function containing the address.
     */
    public static Function getFunctionForAddress(Program program, Address addr) {
        if (addr == null) return null;
        Function func = program.getFunctionManager().getFunctionAt(addr);
        if (func == null) {
            func = program.getFunctionManager().getFunctionContaining(addr);
        }
        return func;
    }

    /**
     * Resolve a function by either address or name.
     * Resolution order:
     * 1. Try parsing as an address → getFunctionAt → getFunctionContaining
     * 2. If address resolution fails, try exact name match via SymbolTable
     * Returns null if no function is found.
     */
    public static Function resolveFunction(Program program, String functionRef) {
        if (functionRef == null || functionRef.trim().isEmpty()) return null;
        functionRef = functionRef.trim();

        // Try as address first (parseAddress never throws)
        Address addr = parseAddress(program, functionRef);
        if (addr != null) {
            Function func = getFunctionForAddress(program, addr);
            if (func != null) return func;
        }
        // Clear lastParseError before the name-lookup path so a failed address parse
        // doesn't leave a misleading error on the thread-local if name lookup also fails.
        lastParseError.remove();

        return resolveFunctionByName(program, functionRef);
    }

    static Function resolveFunctionByName(Program program, String name) {
        if (name == null || name.isBlank()) return null;

        // Try as exact function name via symbol table
        FunctionManager funcManager = program.getFunctionManager();
        SymbolTable symbolTable = program.getSymbolTable();
        SymbolIterator symbols = symbolTable.getSymbols(name.strip());
        while (symbols.hasNext()) {
            Symbol symbol = symbols.next();
            if (symbol.getSymbolType() == SymbolType.FUNCTION) {
                Function func = funcManager.getFunctionAt(symbol.getAddress());
                if (func != null) return func;
            }
        }

        return null;
    }

    // ========================================================================
    // Decompiler
    // ========================================================================

    /**
     * Create a {@link DecompInterface} configured to match the Ghidra GUI /
     * analysis decompiler. Applies the program's saved {@link DecompileOptions}
     * via {@link DecompileOptions#grabFromProgram(Program)} — most importantly
     * the "Respect Read-Only Flags" option — so that PIC/GOT- and
     * relocation-indirected accesses fold to their named globals instead of
     * rendering as opaque {@code DAT_} constants.
     *
     * <p>A bare {@code new DecompInterface()} leaves "Respect Read-Only Flags"
     * at the C++ decompiler-core default (OFF), which makes a read-only GOT slot
     * stay an opaque {@code DAT_} rather than being propagated and folded to the
     * symbol it points at. {@code grabFromProgram} restores the GUI-faithful
     * behavior while still respecting any per-program override.
     *
     * <p>{@code setOptions} is applied <em>before</em> {@code openProgram}, per
     * Ghidra's decompiler contract. The returned interface is already opened on
     * {@code program}; the caller owns its lifecycle and must call
     * {@link DecompInterface#dispose()} when finished.
     */
    public static DecompInterface createConfiguredDecompiler(Program program) {
        DecompInterface decomp = new DecompInterface();
        try {
            DecompileOptions opts = new DecompileOptions();
            opts.grabFromProgram(program);
            decomp.setOptions(opts);
            decomp.setSimplificationStyle("decompile");
            if (!decomp.openProgram(program)) {
                throw new IllegalStateException(decomp.getLastMessage());
            }
            return decomp;
        } catch (RuntimeException | Error error) {
            decomp.dispose();
            throw error;
        }
    }

    // ========================================================================
    // Program Resolution
    // ========================================================================

    /**
     * Type-safe result from program resolution.
     * Replaces the Object[] {Program, String} pattern used across all services.
     */
    public record ProgramOrError(Program program, Response error) {
        public boolean hasError() { return program == null; }
    }

    /**
     * Resolve the target program by name, or the current program if name is null/empty.
     * Returns a ProgramOrError with either a valid Program or a Response.Err.
     */
    public static ProgramOrError getProgramOrError(ProgramProvider provider, String programName) {
        Program program = null;
        if (programName != null && !programName.isEmpty()) {
            program = provider.getProgram(programName);
        } else {
            program = provider.getCurrentProgram();
        }
        if (program == null) {
            String available = "";
            Program[] all = provider.getAllOpenPrograms();
            if (all != null && all.length > 0) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < all.length; i++) {
                    if (i > 0) sb.append(", ");
                    Program candidate = all[i];
                    sb.append(candidate.getDomainFile() == null
                        ? candidate.getName() : candidate.getDomainFile().getPathname());
                }
                available = " Available programs: " + sb;
            }
            String msg = programName != null && !programName.isEmpty()
                    ? "Program missing or ambiguous: " + programName + available
                    : "No program loaded." + available;
            return new ProgramOrError(null, Response.err(msg));
        }
        return new ProgramOrError(program, null);
    }

    // ========================================================================
    // Address Resolution
    // ========================================================================

    /** Holds the error message from the most recent failed parseAddress call on this thread. */
    private static final ThreadLocal<String> lastParseError = new ThreadLocal<>();

    /**
     * Get the error message from the most recent failed parseAddress() call on the current thread.
     * Returns null if the last call succeeded or if parseAddress has not been called.
     * Must be checked immediately after a null return from parseAddress, before any other call.
     */
    public static String getLastParseError() {
        return lastParseError.get();
    }

    /**
     * Parse an address string using the program's AddressFactory.
     * Accepts both plain hex (e.g., "0x1000") and segment:offset (e.g., "mem:1000", "code:ff00",
     * "EXTERNAL:00000012").
     *
     * Returns null on failure and sets the thread-local error message (read via getLastParseError()).
     *
     * THREADING: Must be called on the HTTP worker thread, BEFORE entering any
     * threadingStrategy.executeRead/executeWrite lambda. SwingThreadingStrategy transfers
     * execution to the EDT inside execute*; a ThreadLocal set there is invisible to the caller.
     */
    public static Address parseAddress(Program program, String addressStr) {
        lastParseError.remove();
        if (addressStr == null || addressStr.isBlank()) {
            lastParseError.set("Address parameter is required.");
            return null;
        }
        addressStr = addressStr.strip();

        // Detect if this is a segment:offset form for better error messages
        boolean hasColon = addressStr.contains(":");

        // Build a resolution candidate. AddressFactory rejects a "0x" prefix on the
        // OFFSET, so strip it from the part after the last colon. The SPACE NAME is
        // left untouched — overlay space names (e.g. "cli.Initial") are case-sensitive
        // and Ghidra accepts both ':' and '::' separators.
        String candidate = addressStr;
        if (hasColon) {
            int lastColon = addressStr.lastIndexOf(':');
            String prefix = addressStr.substring(0, lastColon + 1); // includes ':' or trailing of '::'
            String offset = addressStr.substring(lastColon + 1);
            if (offset.startsWith("0x") || offset.startsWith("0X")) {
                offset = offset.substring(2);
            }
            candidate = prefix + offset;
        }

        // 1) Exact-case attempt (handles overlays and correctly-cased physical spaces).
        try {
            Address addr = program.getAddressFactory().getAddress(candidate);
            if (addr != null) return addr;
        } catch (Exception ignored) {}

        // 2) Case-insensitive space-name fallback. Preserves the forgiving behavior for
        //    physical input like "MEM:0x1000" without blindly lowercasing (which would
        //    break case-sensitive overlay names).
        if (hasColon) {
            int firstColon = candidate.indexOf(':');
            String spaceName = candidate.substring(0, firstColon);
            String offset = candidate.substring(candidate.lastIndexOf(':') + 1);
            AddressSpace match = findSpaceIgnoreCase(program, spaceName);
            if (match != null && !match.getName().equals(spaceName)) {
                try {
                    Address addr = program.getAddressFactory().getAddress(match.getName() + ":" + offset);
                    if (addr != null) return addr;
                } catch (Exception ignored) {}
            }
        }

        // Build a rich error message listing available spaces (including overlays)
        String available = buildAvailableSpacesHint(program);
        if (hasColon) {
            String spaceName = candidate.substring(0, candidate.indexOf(':'));
            String offsetPart = candidate.substring(candidate.lastIndexOf(':') + 1);
            if (isKnownSpace(program, spaceName)) {
                lastParseError.set("Could not resolve offset '" + offsetPart
                    + "' in address space '" + spaceName + "'. Check that it is valid hex "
                    + "within that space's range. Available spaces: " + available + ".");
            } else {
                lastParseError.set("Unknown address space '" + spaceName + "' in '" + addressStr
                    + "'. Available spaces: " + available + ".");
            }
        } else {
            lastParseError.set("Address '" + addressStr
                + "' could not be resolved in the default address space. "
                + "Available spaces: " + available
                + ". Try <space>:<hex> (e.g., " + buildSpaceSuggestion(program, addressStr) + ").");
        }
        return null;
    }

    // ========================================================================
    // Overlay ambiguity guard for mutating endpoints
    // ========================================================================

    /**
     * Every mapped address that shares {@code offset}, one per memory block whose
     * address space can express it.
     *
     * <p>On a program carrying an overlay block, one offset denotes two different
     * occupants — for example RAM holding a resident loader and an overlay holding
     * the code that displaced it at runtime. Each is a distinct {@link Address} with
     * a distinct {@link AddressSpace}.
     */
    public static List<Address> mappedCandidatesAtOffset(Program program, long offset) {
        Set<Address> candidates = new LinkedHashSet<>();
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            Address start = block.getStart();
            Address end = block.getEnd();
            if (Long.compareUnsigned(offset, start.getOffset()) < 0
                    || Long.compareUnsigned(offset, end.getOffset()) > 0) {
                continue;
            }
            try {
                Address candidate = start.getAddressSpace().getAddress(offset);
                if (block.contains(candidate)) {
                    candidates.add(candidate);
                }
            }
            catch (RuntimeException ignored) {
                // The offset is outside this address space.
            }
        }
        return new ArrayList<>(candidates);
    }

    /**
     * The single ambiguity guard for MUTATING address-taking endpoints.
     *
     * <p>Returns the standard refusal message when {@code addressText} carries no
     * {@code <space>:} qualifier and its offset is mapped in more than one of the
     * program's address spaces; returns {@code null} otherwise.
     *
     * <p>A mutation is applied to exactly one occupant of an overlapped offset. Left
     * unguarded, {@link #parseAddress} silently picks the default physical space, so a
     * caller who meant the overlay corrupts the physical occupant's analysis with no
     * signal at all. Refusing forces the caller to say which one they meant.
     *
     * <p><b>Read-only endpoints must not call this.</b> For reads, a bare hex address
     * deliberately resolves to the physical space (see the references-into-range
     * design note); that convention stays.
     *
     * @param resolved the already-parsed address, or {@code null} when the text did
     *     not parse at all — a non-address is never ambiguous, so the caller's own
     *     parse-failure handling stays in charge.
     */
    public static String ambiguousUnqualifiedAddressError(
            Program program, String addressText, Address resolved) {
        if (program == null || addressText == null || resolved == null) {
            return null;
        }
        if (addressText.contains(":")) {
            return null;
        }
        List<Address> candidates =
            mappedCandidatesAtOffset(program, resolved.getOffset());
        if (candidates.size() <= 1) {
            return null;
        }
        return "Ambiguous unqualified address '" + addressText
            + "' maps to multiple program address spaces: "
            + candidates.stream().map(Address::toString).toList().toString()
            + ". Use a qualified <space>:<hex> address.";
    }

    /**
     * {@link #parseAddress} plus the mutating-endpoint ambiguity guard.
     *
     * <p>Drop-in replacement for {@code parseAddress} at any call site that goes on to
     * mutate the program: returns {@code null} on either a parse failure or an
     * ambiguous unqualified address, with the reason available from
     * {@link #getLastParseError()}.
     *
     * <p>THREADING: same contract as {@link #parseAddress} — call it on the thread that
     * reads {@link #getLastParseError()}, before any threading-strategy hop.
     */
    public static Address parseMutationAddress(Program program, String addressStr) {
        Address resolved = parseAddress(program, addressStr);
        if (resolved == null) {
            return null;
        }
        String ambiguity =
            ambiguousUnqualifiedAddressError(program, addressStr, resolved);
        if (ambiguity != null) {
            lastParseError.set(ambiguity);
            return null;
        }
        return resolved;
    }

    /**
     * Ambiguity guard for a mutating endpoint whose parameter may be a name rather
     * than an address (a function reference, say). Parses {@code text} only to test
     * it; a value that is not an address returns {@code null} so name resolution can
     * proceed. Restores {@link #getLastParseError()} so the probe is invisible.
     */
    public static String probeMutationAddressAmbiguity(Program program, String text) {
        if (program == null || text == null || text.isBlank()) {
            return null;
        }
        String previousError = lastParseError.get();
        try {
            Address probe = parseAddress(program, text.trim());
            return ambiguousUnqualifiedAddressError(program, text.trim(), probe);
        }
        finally {
            if (previousError == null) {
                lastParseError.remove();
            }
            else {
                lastParseError.set(previousError);
            }
        }
    }

    /**
     * Batch guard: the ambiguity refusal for the first offending address in
     * {@code addressTexts}, or {@code null} when every entry is unambiguous. Batch
     * endpoints call this before opening their transaction so an ambiguous entry
     * fails the whole request instead of partially applying.
     */
    public static String firstAmbiguousUnqualifiedAddress(
            Program program, Iterable<String> addressTexts) {
        if (program == null || addressTexts == null) {
            return null;
        }
        for (String text : addressTexts) {
            if (text == null || text.isBlank()) {
                continue;
            }
            String trimmed = text.trim();
            Address resolved = parseAddress(program, trimmed);
            String ambiguity =
                ambiguousUnqualifiedAddressError(program, trimmed, resolved);
            if (ambiguity != null) {
                return ambiguity;
            }
        }
        return null;
    }

    /**
     * Return enriched address fields as a Map for JSON responses.
     * Always includes "address" (plain hex, no space prefix).
     * Includes "address_full" and "address_space" when the address is in an overlay
     * space (so it round-trips correctly) OR when the program has >1 physical space.
     * If program is null and the address is non-overlay, emits only "address".
     */
    public static Map<String, Object> addressToJson(Address address, Program program) {
        String plainHex = address.toString(false);
        boolean isOverlay = address.getAddressSpace().isOverlaySpace();
        boolean isExternal = address.getAddressSpace().getType() == AddressSpace.TYPE_EXTERNAL;
        // Overlay and external addresses must ALWAYS carry the qualifier: their bare hex
        // can re-resolve to the wrong logical space. For non-overlay, non-external addresses
        // keep the existing rule (qualify only when there is real physical ambiguity).
        if (!isOverlay && !isExternal && (program == null || getPhysicalSpaceCount(program) <= 1)) {
            return JsonHelper.mapOf("address", plainHex);
        }
        String spaceName = address.getAddressSpace().getName();
        return JsonHelper.mapOf(
            "address",       plainHex,
            "address_full",  address.toString(),
            "address_space", spaceName
        );
    }

    /**
     * Count the number of real (physical) address spaces in the program.
     * Excludes Ghidra internal pseudo-spaces (EXTERNAL, STACK, HASH, OTHER, REGISTER)
     * and overlay spaces (which map onto existing physical spaces and must not be double-counted).
     * Only spaces of TYPE_RAM or TYPE_CODE are counted.
     */
    public static int getPhysicalSpaceCount(Program program) {
        int count = 0;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) continue;
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                count++;
            }
        }
        return count;
    }

    /**
     * Count the program's overlay address spaces (regardless of base type).
     * Overlay addresses must be qualified with their space name; this is
     * orthogonal to {@link #getPhysicalSpaceCount} (which measures physical
     * ambiguity for plain hex addresses).
     */
    public static int getOverlaySpaceCount(Program program) {
        int count = 0;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) count++;
        }
        return count;
    }

    /**
     * True if {@code spaceName} (case-insensitive) names a known address space in the
     * program — a physical RAM/CODE space OR an overlay space (overlays carry their own
     * types, e.g. TYPE_OTHER for ".shstrtab"). Used to distinguish a genuinely unknown
     * space from a known space with a bad offset when building parse errors.
     */
    private static boolean isKnownSpace(Program program, String spaceName) {
        return findSpaceIgnoreCase(program, spaceName) != null;
    }

    /**
     * Find the address space whose name matches {@code spaceName} case-insensitively.
     * Considers overlay spaces (any type) and physical RAM/CODE spaces. Returns null
     * if none match. Used by parseAddress's case-insensitive fallback.
     */
    private static AddressSpace findSpaceIgnoreCase(Program program, String spaceName) {
        if (spaceName == null || spaceName.isEmpty()) return null;
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            boolean eligible = space.isOverlaySpace()
                    || space.getType() == AddressSpace.TYPE_RAM
                    || space.getType() == AddressSpace.TYPE_CODE
                    || space.getType() == AddressSpace.TYPE_EXTERNAL;
            if (eligible && space.getName().equalsIgnoreCase(spaceName)) {
                return space;
            }
        }
        return null;
    }

    private static String buildAvailableSpacesHint(Program program) {
        StringBuilder physical = new StringBuilder();
        StringBuilder external = new StringBuilder();
        StringBuilder overlays = new StringBuilder();
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) {
                if (overlays.length() > 0) overlays.append(", ");
                overlays.append(space.getName());
                continue;
            }
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                if (physical.length() > 0) physical.append(", ");
                physical.append(space.getName());
            } else if (type == AddressSpace.TYPE_EXTERNAL) {
                if (external.length() > 0) external.append(", ");
                external.append(space.getName());
            }
        }
        if (physical.length() == 0 && external.length() == 0 && overlays.length() == 0) return "(none)";
        StringBuilder out = new StringBuilder(physical.length() > 0 ? physical.toString() : "");
        if (external.length() > 0) {
            if (out.length() > 0) out.append(", ");
            out.append("[external] ").append(external);
        }
        if (overlays.length() > 0) {
            if (out.length() > 0) out.append(", ");
            out.append("[overlays] ").append(overlays);
        }
        return out.toString();
    }

    private static String buildSpaceSuggestion(Program program, String rawOffset) {
        // Strip leading 0x if present
        String hex = rawOffset.toLowerCase().startsWith("0x") ? rawOffset.substring(2) : rawOffset;
        StringBuilder sb = new StringBuilder();
        for (AddressSpace space : program.getAddressFactory().getAddressSpaces()) {
            if (space.isOverlaySpace()) continue;
            int type = space.getType();
            if (type == AddressSpace.TYPE_RAM || type == AddressSpace.TYPE_CODE) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(space.getName()).append(":").append(hex);
            } else if (type == AddressSpace.TYPE_EXTERNAL) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(space.getName()).append(":").append(hex);
            }
        }
        return sb.length() > 0 ? sb.toString() : "<space>:" + hex;
    }

    // ========================================================================
    // Data Type Resolution
    // ========================================================================

    /**
     * Maps common C type names to Ghidra built-in DataType instances.
     */
    public static DataType resolveWellKnownType(String typeName) {
        switch (typeName.toLowerCase(Locale.ROOT)) {
            case "int":        return IntegerDataType.dataType;
            case "uint":       return UnsignedIntegerDataType.dataType;
            case "short":      return ShortDataType.dataType;
            case "ushort":     return UnsignedShortDataType.dataType;
            case "long":       return LongDataType.dataType;
            case "ulong":      return UnsignedLongDataType.dataType;
            case "longlong":
            case "__int64":
            case "long long":  return LongLongDataType.dataType;
            case "unsigned __int64":
            case "ulonglong":  return UnsignedLongLongDataType.dataType;
            case "char":       return CharDataType.dataType;
            case "uchar":      return UnsignedCharDataType.dataType;
            case "float":      return FloatDataType.dataType;
            case "double":     return DoubleDataType.dataType;
            case "bool":
            case "boolean":    return BooleanDataType.dataType;
            case "void":       return VoidDataType.dataType;
            case "byte":       return ByteDataType.dataType;
            case "sbyte":      return SignedByteDataType.dataType;
            case "word":       return WordDataType.dataType;
            case "dword":      return DWordDataType.dataType;
            case "qword":      return QWordDataType.dataType;
            case "int8_t":
            case "int8":       return SignedByteDataType.dataType;
            case "uint8_t":
            case "uint8":      return ByteDataType.dataType;
            case "int16_t":
            case "int16":      return SignedWordDataType.dataType;
            case "uint16_t":
            case "uint16":     return WordDataType.dataType;
            case "int32_t":
            case "int32":      return SignedDWordDataType.dataType;
            case "uint32_t":
            case "uint32":     return DWordDataType.dataType;
            case "int64_t":
            case "int64":      return SignedQWordDataType.dataType;
            case "uint64_t":
            case "uint64":     return QWordDataType.dataType;
            case "unsigned int": return UnsignedIntegerDataType.dataType;
            case "unsigned short": return UnsignedShortDataType.dataType;
            case "unsigned long": return UnsignedLongDataType.dataType;
            case "unsigned char": return UnsignedCharDataType.dataType;
            case "signed char": return SignedByteDataType.dataType;
            default:           return null;
        }
    }

    /**
     * Resolves a data type by name, handling common types, pointer types, and array types.
     * @param dtm The data type manager
     * @param typeName The type name to resolve
     * @return The resolved DataType, or null if not found
     */
    public static DataType resolveDataType(DataTypeManager dtm, String typeName) {
        return resolveDataType(dtm, typeName, true);
    }

    static DataType resolveDataType(DataTypeManager dtm, String typeName,
                                    boolean allowVoidPointerFallback) {
        String name = typeName.trim();
        if (name.isEmpty()) {
            return null;
        }

        boolean qualified = name.contains("/");
        String path = name.startsWith("/") ? name : "/" + name;
        DataType type = dtm.getDataType(path);
        if (type == null && qualified && !path.equals(name)) {
            type = dtm.getDataType(name);
        }
        if (type != null) {
            return type;
        }
        if (!qualified) {
            List<DataType> matches = new ArrayList<>();
            dtm.findDataTypes(name, matches);
            // Ghidra also returns .conflict variants of the requested name.
            matches.removeIf(match -> !match.getName().equals(name));
            if (matches.size() > 1) {
                List<String> paths = matches.stream().map(DataType::getPathName).sorted().toList();
                throw new IllegalArgumentException("ambiguous datatype name: " + name + " matches " + paths);
            }
            if (!matches.isEmpty()) {
                return matches.getFirst();
            }
            DataType wellKnown = name.equalsIgnoreCase("size_t")
                ? AbstractUnsignedIntegerDataType.getUnsignedDataType(
                    dtm.getDataOrganization().getPointerSize(), dtm)
                : resolveWellKnownType(name);
            if (wellKnown != null) {
                return bindBuiltInDataType(dtm, name, wellKnown, false);
            }
            type = searchByNameInAllCategories(dtm, name);
            if (type != null) {
                return type;
            }
        }

        DataTypeManager builtIns = BuiltInDataTypeManager.getDataTypeManager();
        type = qualified ? builtIns.getDataType(path)
                         : searchByNameInAllCategories(builtIns, name);
        if (type != null) {
            return bindBuiltInDataType(dtm, name, type, false);
        }

        int bracket = name.indexOf('[');
        if (bracket > 0 && name.endsWith("]")) {
            int count;
            try {
                count = Integer.parseInt(name.substring(bracket + 1, name.length() - 1).trim());
            } catch (NumberFormatException e) {
                return null;
            }
            DataType element = resolveDataType(dtm, name.substring(0, bracket), allowVoidPointerFallback);
            int elementLength = element == null ? -1 : element.getAlignedLength();
            if (elementLength < 1 || count < 1 || count > Integer.MAX_VALUE / elementLength) {
                return null;
            }
            return new ArrayDataType(element, count, -1, dtm);
        }

        if (name.endsWith("*")) {
            String base = name.substring(0, name.length() - 1).trim();
            if (base.isEmpty() || base.equalsIgnoreCase("void")) {
                return new PointerDataType(dtm.getDataType("/void"), dtm);
            }
            type = resolveDataType(dtm, base, allowVoidPointerFallback);
        } else if (!qualified && name.startsWith("P") && name.length() > 1) {
            String base = name.substring(1);
            if (base.equals("VOID")) {
                return new PointerDataType(dtm.getDataType("/void"), dtm);
            }
            type = searchByNameInAllCategories(dtm, base);
            return type == null ? null : new PointerDataType(type, dtm);
        } else {
            return null;
        }
        if (type != null) {
            return new PointerDataType(type, dtm);
        }
        return allowVoidPointerFallback ? new PointerDataType(dtm.getDataType("/void"), dtm) : null;
    }

    static Collection<DataType> searchDataTypes(DataTypeManager dtm, String pattern) {
        String needle = pattern.toLowerCase(Locale.ROOT);
        Map<String, DataType> matches = new LinkedHashMap<>();
        for (DataTypeManager manager : List.of(dtm, BuiltInDataTypeManager.getDataTypeManager())) {
            Iterator<DataType> types = manager.getAllDataTypes();
            while (types.hasNext()) {
                DataType type = types.next();
                String path = type.getPathName();
                if (type.getName().toLowerCase(Locale.ROOT).contains(needle)
                        || path.toLowerCase(Locale.ROOT).contains(needle)) {
                    matches.computeIfAbsent(path, ignored -> type.clone(dtm));
                }
            }
        }
        try {
            DataType exact = resolveDataType(dtm, pattern, false);
            if (exact != null) {
                matches.putIfAbsent(exact.getPathName(), exact);
            }
        } catch (IllegalArgumentException ignored) {
            // A partial-name search can still list matches when exact resolution fails.
        }
        return matches.values();
    }

    static DataType bindBuiltInDataType(DataTypeManager dtm, String name,
                                       DataType builtIn, boolean splitPointerSource) {
        DataType candidate = builtIn.clone(dtm);
        DataType existing = dtm.getDataType(candidate.getPathName());
        if (existing == null) {
            return candidate;
        }
        if (existing.isEquivalent(candidate) || candidate.isEquivalent(existing)) {
            return existing;
        }
        boolean existingPlaceable =
            existing.getLength() == candidate.getLength() && isFixedPlaceable(existing);
        if (splitPointerSource && existingPlaceable && existing.getLength() == 1) {
            return existing;
        }
        String request = splitPointerSource
            ? "requested=" + name + ", usage=split_pointer_source"
            : "type_name=" + name;
        String alternative = !splitPointerSource && existingPlaceable
            ? "; or request the existing program datatype with type_name=" + existing.getName()
            : "";
        throw new IllegalArgumentException(
            "well-known datatype path conflicts: " + request
                + ", canonical_path=" + candidate.getPathName()
                + ", occupant_length=" + existing.getLength()
                + "; rename or remove the program datatype at " + candidate.getPathName()
                + alternative);
    }

    static boolean isFixedPlaceable(DataType type) {
        Set<DataType> visited = Collections.newSetFromMap(new IdentityHashMap<>());
        while (type != null && visited.add(type)
                && type.getLength() > 0 && !Undefined.isUndefined(type)
                && !(type instanceof Dynamic) && !(type instanceof FactoryDataType)
                && !(type instanceof BitFieldDataType)) {
            if (!(type instanceof TypeDef typeDef)) {
                return true;
            }
            type = typeDef.getDataType();
        }
        return false;
    }

    /**
     * Find a data type by name in all categories/folders of the data type manager.
     */
    public static DataType findDataTypeByNameInAllCategories(DataTypeManager dtm, String typeName) {
        DataType result = searchByNameInAllCategories(dtm, typeName);
        if (result != null) {
            return result;
        }
        return searchByNameInAllCategories(dtm, typeName.toLowerCase());
    }

    /**
     * Search for a data type by name across all categories.
     */
    public static DataType searchByNameInAllCategories(DataTypeManager dtm, String name) {
        Iterator<DataType> allTypes = dtm.getAllDataTypes();
        while (allTypes.hasNext()) {
            DataType dt = allTypes.next();
            if (dt.getName().equals(name)) {
                return dt;
            }
            if (dt.getName().equalsIgnoreCase(name)) {
                return dt;
            }
        }
        return null;
    }
}
