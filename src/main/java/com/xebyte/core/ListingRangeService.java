package com.xebyte.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

/**
 * Function-independent, bounded reader for Ghidra's authoritative mixed listing.
 */
public final class ListingRangeService {

    private static final int MAX_UNITS_LIMIT = 10_000;
    private static String programSelector(Program program) {
        return program.getDomainFile() == null
            ? program.getName() : program.getDomainFile().getPathname();
    }

    private static void addBytesRequest(Map<String, Object> unit, Address start,
            Address end, String programName) {
        int length = rangeLength(start, end);
        int requestLength = Math.min(length, AnalysisService.MAX_READ_BYTES);
        unit.put("bytes_request", Map.of("tool", "inspect_memory_content",
            "program", programName, "address", address(start), "length", requestLength));
        if (requestLength < length) {
            unit.put("bytes_next_start", address(start.add(requestLength)));
        }
    }

    private static final int MIN_MAX_BYTES = 256;
    private static final int MAX_BYTES_LIMIT = 1_048_576;
    private static final int MAX_INCOMING_LIMIT = 10_000;
    private static final int COMPACT_INLINE_BYTES = 32;
    private static final int COMPACT_TEXT_CAP = 256;
    private static final String COMPACT_TEXT_SUFFIX = "\u2026";
    private static final HexFormat HEX = HexFormat.of();
    private static final Gson OUTPUT_JSON = new GsonBuilder()
        .disableHtmlEscaping()
        .serializeNulls()
        .create();

    private final ProgramProvider programProvider;
    private final ThreadingStrategy threadingStrategy;

    public ListingRangeService(
            ProgramProvider programProvider, ThreadingStrategy threadingStrategy) {
        this.programProvider = programProvider;
        this.threadingStrategy = threadingStrategy;
    }

    @McpTool(
        path = "/get_listing_range",
        description = "Read an authoritative mixed instruction/data/undefined listing range "
            + "without requiring or creating functions. Compact output is the default; "
            + "it summarizes byte payloads above 32 bytes and truncates comment/data "
            + "renderings above 256 characters. Pass compact=false for exact full records.")
    public Response getListingRange(
            @Param(value = "start",
                description = "Inclusive start address") String startText,
            @Param(value = "end",
                description = "Inclusive end address") String endText,
            @Param(value = "max_units", defaultValue = "1000",
                description = "Maximum listing units (1.." + MAX_UNITS_LIMIT + ")",
                schemaFragment = "{\"minimum\":1,\"maximum\":" + MAX_UNITS_LIMIT + "}")
                int maxUnits,
            @Param(value = "max_bytes", defaultValue = "65536",
                description = "Maximum initialized raw bytes (" + MIN_MAX_BYTES
                    + ".." + MAX_BYTES_LIMIT + ")",
                schemaFragment = "{\"minimum\":" + MIN_MAX_BYTES
                    + ",\"maximum\":" + MAX_BYTES_LIMIT + "}") int maxBytes,
            @Param(value = "max_incoming_refs_per_unit", defaultValue = "1000",
                description = "Maximum incoming references per unit (1.." + MAX_INCOMING_LIMIT + ")",
                schemaFragment = "{\"minimum\":1,\"maximum\":" + MAX_INCOMING_LIMIT + "}")
                int maxIncomingRefsPerUnit,
            @Param(value = "compact", defaultValue = "true",
                description = "Return bounded summaries with an exact full-page replay request")
                boolean compact,
            @Param(value = "program", defaultValue = "",
                description = "Target program name") String programName) {
        ServiceUtils.ProgramOrError resolved =
            ServiceUtils.getProgramOrError(programProvider, programName);
        if (resolved.hasError()) {
            return resolved.error();
        }
        Response limitsError =
            validateLimits(maxUnits, maxBytes, maxIncomingRefsPerUnit);
        if (limitsError != null) {
            return limitsError;
        }

        try {
            Program program = resolved.program();
            return threadingStrategy.executeRead(() -> readAuthoritativeRange(
                program, startText, endText, maxUnits, maxBytes,
                maxIncomingRefsPerUnit, compact));
        }
        catch (Exception exception) {
            return Response.err("Error reading listing range: " + exception.getMessage());
        }
    }

    private static Response readAuthoritativeRange(
            Program program,
            String startText,
            String endText,
            int maxUnits,
            int maxBytes,
            int maxIncomingRefsPerUnit,
            boolean compact) throws Exception {
        // This snapshot intentionally precedes every model-dependent parse,
        // containment check, unit expansion, index build, and byte read.
        long modificationNumber = program.getModificationNumber();

        Address requestedStart = ServiceUtils.parseAddress(program, startText);
        if (requestedStart == null) {
            return Response.err(ServiceUtils.getLastParseError());
        }
        Address requestedEnd = ServiceUtils.parseAddress(program, endText);
        if (requestedEnd == null) {
            return Response.err(ServiceUtils.getLastParseError());
        }
        if (!requestedStart.getAddressSpace().equals(requestedEnd.getAddressSpace())) {
            return Response.err("Listing range must stay within one address space.");
        }
        if (requestedStart.compareTo(requestedEnd) > 0) {
            return Response.err("Listing range start must not be after end.");
        }

        Memory memory = program.getMemory();
        if (!memory.contains(requestedStart, requestedEnd)) {
            return Response.err("Every address in the requested listing range must be mapped.");
        }

        Listing listing = program.getListing();
        Address effectiveStart = expandStart(listing, requestedStart);
        Address effectiveEnd = expandEnd(listing, requestedEnd);
        if (!memory.contains(effectiveStart, effectiveEnd)) {
            return Response.err("Expanded listing-unit boundaries include unmapped addresses.");
        }

        Address pageStart = effectiveStart;

        CodeUnit containingPageStart = definedUnitContaining(listing, pageStart);
        if (containingPageStart != null
                && !containingPageStart.getMinAddress().equals(pageStart)) {
            return Response.err("Listing cursor is not at a unit boundary.");
        }
        RangeIndex index = RangeIndex.build(program, pageStart, effectiveEnd);

        Page page = readPage(
            program, index,
            requestedStart, requestedEnd, effectiveStart, effectiveEnd,
            pageStart, maxUnits, maxBytes, maxIncomingRefsPerUnit, compact);
        if (program.getModificationNumber() != modificationNumber) {
            return Response.err(
                "Program changed while reading listing range; retry from the first page.");
        }

        // JsonHelper omits null map values for legacy responses. This contract
        // requires explicit nulls for bytes and nullable instruction/data fields.
        return Response.text(OUTPUT_JSON.toJson(page.response()));
    }

    private static Response validateLimits(
            int maxUnits, int maxBytes, int maxIncomingRefsPerUnit) {
        if (maxUnits < 1 || maxUnits > MAX_UNITS_LIMIT) {
            return Response.err("max_units must be between 1 and 10000.");
        }
        if (maxBytes < MIN_MAX_BYTES || maxBytes > MAX_BYTES_LIMIT) {
            return Response.err("max_bytes must be between 256 and 1048576.");
        }
        if (maxIncomingRefsPerUnit < 1
                || maxIncomingRefsPerUnit > MAX_INCOMING_LIMIT) {
            return Response.err(
                "max_incoming_refs_per_unit must be between 1 and 10000.");
        }
        return null;
    }

    private static Address expandStart(Listing listing, Address requested) {
        CodeUnit containing = definedUnitContaining(listing, requested);
        return containing == null ? requested : containing.getMinAddress();
    }

    private static Address expandEnd(Listing listing, Address requested) {
        CodeUnit containing = definedUnitContaining(listing, requested);
        return containing == null ? requested : containing.getMaxAddress();
    }

    private static CodeUnit definedUnitContaining(Listing listing, Address address) {
        Instruction instruction = listing.getInstructionContaining(address);
        if (instruction != null) {
            return instruction;
        }
        return listing.getDefinedDataContaining(address);
    }

    private static Page readPage(
            Program program,
            RangeIndex index,
            Address requestedStart,
            Address requestedEnd,
            Address effectiveStart,
            Address effectiveEnd,
            Address pageStart,
            int maxUnits,
            int maxBytes,
            int maxIncomingRefsPerUnit,
            boolean compact) throws Exception {
        List<Map<String, Object>> units = new ArrayList<>();
        int includedBytes = 0;
        Address current = pageStart;
        Address returnedEnd = null;

        while (current != null
                && current.compareTo(effectiveEnd) <= 0
                && units.size() < maxUnits) {
            CodeUnit existing = index.codeUnitAt(current);
            Address unitEnd;
            boolean initialized;
            int length;
            UnitMetadata metadata;

            if (existing != null) {
                unitEnd = existing.getMaxAddress();
                length = existing.getLength();
                initialized = index.initialized(current, unitEnd);

                if (initialized && length > maxBytes && units.isEmpty()) {
                    metadata = index.collectMetadata(
                        current, unitEnd, maxIncomingRefsPerUnit);
                    units.add(renderUnit(
                        metadata, existing,
                        current, unitEnd, true, null, false, true, compact,
                        programSelector(program)));
                    returnedEnd = unitEnd;
                    current = next(unitEnd);
                    break;
                }
                if (initialized && length > maxBytes - includedBytes) {
                    break;
                }
                metadata = index.collectMetadata(
                    current, unitEnd, maxIncomingRefsPerUnit);
            }
            else {
                initialized = index.initialized(current);
                int remainingBudget = maxBytes - includedBytes;
                if (initialized && remainingBudget == 0) {
                    break;
                }
                int undefinedLimit = initialized ? remainingBudget : maxBytes;
                // Consume only annotations at the current address before
                // looking ahead. The next peek from each ordered stream is
                // therefore the first boundary of the following unit.
                metadata = index.collectMetadata(
                    current, current, maxIncomingRefsPerUnit);
                unitEnd = index.undefinedEnd(current, undefinedLimit);
                length = rangeLength(current, unitEnd);
            }

            byte[] bytes = null;
            boolean bytesComplete = false;
            if (initialized) {
                bytes = readBytes(index.memory(), current, length);
                bytesComplete = true;
                includedBytes += length;
            }

            units.add(renderUnit(
                metadata, existing,
                current, unitEnd, initialized, bytes, bytesComplete, false,
                compact, programSelector(program)));
            returnedEnd = unitEnd;
            current = next(unitEnd);
        }

        if (returnedEnd == null) {
            throw new IllegalStateException(
                "The page budgets could not represent the next listing unit.");
        }
        boolean complete = returnedEnd.compareTo(effectiveEnd) >= 0;

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("program", program.getName());
        response.put("requested_range", range(requestedStart, requestedEnd));
        response.put("effective_range", range(effectiveStart, effectiveEnd));
        response.put("returned_range", range(pageStart, returnedEnd));
        response.put("complete", complete);
        if (!complete) {
            if (current == null) {
                throw new IllegalStateException(
                    "Address overflow before effective listing range ended.");
            }
            response.put("next_start", address(current));
        }
        if (compact) {
            response.put("compact", true);
            Map<String, Object> arguments = new LinkedHashMap<>();
            arguments.put("program", programSelector(program));
            arguments.put("start", address(pageStart));
            arguments.put("end", address(returnedEnd));
            arguments.put("max_units", maxUnits);
            arguments.put("max_bytes", maxBytes);
            arguments.put(
                "max_incoming_refs_per_unit", maxIncomingRefsPerUnit);
            arguments.put("compact", false);
            Map<String, Object> fullPageRequest = new LinkedHashMap<>();
            fullPageRequest.put("tool", "get_listing_range");
            fullPageRequest.put("arguments", arguments);
            response.put("full_page_request", fullPageRequest);
        }
        response.put("units", units);
        return new Page(response);
    }

    private static Map<String, Object> renderUnit(
            UnitMetadata metadata,
            CodeUnit existing,
            Address start,
            Address end,
            boolean initialized,
            byte[] bytes,
            boolean bytesComplete,
            boolean oversized,
            boolean compact,
            String programName) {
        if (compact) {
            return renderCompactUnit(
                metadata, existing, start, end, initialized, bytes,
                bytesComplete, oversized, programName);
        }
        return renderFullUnit(
            metadata, existing, start, end,
            initialized, bytes, bytesComplete, oversized, programName);
    }

    private static Map<String, Object> renderFullUnit(
            UnitMetadata metadata,
            CodeUnit existing,
            Address start,
            Address end,
            boolean initialized,
            byte[] bytes,
            boolean bytesComplete,
            boolean oversized, String programName) {
        String kind = existing instanceof Instruction ? "instruction"
            : existing instanceof Data ? "data" : "undefined";
        Map<String, Object> unit = new LinkedHashMap<>();
        unit.put("start", address(start));
        unit.put("end", address(end));
        unit.put("kind", kind);
        unit.put("initialized", initialized);
        unit.put("bytes", bytes == null ? null : HEX.formatHex(bytes));
        unit.put("bytes_complete", bytesComplete);
        if (oversized) {
            addBytesRequest(unit, start, end, programName);
        }

        if (existing instanceof Instruction instruction) {
            unit.put("mnemonic", instruction.getMnemonicString());
            unit.put("operand_text", operandText(instruction));
            unit.put("flow_type", instruction.getFlowType() == null
                ? null : instruction.getFlowType().getName());
            unit.put("fall_through", instruction.getFallThrough() == null
                ? null : address(instruction.getFallThrough()));
            Address[] flows = instruction.getFlows();
            unit.put("flows", flows == null ? List.of()
                : Arrays.stream(flows).sorted().map(ListingRangeService::address).toList());
        }
        else if (existing instanceof Data data) {
            DataMetadata dataMetadata = readDataMetadata(data);
            unit.put("data_type", dataMetadata.displayName());
            unit.put("data_type_path", dataMetadata.pathName());
            unit.put("representation", data.getDefaultValueRepresentation());
        }

        unit.put("labels", metadata.labels().stream()
            .map(ListingRangeService::labelRecord)
            .toList());
        unit.put("comments", metadata.comments().stream()
            .map(ListingRangeService::commentRecord)
            .toList());

        unit.put("outgoing_references", metadata.outgoing().stream()
            .map(ListingRangeService::referenceRecord)
            .toList());

        IncomingPage incoming = metadata.incoming();
        unit.put("incoming_references", incoming.included().stream()
            .map(ListingRangeService::referenceRecord)
            .toList());
        unit.put("incoming_references_complete", incoming.complete());
        if (!incoming.complete()) {
            unit.put("incoming_references_next_address",
                address(incoming.nextAddress()));
            unit.put("incoming_references_next_offset", incoming.nextOffset());
            unit.put("incoming_references_tool", "get_xrefs_to");
        }
        return unit;
    }

    private static Map<String, Object> renderCompactUnit(
            UnitMetadata metadata,
            CodeUnit existing,
            Address start,
            Address end,
            boolean initialized,
            byte[] bytes,
            boolean bytesComplete,
            boolean oversized,
            String programName) {
        String kind = existing instanceof Instruction ? "instruction"
            : existing instanceof Data ? "data" : "undefined";
        Map<String, Object> unit = new LinkedHashMap<>();
        unit.put("start", address(start));
        unit.put("end", address(end));
        unit.put("kind", kind);
        unit.put("initialized", initialized);
        unit.put("bytes_complete", bytesComplete);
        int byteLength = rangeLength(start, end);
        if (bytes == null) {
            unit.put("bytes", null);
        }
        else if (bytes.length <= COMPACT_INLINE_BYTES) {
            unit.put("bytes", HEX.formatHex(bytes));
        }
        else {
            unit.put("byte_length", bytes.length);
            unit.put("byte_sha256", sha256(bytes));
        }
        if (oversized
                || (bytes != null && bytes.length > COMPACT_INLINE_BYTES)) {
            addBytesRequest(unit, start, end, programName);
            if (oversized) {
                unit.put("byte_length", byteLength);
            }
        }

        if (existing instanceof Instruction instruction) {
            unit.put("mnemonic", instruction.getMnemonicString());
            unit.put("operand_text", operandText(instruction));
            unit.put("flow_type", instruction.getFlowType() == null
                ? null : instruction.getFlowType().getName());
            unit.put("fall_through", instruction.getFallThrough() == null
                ? null : address(instruction.getFallThrough()));
            Address[] flows = instruction.getFlows();
            unit.put("flows", flows == null ? List.of()
                : Arrays.stream(flows).sorted()
                    .map(ListingRangeService::address).toList());
        }
        else if (existing instanceof Data data) {
            DataMetadata dataMetadata = readDataMetadata(data);
            unit.put("data_type", dataMetadata.displayName());
            putCompactText(
                unit, "representation", data.getDefaultValueRepresentation());
        }

        Map<String, Map<String, Object>> labels = new LinkedHashMap<>();
        for (LabelRecord label : metadata.labels()) {
            String key = String.join("\u001f",
                address(label.address()), label.namespace(), label.name(),
                Boolean.toString(label.primary()));
            labels.putIfAbsent(key, compactLabelRecord(label));
        }
        unit.put("labels", List.copyOf(labels.values()));
        unit.put("comments", metadata.comments().stream()
            .map(ListingRangeService::compactCommentRecord)
            .toList());
        unit.put("outgoing_references", metadata.outgoing().stream()
            .map(ListingRangeService::compactReferenceRecord)
            .toList());

        IncomingPage incoming = metadata.incoming();
        unit.put(
            "incoming_reference_groups", compactIncomingGroups(incoming));
        unit.put("incoming_references_complete", incoming.complete());
        if (!incoming.complete()) {
            unit.put("incoming_references_next_address",
                address(incoming.nextAddress()));
            unit.put("incoming_references_next_offset", incoming.nextOffset());
            unit.put("incoming_references_tool", "get_xrefs_to");
        }
        return unit;
    }

    private static String operandText(Instruction instruction) {
        List<String> operands = new ArrayList<>();
        for (int index = 0; index < instruction.getNumOperands(); index++) {
            String operand = instruction.getDefaultOperandRepresentation(index);
            operands.add(operand == null ? "" : operand);
        }
        return String.join(", ", operands);
    }

    private static Map<String, Object> labelRecord(LabelRecord label) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("address", address(label.address()));
        record.put("name", label.name());
        record.put("namespace", label.namespace());
        record.put("source_type", label.sourceType());
        record.put("primary", label.primary());
        record.put("entry_point", label.entryPoint());
        return record;
    }

    private static Map<String, Object> commentRecord(CommentRecord comment) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("address", address(comment.address()));
        record.put("type", comment.type().name().toLowerCase(java.util.Locale.ROOT));
        record.put("text", comment.text());
        return record;
    }

    private static Map<String, Object> compactLabelRecord(LabelRecord label) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("address", address(label.address()));
        record.put("name", label.name());
        record.put("namespace", label.namespace());
        record.put("primary", label.primary());
        return record;
    }

    private static Map<String, Object> compactCommentRecord(
            CommentRecord comment) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("address", address(comment.address()));
        record.put("type", comment.type().name().toLowerCase(java.util.Locale.ROOT));
        putCompactText(record, "text", comment.text());
        return record;
    }

    private static Map<String, Object> compactReferenceRecord(
            Reference reference) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("source", address(reference.getFromAddress()));
        record.put("destination", address(reference.getToAddress()));
        record.put("type", reference.getReferenceType().getName());
        return record;
    }

    private static List<Map<String, Object>> compactIncomingGroups(
            IncomingPage incoming) {
        Map<String, Long> includedByDestination = new LinkedHashMap<>();
        for (Reference reference : incoming.included()) {
            includedByDestination.merge(
                address(reference.getToAddress()), 1L, Long::sum);
        }
        String continuation = incoming.complete()
            ? null : address(incoming.nextAddress());
        if (continuation != null) {
            includedByDestination.putIfAbsent(continuation, 0L);
        }

        List<Map<String, Object>> groups = new ArrayList<>();
        for (Map.Entry<String, Long> entry
                : includedByDestination.entrySet()) {
            Map<String, Object> group = new LinkedHashMap<>();
            group.put("destination", entry.getKey());
            group.put("included", entry.getValue());
            group.put(
                "complete",
                continuation == null || !continuation.equals(entry.getKey()));
            groups.add(group);
        }
        return List.copyOf(groups);
    }

    private static void putCompactText(
            Map<String, Object> record, String field, String value) {
        if (value == null || value.length() <= COMPACT_TEXT_CAP) {
            record.put(field, value);
            return;
        }
        int prefixEnd = COMPACT_TEXT_CAP - COMPACT_TEXT_SUFFIX.length();
        if (prefixEnd > 0
                && Character.isHighSurrogate(value.charAt(prefixEnd - 1))
                && Character.isLowSurrogate(value.charAt(prefixEnd))) {
            prefixEnd--;
        }
        record.put(field, value.substring(0, prefixEnd) + COMPACT_TEXT_SUFFIX);
        record.put(field + "_length", value.length());
        record.put(field + "_truncated", true);
    }

    private static Map<String, Object> referenceRecord(Reference reference) {
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("source", address(reference.getFromAddress()));
        record.put("destination", address(reference.getToAddress()));
        record.put("type", reference.getReferenceType().getName());
        record.put("operand_index", reference.getOperandIndex());
        record.put("source_kind", ReferenceOrdering.sourceKind(reference.getSource()));
        return record;
    }

    private static String sha256(String text) {
        return sha256(text.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256(byte[] bytes) {
        try {
            return HEX.formatHex(
                MessageDigest.getInstance("SHA-256").digest(bytes));
        }
        catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    private static byte[] readBytes(Memory memory, Address start, int length)
            throws Exception {
        byte[] bytes = new byte[length];
        int read = memory.getBytes(start, bytes);
        if (read != length) {
            throw new IllegalStateException(
                "Could not read all initialized bytes at " + address(start)
                    + ": expected " + length + ", read " + read + ".");
        }
        return bytes;
    }

    private static int rangeLength(Address start, Address end) {
        long length = end.subtract(start) + 1;
        if (length < 1 || length > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Listing unit length is not representable.");
        }
        return (int) length;
    }

    private static Address next(Address address) {
        try {
            return address.next();
        }
        catch (RuntimeException exception) {
            return null;
        }
    }

    private static Address cappedEnd(Address start, int maxLength, Address absoluteEnd) {
        if (maxLength < 1) {
            throw new IllegalArgumentException("Listing unit length must be positive.");
        }
        try {
            Address candidate = start.addNoWrap((long) maxLength - 1);
            return candidate.compareTo(absoluteEnd) < 0 ? candidate : absoluteEnd;
        }
        catch (Exception exception) {
            return absoluteEnd;
        }
    }

    private static Map<String, Object> range(Address start, Address end) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("start", address(start));
        result.put("end", address(end));
        return result;
    }

    private static String address(Address address) {
        return address.toString();
    }

    private static String namespace(Symbol symbol) {
        Namespace namespace = symbol.getParentNamespace();
        return namespace == null ? "" : namespace.getName(true);
    }

    private static DataMetadata readDataMetadata(Data data) {
        var dataType = data.getDataType();
        if (dataType == null) {
            return new DataMetadata(null, null);
        }
        return new DataMetadata(
            dataType.getDisplayName(),
            dataType.getPathName());
    }

    record LabelRecord(
        Address address,
        String name,
        String namespace,
        String sourceType,
        boolean primary,
        boolean entryPoint) {
    }

    record CommentRecord(Address address, CommentType type, String text) {
    }

    record DataMetadata(String displayName, String pathName) {
    }

    record IncomingPage(
        List<Reference> included,
        boolean complete,
        Address nextAddress,
        long nextOffset) {
    }

    record UnitMetadata(
        List<LabelRecord> labels,
        List<CommentRecord> comments,
        List<Reference> outgoing,
        IncomingPage incoming) {
    }

    record Page(Map<String, Object> response) {
    }

    static final class RangeIndex {
        private final Memory memory;
        private final Address effectiveStart;
        private final Address effectiveEnd;
        private final AddressSetView initialized;
        private final Listing listing;
        private final SymbolTable symbols;
        private final ReferenceManager references;
        private final Peekable<Instruction> instructions;
        private final Peekable<Data> data;
        private final Peekable<Symbol> labels;
        private final Peekable<Address> commentAddresses;
        private final Peekable<Address> outgoingSources;
        private final Peekable<Address> incomingDestinations;

        private RangeIndex(
                Memory memory,
                Address effectiveStart,
                Address effectiveEnd,
                AddressSetView initialized,
                Listing listing,
                SymbolTable symbols,
                ReferenceManager references,
                InstructionIterator instructions,
                DataIterator data,
                SymbolIterator labels,
                AddressIterator commentAddresses,
                AddressIterator outgoingSources,
                AddressIterator incomingDestinations) {
            this.memory = memory;
            this.effectiveStart = effectiveStart;
            this.effectiveEnd = effectiveEnd;
            this.initialized = initialized;
            this.listing = listing;
            this.symbols = symbols;
            this.references = references;
            this.instructions = new Peekable<>(instructions);
            this.data = new Peekable<>(data);
            this.labels = new Peekable<>(labels);
            this.commentAddresses = new Peekable<>(commentAddresses);
            this.outgoingSources = new Peekable<>(outgoingSources);
            this.incomingDestinations = new Peekable<>(incomingDestinations);
        }

        static RangeIndex build(
                Program program, Address effectiveStart, Address effectiveEnd) {
            AddressSet range = new AddressSet(effectiveStart, effectiveEnd);
            Listing listing = program.getListing();
            Memory memory = program.getMemory();
            return new RangeIndex(
                memory, effectiveStart, effectiveEnd,
                memory.getAllInitializedAddressSet(),
                listing, program.getSymbolTable(), program.getReferenceManager(),
                listing.getInstructions(range, true),
                listing.getDefinedData(range, true),
                program.getSymbolTable().getSymbolIterator(effectiveStart, true),
                listing.getCommentAddressIterator(range, true),
                program.getReferenceManager()
                    .getReferenceSourceIterator(range, true),
                program.getReferenceManager()
                    .getReferenceDestinationIterator(range, true));
        }

        Memory memory() {
            return memory;
        }

        CodeUnit codeUnitAt(Address address) {
            discardCodeBefore(address);
            Instruction instruction = instructions.peek();
            Data definedData = data.peek();
            Address instructionAddress = codeUnitAddress(instruction);
            Address dataAddress = codeUnitAddress(definedData);
            if (address.equals(instructionAddress)
                    && (dataAddress == null
                        || instructionAddress.compareTo(dataAddress) <= 0)) {
                return instructions.take();
            }
            if (address.equals(dataAddress)) {
                return data.take();
            }
            return null;
        }

        boolean initialized(Address address) {
            return initialized.contains(address);
        }

        boolean initialized(Address start, Address end) {
            return initialized.contains(start, end);
        }

        Address undefinedEnd(Address start, int maxLength) {
            return cappedEnd(start, maxLength, undefinedEnd(start));
        }

        Address undefinedEnd(Address start) {
            Address nextBoundary = nextBoundary(start);
            return nextBoundary == null
                ? effectiveEnd : nextBoundary.previous();
        }

        UnitMetadata collectMetadata(Address start, Address end, int incomingCap) {
            List<LabelRecord> collectedLabels = new ArrayList<>();
            List<CommentRecord> collectedComments = new ArrayList<>();
            List<Reference> collectedOutgoing = new ArrayList<>();
            List<Reference> collectedIncoming =
                new ArrayList<>(incomingCap + 1);
            Set<String> labelKeys = new HashSet<>();

            while (atOrBefore(symbolAddress(labels.peek()), end)) {
                Symbol symbol = labels.take();
                if (atOrAfter(symbolAddress(symbol), start)) {
                    addLabel(symbol, collectedLabels, labelKeys);
                }
            }

            while (atOrBefore(commentAddresses.peek(), end)) {
                Address at = commentAddresses.take();
                if (!atOrAfter(at, start)) {
                    continue;
                }
                for (CommentType type : CommentType.values()) {
                    String text = listing.getComment(type, at);
                    if (text != null) {
                        collectedComments.add(new CommentRecord(at, type, text));
                    }
                }
            }

            while (atOrBefore(outgoingSources.peek(), end)) {
                Address source = outgoingSources.take();
                if (!atOrAfter(source, start)) {
                    continue;
                }
                Reference[] at = references.getReferencesFrom(source);
                if (at != null) {
                    collectedOutgoing.addAll(Arrays.asList(at));
                }
            }

            while (atOrBefore(incomingDestinations.peek(), end)) {
                Address destination = incomingDestinations.take();
                if (!atOrAfter(destination, start)) {
                    continue;
                }
                addSymbolsAt(destination, collectedLabels, labelKeys);
                int remaining = incomingCap + 1 - collectedIncoming.size();
                if (remaining > 0) {
                    collectedIncoming.addAll(ReferenceOrdering.takeStored(
                        references.getReferencesTo(destination), remaining));
                }
            }

            collectedLabels.sort(Comparator
                .comparing(LabelRecord::address)
                .thenComparing(LabelRecord::namespace)
                .thenComparing(LabelRecord::name)
                .thenComparing(LabelRecord::sourceType)
                .thenComparing(LabelRecord::primary));
            collectedComments.sort(Comparator
                .comparing(CommentRecord::address)
                .thenComparing(comment -> comment.type().name())
                .thenComparing(CommentRecord::text));
            collectedOutgoing.sort(ReferenceOrdering.outgoing());

            IncomingPage incoming;
            if (collectedIncoming.size() <= incomingCap) {
                incoming = new IncomingPage(
                    List.copyOf(collectedIncoming), true, null, 0);
            }
            else {
                List<Reference> included =
                    List.copyOf(collectedIncoming.subList(0, incomingCap));
                Reference nextReference = collectedIncoming.get(incomingCap);
                long offset = included.stream()
                    .filter(reference -> reference.getToAddress().equals(
                        nextReference.getToAddress()))
                    .count();
                incoming = new IncomingPage(
                    included, false, nextReference.getToAddress(), offset);
            }
            return new UnitMetadata(
                List.copyOf(collectedLabels),
                List.copyOf(collectedComments),
                List.copyOf(collectedOutgoing),
                incoming);
        }

        private void addSymbolsAt(
                Address destination,
                List<LabelRecord> collected,
                Set<String> labelKeys) {
            Symbol[] at = symbols.getSymbols(destination);
            if (at == null) {
                return;
            }
            for (Symbol symbol : at) {
                addLabel(symbol, collected, labelKeys);
            }
        }

        private void addLabel(
                Symbol symbol,
                List<LabelRecord> collected,
                Set<String> labelKeys) {
            if (symbol == null || symbol.getAddress() == null) {
                return;
            }
            Address at = symbol.getAddress();
            LabelRecord label = new LabelRecord(
                at, symbol.getName(), namespace(symbol),
                ReferenceOrdering.sourceKind(symbol.getSource()),
                symbol.isPrimary(), symbols.isExternalEntryPoint(at));
            String key = String.join("\u001f",
                address(label.address()), label.namespace(), label.name(),
                label.sourceType(), Boolean.toString(label.primary()),
                Boolean.toString(label.entryPoint()));
            if (labelKeys.add(key)) {
                collected.add(label);
            }
        }

        private Address nextBoundary(Address start) {
            Address boundary = null;
            boundary = earlierAfter(boundary, codeUnitAddress(instructions.peek()), start);
            boundary = earlierAfter(boundary, codeUnitAddress(data.peek()), start);
            boundary = earlierAfter(boundary, symbolAddress(labels.peek()), start);
            boundary = earlierAfter(boundary, commentAddresses.peek(), start);
            boundary = earlierAfter(boundary, outgoingSources.peek(), start);
            boundary = earlierAfter(boundary, incomingDestinations.peek(), start);
            boundary = earlierAfter(
                boundary, initializationBoundaryAfter(start), start);
            return boundary;
        }

        private Address initializationBoundaryAfter(Address start) {
            if (initialized.contains(start)) {
                AddressRange range = initialized.getRangeContaining(start);
                if (range == null) {
                    return null;
                }
                Address after = next(range.getMaxAddress());
                return within(after) ? after : null;
            }
            Address nextInitialized = initialized.findFirstAddressInCommon(
                new AddressSet(start, effectiveEnd));
            return within(nextInitialized) ? nextInitialized : null;
        }

        private void discardCodeBefore(Address address) {
            while (before(codeUnitAddress(instructions.peek()), address)) {
                instructions.take();
            }
            while (before(codeUnitAddress(data.peek()), address)) {
                data.take();
            }
        }

        private boolean within(Address address) {
            return address != null
                && address.getAddressSpace().equals(
                    effectiveStart.getAddressSpace())
                && address.compareTo(effectiveStart) >= 0
                && address.compareTo(effectiveEnd) <= 0;
        }

        private static Address codeUnitAddress(CodeUnit unit) {
            return unit == null ? null : unit.getMinAddress();
        }

        private Address symbolAddress(Symbol symbol) {
            if (symbol == null || !within(symbol.getAddress())) {
                return null;
            }
            return symbol.getAddress();
        }

        private static boolean before(Address candidate, Address address) {
            return candidate != null && candidate.compareTo(address) < 0;
        }

        private static boolean atOrBefore(Address candidate, Address address) {
            return candidate != null && candidate.compareTo(address) <= 0;
        }

        private static boolean atOrAfter(Address candidate, Address address) {
            return candidate != null && candidate.compareTo(address) >= 0;
        }

        private static Address earlierAfter(
                Address current, Address candidate, Address start) {
            if (candidate == null || candidate.compareTo(start) <= 0) {
                return current;
            }
            return current == null || candidate.compareTo(current) < 0
                ? candidate : current;
        }
    }

    static final class Peekable<T> {
        private final Iterator<T> iterator;
        private T next;
        private boolean loaded;

        Peekable(Iterator<T> iterator) {
            this.iterator = iterator;
        }

        T peek() {
            if (!loaded) {
                next = null;
                while (iterator != null && iterator.hasNext() && next == null) {
                    next = iterator.next();
                }
                loaded = true;
            }
            return next;
        }

        T take() {
            T value = peek();
            next = null;
            loaded = false;
            return value;
        }
    }

}
