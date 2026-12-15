package com.xebyte.core;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;

import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.Map;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;

import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

/**
 * Native file export operations.
 *
 * <p>The service owns request validation and safe filesystem publication.
 */
public final class ExportService {

    private static final int MIN_COLUMN_WIDTH = 40;
    private static final int MAX_COLUMN_WIDTH = 500;
    private static final Gson OUTPUT_GSON = new Gson();

    /**
     * Writes typed data values and complete annotations, summarizing explicitly opaque data.
     */
    static final class CompleteListingRunner {
        private final int columnWidth;
        private final boolean includeSymbolIndex;
        private final ThreadLocal<String> lastDiagnostic =
            ThreadLocal.withInitial(() -> "");
        private final ThreadLocal<Map<String, Object>> lastReport =
            ThreadLocal.withInitial(Map::of);

        CompleteListingRunner(int columnWidth, boolean includeSymbolIndex) {
            this.columnWidth = columnWidth;
            this.includeSymbolIndex = includeSymbolIndex;
        }

        public boolean export(File file, DomainObject object, AddressSetView selection,
                TaskMonitor monitor) throws IOException {
            if (!(object instanceof Program program)) {
                lastDiagnostic.set("unsupported domain object: " + object.getClass().getName());
                return false;
            }
            lastDiagnostic.set("");
            // Pinned before any model read, as ListingRangeService does for a paged read. The
            // walk takes no read lock, so an edit landing mid-walk would otherwise publish a
            // listing stitched from two states of the program, with every counter agreeing
            // because the records it never saw are also never counted.
            long modificationNumber = program.getModificationNumber();
            CompleteListingWriter writer =
                new CompleteListingWriter(program, columnWidth);
            try (PrintWriter out = new PrintWriter(
                    Files.newBufferedWriter(file.toPath()))) {
                writer.write(out, selection, includeSymbolIndex);
                out.flush();
                // PrintWriter swallows IOExceptions. Without this a failed write publishes a
                // truncated file while every completeness counter still agrees.
                if (out.checkError()) {
                    lastDiagnostic.set("writing " + file + " failed");
                    return false;
                }
            }
            catch (CompleteListingWriter.IncompleteListingException e) {
                lastDiagnostic.set(e.getMessage());
                return false;
            }
            // Read back what was actually written: the counters only prove a record reached a
            // renderer, so the comment bodies are checked against the file itself.
            String shortfall;
            try (java.util.stream.Stream<String> written = Files.lines(file.toPath())) {
                shortfall = writer.shortfall(written);
            }
            if (shortfall != null) {
                lastDiagnostic.set(shortfall);
                return false;
            }
            if (program.getModificationNumber() != modificationNumber) {
                lastDiagnostic.set("program changed during export; nothing was published");
                return false;
            }
            lastReport.set(writer.report());
            return true;
        }

        public String diagnostic() {
            return lastDiagnostic.get();
        }

        public Map<String, Object> report() {
            return lastReport.get();
        }
    }

    private final ProgramProvider programProvider;
    private final SecurityConfig security;

    public ExportService(ProgramProvider programProvider) {
        this(programProvider, SecurityConfig.getInstance());
    }

    ExportService(ProgramProvider programProvider, SecurityConfig security) {
        this.programProvider = programProvider;
        this.security = security;
    }

    @McpTool(path = "/export_full_listing", method = "POST",
        description = "Export a complete listing that emits "
            + "every line of every comment, and emits "
            + "every cross-reference rather than the first twenty-one, plus each used Ghidra "
            + "equate definition once. Every physical line "
            + "respects column_width; data and operand overflow uses indented continuations, "
            + "while actual comments retain their semicolon prefix. Wrap boundaries, including "
            + "split tokens, are presentation-only. Structures "
            + "and pointer arrays show fields and targets; scalar arrays show all typed "
            + "values in compact rows. Scalar arrays and strings omit duplicate raw hex. "
            + "Only data explicitly marked with the native Ghidra "
            + "property listing.opaque is summarized by type and byte count; mark a whole "
            + "data object with data.setProperty(\"listing.opaque\") in a Ghidra script. "
            + "Undefined uninitialized space is grouped up to the next annotation, code, "
            + "data, memory-block or initialization boundary, with its byte count. "
            + "The export fails without publishing if it cannot emit "
            + "everything it collected. The response reports numeric address operands and "
            + "emitted pointer values targeting named symbols. Comment bodies and references "
            + "are checked against the written file, and a program edit landing mid-export "
            + "fails it too. Existing destinations are refused unless overwrite=true. "
            + "The symbol index is omitted unless include_symbol_index=true.")
    public Response exportFullListing(
            @Param(value = "output_path", source = ParamSource.BODY,
                description = "Destination filesystem path") String outputPath,
            @Param(value = "start", source = ParamSource.BODY, defaultValue = "",
                description = "Inclusive start address; must be supplied with end") String start,
            @Param(value = "end", source = ParamSource.BODY, defaultValue = "",
                description = "Inclusive end address; must be supplied with start") String end,
            @Param(value = "overwrite", source = ParamSource.BODY,
                defaultValue = "false",
                description = "Replace an existing destination after successful export")
                boolean overwrite,
            @Param(value = "include_symbol_index", source = ParamSource.BODY,
                defaultValue = "false", description = "Include the symbol index footer")
                boolean includeSymbolIndex,
            @Param(value = "column_width", source = ParamSource.BODY,
                description = "Required hard line-width limit (" + MIN_COLUMN_WIDTH + ".."
                    + MAX_COLUMN_WIDTH + "). Wrapping preserves all content.",
                schemaFragment = "{\"minimum\":" + MIN_COLUMN_WIDTH
                    + ",\"maximum\":" + MAX_COLUMN_WIDTH + "}")
                int columnWidth,
            @Param(value = "program", defaultValue = "",
                description = "Target program name (omit to use the active program)")
                String programName) {
        if (columnWidth < MIN_COLUMN_WIDTH || columnWidth > MAX_COLUMN_WIDTH) {
            return Response.err("column_width must be between " + MIN_COLUMN_WIDTH
                + " and " + MAX_COLUMN_WIDTH);
        }
        return export(new CompleteListingRunner(columnWidth, includeSymbolIndex), programName, outputPath,
            normalizeOptional(start), normalizeOptional(end), overwrite);
    }

    @McpTool(path = "/export_data_objects", method = "POST",
        description = "Export the complete data-object inventory as JSON. Existing destinations "
            + "are refused unless overwrite=true. The inventory includes defined data, undefined memory gaps, "
            + "labels, comments, opaque markers and recorded references.")
    public Response exportDataObjects(
            @Param(value = "output_path", source = ParamSource.BODY,
                description = "Destination filesystem path")
                String outputPath,
            @Param(value = "overwrite", source = ParamSource.BODY, defaultValue = "false",
                description = "Replace an existing destination after successful export")
                boolean overwrite,
            @Param(value = "program", defaultValue = "",
                description = "Target program name (omit to use the active program)")
                String programName) {
        if (outputPath == null || outputPath.isBlank()) {
            return Response.err("output_path is required");
        }
        Program program = programProvider.resolveProgram(programName);
        if (program == null) {
            return Response.err(programName == null || programName.isBlank()
                ? "No program currently loaded" : "Program not found: " + programName);
        }
        Path destination = security.resolveWithinFileRoot(outputPath);
        if (destination == null) {
            return Response.err("output_path is outside GHIDRA_MCP_FILE_ROOT: " + outputPath);
        }
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            return Response.err("destination parent is not a directory: " + parent);
        }
        if (Files.exists(destination) && !overwrite) {
            return Response.err(destinationExistsMessage(destination));
        }
        Path temporary = siblingTemporaryPath(destination);
        try {
            long modification = program.getModificationNumber();
            JsonObject inventory = new DataObjectInventory(program).collect();
            Files.writeString(temporary,
                new com.google.gson.GsonBuilder().setPrettyPrinting().create().toJson(inventory)
                    + "\n", java.nio.file.StandardOpenOption.CREATE_NEW);
            if (program.getModificationNumber() != modification) {
                return Response.err("program changed during export; nothing was published");
            }
            JsonObject result = new JsonObject();
            result.addProperty("program", program.getName());
            result.addProperty("output_path", destination.toString());
            result.addProperty("bytes_written", Files.size(temporary));
            publish(temporary, destination, overwrite);
            return new Response.Ok(result);
        }
        catch (FileAlreadyExistsException e) {
            return Response.err(destinationExistsMessage(destination));
        }
        catch (Exception e) {
            return Response.err(e.getMessage() != null ? e.getMessage() : e.toString());
        }
        finally {
            try {
                Files.deleteIfExists(temporary);
            }
            catch (IOException ignored) {
                // Best-effort cleanup.
            }
        }
    }

    @McpTool(path = "/export_program_snapshot", method = "POST",
        description = "Export program memory blocks and bytes, symbols, references, instructions, "
            + "instruction comments and opaque markers as JSON. Existing destinations are refused "
            + "unless overwrite=true.")
    public Response exportProgramSnapshot(
            @Param(value = "output_path", source = ParamSource.BODY,
                description = "Destination filesystem path") String outputPath,
            @Param(value = "overwrite", source = ParamSource.BODY, defaultValue = "false",
                description = "Replace an existing destination after successful export")
                boolean overwrite,
            @Param(value = "program", defaultValue = "",
                description = "Target program name (omit to use the active program)")
                String programName) {
        if (outputPath == null || outputPath.isBlank()) {
            return Response.err("output_path is required");
        }
        Program program = programProvider.resolveProgram(programName);
        if (program == null) {
            return Response.err(programName == null || programName.isBlank()
                ? "No program currently loaded" : "Program not found: " + programName);
        }
        Path destination = security.resolveWithinFileRoot(outputPath);
        if (destination == null) {
            return Response.err("output_path is outside GHIDRA_MCP_FILE_ROOT: " + outputPath);
        }
        Path parent = destination.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            return Response.err("destination parent is not a directory: " + parent);
        }
        if (Files.exists(destination) && !overwrite) {
            return Response.err(destinationExistsMessage(destination));
        }
        Path temporary = siblingTemporaryPath(destination);
        try {
            long modification = program.getModificationNumber();
            JsonObject snapshot = ProgramSnapshot.collect(program);
            Files.writeString(temporary,
                new com.google.gson.GsonBuilder().setPrettyPrinting().create().toJson(snapshot)
                    + "\n", java.nio.file.StandardOpenOption.CREATE_NEW);
            if (program.getModificationNumber() != modification) {
                return Response.err("program changed during export; nothing was published");
            }
            JsonObject result = new JsonObject();
            result.addProperty("output_path", destination.toString());
            for (String section : new String[] {"blocks", "symbols", "references", "instructions", "opaque"}) {
                result.addProperty(section, snapshot.getAsJsonArray(section).size());
            }
            publish(temporary, destination, overwrite);
            return new Response.Ok(result);
        }
        catch (FileAlreadyExistsException e) {
            return Response.err(destinationExistsMessage(destination));
        }
        catch (Exception e) {
            return Response.err(e.getMessage() != null ? e.getMessage() : e.toString());
        }
        finally {
            try {
                Files.deleteIfExists(temporary);
            }
            catch (IOException ignored) {
                // Best-effort cleanup.
            }
        }
    }

    private Response export(CompleteListingRunner runner, String programName, String outputPath,
            String start, String end, boolean overwrite) {
        if (outputPath == null || outputPath.isBlank()) {
            return Response.err("output_path is required");
        }

        Program program = programProvider.resolveProgram(programName);
        if (program == null) {
            return Response.err(programName == null || programName.isBlank()
                ? "No program currently loaded"
                : "Program not found: " + programName);
        }

        boolean hasStart = start != null;
        boolean hasEnd = end != null;
        if (hasStart != hasEnd) {
            return Response.err("start and end must be supplied together");
        }

        AddressSetView selection;
        if (hasStart) {
            Address startAddress = ServiceUtils.parseAddress(program, start);
            if (startAddress == null) {
                return Response.err("Invalid start address: " + usefulParseError(start));
            }
            Address endAddress = ServiceUtils.parseAddress(program, end);
            if (endAddress == null) {
                return Response.err("Invalid end address: " + usefulParseError(end));
            }
            if (!startAddress.getAddressSpace().equals(endAddress.getAddressSpace())) {
                return Response.err("start and end must be in the same address space");
            }
            if (startAddress.compareTo(endAddress) > 0) {
                return Response.err("start must not be after end");
            }
            AddressSet boundedSelection = new AddressSet(startAddress, endAddress);
            if (!program.getMemory().contains(boundedSelection)) {
                return Response.err(
                    "bounded export range must be entirely contained in program memory");
            }
            selection = boundedSelection;
        }
        else {
            selection = program.getMemory();
        }

        Path destination = security.resolveWithinFileRoot(outputPath);
        if (destination == null) {
            return Response.err(
                "output_path is outside GHIDRA_MCP_FILE_ROOT: " + outputPath);
        }

        Path parent = destination.getParent();
        if (parent == null || !Files.exists(parent)) {
            return Response.err("destination parent directory does not exist: " + parent);
        }
        if (!Files.isDirectory(parent)) {
            return Response.err("destination parent is not a directory: " + parent);
        }
        if (Files.exists(destination) && !overwrite) {
            return Response.err(destinationExistsMessage(destination));
        }

        Path temporary = siblingTemporaryPath(destination);
        boolean published = false;
        try {
            Files.createFile(temporary);
            boolean exported = runner.export(temporary.toFile(), program, selection,
                TaskMonitor.DUMMY);
            if (!exported) {
                return Response.err(exportFailureMessage(
                    CompleteListingWriter.class.getName() + " returned false",
                    runner.diagnostic()));
            }

            long bytesWritten = Files.size(temporary);
            Response.Ok result = buildExportResult(program, destination, start, end,
                selection, bytesWritten, CompleteListingWriter.class.getName());
            mergeReport(result, runner.report());
            publish(temporary, destination, overwrite);
            published = true;
            return result;
        }
        catch (FileAlreadyExistsException e) {
            return Response.err(destinationExistsMessage(destination));
        }
        catch (IOException | RuntimeException e) {
            String message = e.getMessage() != null ? e.getMessage() : e.toString();
            return Response.err(exportFailureMessage(message, runner.diagnostic()));
        }
        finally {
            if (!published) {
                try {
                    Files.deleteIfExists(temporary);
                }
                catch (IOException ignored) {
                    // Best-effort cleanup after a failed export or publication.
                }
            }
        }
    }

    private static String normalizeOptional(String value) {
        return value == null || value.isBlank() ? null : value;
    }

    private static String usefulParseError(String requested) {
        String detail = ServiceUtils.getLastParseError();
        return detail != null && !detail.isBlank() ? detail : requested;
    }

    static String destinationExistsMessage(Path destination) {
        return "destination already exists; set overwrite=true to replace it: " + destination;
    }

    static Path siblingTemporaryPath(Path destination) {
        String name = destination.getFileName().toString();
        return destination.resolveSibling("." + name + ".tmp-" + UUID.randomUUID());
    }

    static void publish(Path temporary, Path destination, boolean overwrite)
            throws IOException {
        if (!overwrite) {
            try {
                // createLink is an atomic fail-if-present publication primitive:
                // the complete sibling temp becomes visible at destination only
                // when destination does not already exist.
                Files.createLink(destination, temporary);
            }
            catch (UnsupportedOperationException e) {
                throw new IOException(
                    "safe no-overwrite publication is not supported by this filesystem", e);
            }
            try {
                Files.deleteIfExists(temporary);
            }
            catch (IOException firstFailure) {
                try {
                    Files.deleteIfExists(temporary);
                }
                catch (IOException ignored) {
                    // Destination already names the complete file. Cleanup is
                    // best-effort and has now been attempted twice.
                }
            }
            return;
        }

        Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING);
    }

    private static Response.Ok buildExportResult(Program program, Path destination,
            String requestedStart, String requestedEnd, AddressSetView selection,
            long bytesWritten, String exporterName) {
        JsonObject result = new JsonObject();
        result.addProperty("program", program.getName());
        result.addProperty("output_path", destination.toString());
        if (requestedStart != null) {
            result.addProperty("start", requestedStart);
        }
        else {
            result.add("start", JsonNull.INSTANCE);
        }
        if (requestedEnd != null) {
            result.addProperty("end", requestedEnd);
        }
        else {
            result.add("end", JsonNull.INSTANCE);
        }
        result.add("ranges", ranges(selection));
        result.addProperty("bytes_written", bytesWritten);
        result.addProperty("exporter", exporterName);
        return new Response.Ok(result);
    }

    /**
     * Adds the complete listing writer's audit fields to the result.
     */
    private static void mergeReport(Response.Ok result, Map<String, Object> report) {
        if (report.isEmpty() || !(result.data() instanceof JsonObject data)) {
            return;
        }
        for (Map.Entry<String, Object> entry : report.entrySet()) {
            data.add(entry.getKey(), OUTPUT_GSON.toJsonTree(entry.getValue()));
        }
    }

    private static JsonArray ranges(AddressSetView selection) {
        JsonArray result = new JsonArray();
        for (AddressRange range : selection) {
            JsonObject item = new JsonObject();
            item.addProperty("start", range.getMinAddress().toString());
            item.addProperty("end", range.getMaxAddress().toString());
            result.add(item);
        }
        return result;
    }

    private static String exportFailureMessage(String primary, String diagnostic) {
        if (diagnostic == null || diagnostic.isBlank()) {
            return primary;
        }
        return primary + ": " + diagnostic.strip();
    }
}
