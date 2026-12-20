package com.xebyte.core;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.xebyte.core.ListingRangeService.CommentRecord;
import com.xebyte.core.ListingRangeService.LabelRecord;
import com.xebyte.core.ListingRangeService.RangeIndex;
import com.xebyte.core.ListingRangeService.UnitMetadata;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.SignedByteDataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.UnsignedCharDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CodeUnitFormat;
import ghidra.program.model.listing.CodeUnitFormatOptions;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Equate;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.app.util.template.TemplateSimplifier;

/**
 * Renders typed data values and complete annotations, summarizing explicitly opaque data.
 *
 * <p>Ghidra's {@code AsciiExporter} loses material four ways: {@code clip()} on
 * width-constrained fields, a hardcoded six-line ceiling on EOL comments, a hardcoded
 * twenty-one direct reference ceiling, and stack-variable widths its option list never
 * publishes. Measured on a real 6502 program, a whole-program Ascii export clipped 1164
 * lines and dropped 7 of the 28 references to one address behind an {@code XREF[21]} header
 * that misreported the total.
 *
 * <p>Annotations are never clipped. Data marked opaque has an explicit byte-count summary;
 * other arrays retain their typed values. Uninitialized space is grouped at meaningful boundaries.
 * Every physical line respects the requested column width; data and operand continuations are
 * indented, while actual comments retain their comment prefix. The read-back audit unfolds them.
 *
 * <p>Annotation gathering is delegated to {@link RangeIndex}, which is driven from
 * {@code getCommentAddressIterator}, {@code getReferenceSourceIterator} and
 * {@code getReferenceDestinationIterator}. Those enumerate every annotated address including
 * offcut positions inside a multi-byte instruction, which a naive walk over code-unit start
 * addresses would miss.
 */
final class CompleteListingWriter {

    /** Initialized bytes without a defined code or data unit remain visible. */
    private static final int UNDEFINED_RUN_LIMIT = 16;
    static final String OPAQUE_DATA_PROPERTY = "listing.opaque";
    private static final int NUMERIC_ADDRESS_CANDIDATE_LIMIT = 100;

    /**
     * Per-unit incoming-reference budget handed to {@link RangeIndex#collectMetadata}, which
     * pre-sizes a list of this length. Chosen well above anything observed (28 on the real
     * program) while staying cheap to allocate for every code unit; when a unit does exceed
     * it, {@link #incomingReferences} refetches that unit without a limit rather than
     * dropping the tail.
     */
    private static final int INCOMING_BUDGET = 64;

    private static final String ADDRESS_INDENT = "                ";
    private static final String COMMENT_CONTINUATION = "; ";
    private static final String DATA_CONTINUATION = "  ";

    private final Program program;
    private final int columnWidth;
    private final CodeUnitFormat format;
    private final ReferenceManager references;

    private final Map<CommentType, Integer> collectedComments =
        new EnumMap<>(CommentType.class);
    private final Map<CommentType, Integer> emittedComments =
        new EnumMap<>(CommentType.class);
    /** Each range the walk was asked to cover, and the last address it actually reached. */
    private final Map<Address, Address> requiredCoverage = new java.util.LinkedHashMap<>();
    private final Map<Address, Address> coverageReached = new java.util.LinkedHashMap<>();

    /** Authored comment body lines that must appear in the artifact, with their multiplicity. */
    private final Map<String, Integer> expectedCommentLines = new java.util.LinkedHashMap<>();
    /** Reference tokens that must appear in the artifact, with their multiplicity. */
    private final Map<String, Integer> expectedReferenceTokens = new java.util.LinkedHashMap<>();
    private final Set<String> expectedEquateDefinitions = new LinkedHashSet<>();
    private final List<Map<String, Object>> numericAddressCandidates = new ArrayList<>();
    private int numericAddressCandidateCount;

    private BitSet wrappedContinuationLines = new BitSet();
    private BitSet wordWrapContinuationLines = new BitSet();
    private BitSet commentContinuationLines = new BitSet();
    private int physicalLineCount;

    private int collectedLabels;
    private int emittedLabels;
    private int collectedReferences;
    private int emittedReferences;
    private int codeUnits;

    CompleteListingWriter(Program program, int columnWidth) {
        if (columnWidth < 40 || columnWidth > 500) {
            throw new IllegalArgumentException("column width must be between 40 and 500");
        }
        this.program = program;
        this.columnWidth = columnWidth;
        this.references = program.getReferenceManager();
        // The same options Ghidra's own exporter uses. ShowBlockName.NON_LOCAL is
        // load-bearing on programs with overlay spaces: an operand reaching into an overlay
        // must stay block-qualified. getDefaultOperandRepresentation would render a bare
        // address instead of the symbol, which is why operand_text is not reused here.
        // The simplifier must be non-null and disabled, exactly as Ghidra's exporter builds
        // it: CodeUnitFormatOptions.simplifyTemplate dereferences it unconditionally, so
        // passing null throws as soon as an operand resolves to a symbol — the common case,
        // and guaranteed for an operand reaching into an overlay.
        TemplateSimplifier simplifier = new TemplateSimplifier();
        simplifier.setEnabled(false);
        this.format = new CodeUnitFormat(new CodeUnitFormatOptions(
            CodeUnitFormatOptions.ShowBlockName.NON_LOCAL,
            CodeUnitFormatOptions.ShowNamespace.NON_LOCAL,
            null, true, true, true, true, true, true, true, simplifier));
    }

    /** Renders every range of {@code selection}, in address order. */
    void write(PrintWriter destination, AddressSetView selection, boolean includeSymbolIndex) {
        WidthLimitedWriter out = new WidthLimitedWriter(destination, columnWidth);
        AddressSet rendered = snapped(selection);
        writeHeader(out, selection);
        writeEquates(out, rendered);
        for (AddressRange range : rendered) {
            writeRange(out, range.getMinAddress(), range.getMaxAddress());
        }
        if (includeSymbolIndex) writeSymbolIndex(out, selection);
        out.flush();
        wrappedContinuationLines = out.wrappedContinuationLines();
        wordWrapContinuationLines = out.wordWrapContinuationLines();
        commentContinuationLines = out.commentContinuationLines();
        physicalLineCount = out.physicalLineCount();
    }

    private void writeHeader(WidthLimitedWriter out, AddressSetView selection) {
        out.println(";" + "=".repeat(78));
        out.println("; " + program.getName());
        out.println(";" + "-".repeat(78));
        out.println("; language:      " + program.getLanguageID());
        out.println("; compiler:      " + program.getCompilerSpec().getCompilerSpecID());
        out.println("; image base:    " + program.getImageBase());
        // Ghidra stores the literal string "unknown" when a hash was never computed;
        // printing that is noise, so the line is omitted instead.
        String sha256 = program.getExecutableSHA256();
        if (sha256 != null && !sha256.isBlank() && !"unknown".equals(sha256)) {
            out.println("; sha256:        " + sha256);
        }
        String md5 = program.getExecutableMD5();
        if (md5 != null && !md5.isBlank() && !"unknown".equals(md5)) {
            out.println("; md5:           " + md5);
        }
        // Deliberately no export timestamp: repeated exports of an unchanged program stay
        // byte-identical, so the artifact can be diffed between revisions.
        for (AddressRange range : selection) {
            out.println("; range:         " + range.getMinAddress()
                + " - " + range.getMaxAddress());
        }
        out.println(";" + "-".repeat(78));
        for (MemoryBlock block : program.getMemory().getBlocks()) {
            out.println("; block " + pad(block.getName(), 20)
                + block.getStart() + " - " + block.getEnd()
                + "  " + (block.isRead() ? "r" : "-")
                + (block.isWrite() ? "w" : "-")
                + (block.isExecute() ? "x" : "-")
                + (block.isInitialized() ? "  initialized" : "  uninitialized")
                + (block.isOverlay() ? "  overlay" : ""));
        }
        out.println(";" + "=".repeat(78));
        out.println();
    }

    private AddressSet snapped(AddressSetView selection) {
        AddressSet rendered = new AddressSet();
        for (AddressRange range : selection) {
            rendered.add(
                containingBound(range.getMinAddress(), true),
                containingBound(range.getMaxAddress(), false));
        }
        return rendered;
    }

    private void writeEquates(WidthLimitedWriter out, AddressSetView rendered) {
        Map<String, Equate> used = new java.util.TreeMap<>();
        ghidra.program.model.address.AddressIterator addresses =
            program.getEquateTable().getEquateAddresses(rendered);
        while (addresses.hasNext()) {
            Address address = addresses.next();
            for (Equate equate : program.getEquateTable().getEquates(address)) {
                boolean operandReference = equate.getReferences(address).stream()
                    .anyMatch(reference -> reference.getOpIndex() >= 0);
                if (!operandReference) {
                    continue;
                }
                if (!equate.isValidUUID()) {
                    throw new IncompleteListingException(
                        "invalid enum equate at " + address + ": " + equate.getName());
                }
                String name = equate.getDisplayName();
                Equate previous = used.putIfAbsent(name, equate);
                if (previous != null && previous.getValue() != equate.getValue()) {
                    throw new IncompleteListingException(
                        "equate display name " + name + " has conflicting values");
                }
            }
        }
        if (used.isEmpty()) {
            return;
        }
        out.println("; equates");
        for (Equate equate : used.values()) {
            String definition = equate.getDisplayName() + " equ " + equate.getDisplayValue();
            expectedEquateDefinitions.add(definition);
            out.println(definition);
        }
        out.println();
    }

    private void writeRange(WidthLimitedWriter out, Address rangeStart, Address rangeEnd) {
        requiredCoverage.put(rangeStart, rangeEnd);
        RangeIndex index = RangeIndex.build(program, rangeStart, rangeEnd);
        Address current = rangeStart;
        while (current != null && current.compareTo(rangeEnd) <= 0) {
            CodeUnit existing = index.codeUnitAt(current);
            Address unitEnd;
            UnitMetadata metadata;
            if (existing != null) {
                unitEnd = existing.getMaxAddress();
                if (unitEnd.compareTo(rangeEnd) > 0) {
                    unitEnd = rangeEnd;
                }
                metadata = index.collectMetadata(current, unitEnd, INCOMING_BUDGET);
            }
            else {
                // Advance the annotation streams past this address before looking for the
                // next boundary, as ListingRangeService does for undefined units.
                metadata = index.collectMetadata(current, current, INCOMING_BUDGET);
                if (index.initialized(current)) {
                    unitEnd = index.undefinedEnd(current, UNDEFINED_RUN_LIMIT);
                }
                else {
                    unitEnd = index.undefinedEnd(current);
                    Address blockEnd = index.memory().getBlock(current).getEnd();
                    if (blockEnd.compareTo(unitEnd) < 0) {
                        unitEnd = blockEnd;
                    }
                }
            }
            writeUnit(out, existing, current, unitEnd, metadata, index);
            codeUnits++;
            coverageReached.put(rangeStart, unitEnd);
            current = unitEnd.equals(rangeEnd) ? null : next(unitEnd);
        }
    }

    /**
     * The containing code unit's bound, or the address itself where nothing is defined.
     *
     * @param start true for the unit's first address, false for its last
     */
    private Address containingBound(Address requested, boolean start) {
        CodeUnit containing = program.getListing().getCodeUnitContaining(requested);
        if (containing == null) {
            return requested;
        }
        return start ? containing.getMinAddress() : containing.getMaxAddress();
    }

    private void writeUnit(WidthLimitedWriter out, CodeUnit existing, Address start, Address end,
            UnitMetadata metadata, RangeIndex index) {
        tally(metadata);

        writeComments(out, metadata, CommentType.PLATE, true, start);
        writeComments(out, metadata, CommentType.PRE, false, start);
        writeLabelsAndFunction(out, metadata, start);
        writeCrossReferences(out, start, end, metadata);

        writeCodeLine(out, existing, start, end, index, metadata);
        if (existing instanceof Data data) {
            writeDataComponents(out, data, 1);
        }

        writeComments(out, metadata, CommentType.POST, false, start);
        writeComments(out, metadata, CommentType.REPEATABLE, false, start);
    }

    private void writeComments(WidthLimitedWriter out, UnitMetadata metadata, CommentType type,
            boolean boxed, Address unitStart) {
        String indent = boxed ? "" : ADDRESS_INDENT;
        String border = ";" + "*".repeat(Math.min(70, columnWidth - 1));
        for (CommentRecord comment : metadata.comments()) {
            if (comment.type() != type) {
                continue;
            }
            // Offcut is relative to the unit start, not to the unit's other comments: a unit
            // whose only comment sits at an interior address is still offcut.
            boolean offcut = !comment.address().equals(unitStart);
            if (boxed) {
                out.println(border);
            }
            for (String line : bodyLines(comment.text())) {
                String body =
                    (offcut ? "[offcut " + comment.address() + "] " : "") + line;
                out.println(rstrip(indent + "; " + body));
            }
            if (boxed) {
                out.println(border);
            }
            emittedComments.merge(type, 1, Integer::sum);
        }
    }

    private void writeLabelsAndFunction(WidthLimitedWriter out, UnitMetadata metadata,
            Address start) {
        for (LabelRecord label : metadata.labels()) {
            String qualified = "Global".equals(label.namespace())
                ? label.name()
                : label.namespace() + "::" + label.name();
            String suffix = label.primary() ? "" : "  ; secondary";
            String offcut = label.address().equals(start)
                ? "" : "  ; offcut at " + label.address();
            out.println(qualified + ":" + suffix + offcut,
                suffix.isEmpty() && offcut.isEmpty() ? -1 : qualified.length() + 3);
            emittedLabels++;
        }

        Function function = program.getFunctionManager().getFunctionAt(start);
        if (function != null) {
            out.println(rstrip(
                ADDRESS_INDENT + "; function: " + function.getPrototypeString(true, true)));
            for (Variable parameter : function.getParameters()) {
                writeVariable(out, "param", parameter);
            }
            for (Variable local : function.getLocalVariables()) {
                writeVariable(out, "local", local);
            }
        }
    }

    private void writeVariable(WidthLimitedWriter out, String role, Variable variable) {
        String definition = ADDRESS_INDENT + ";   " + role + "  " + variableText(variable);
        String comment = variable.getComment();
        if (comment == null || rstrip(comment).isEmpty()) {
            out.println(rstrip(definition));
            return;
        }

        String firstPrefix = definition + "  ; ";
        // Keep continuation text in assembly comments and aligned with the first line.
        String continuation = ADDRESS_INDENT + ";"
            + " ".repeat(firstPrefix.length() - ADDRESS_INDENT.length() - 1);
        String[] lines = bodyLines(comment);
        for (int index = 0; index < lines.length; index++) {
            out.println(rstrip((index == 0 ? firstPrefix : continuation) + lines[index]));
        }
    }

    private String variableText(Variable variable) {
        // Full text: AsciiExporter clips these fields at 15/15/8 characters.
        DataType type = variable.getDataType();
        return variable.getName()
            + " : " + (type == null ? "?" : type.getDisplayName())
            + " @ " + variable.getVariableStorage();
    }

    private void writeCrossReferences(WidthLimitedWriter out, Address start, Address end,
            UnitMetadata metadata) {
        List<Reference> direct = new ArrayList<>();
        List<Reference> offcut = new ArrayList<>();
        for (Reference reference : incomingReferences(start, end)) {
            if (reference.getToAddress().equals(start)) {
                direct.add(reference);
            }
            else {
                offcut.add(reference);
            }
        }
        writeReferenceGroup(out, "XREF", direct, false);
        writeReferenceGroup(out, "XREF offcut", offcut, false);
        // Outgoing too: a listing that names only who points here still drops half the graph.
        // Already gathered by collectMetadata, so this costs nothing extra to emit.
        List<Reference> outgoing = new ArrayList<>(metadata.outgoing());
        outgoing.sort(Comparator
            .comparing((Reference reference) -> reference.getFromAddress())
            .thenComparing(Reference::getToAddress));
        collectedReferences += outgoing.size();
        expect(outgoing, true);
        writeReferenceGroup(out, "XREF to", outgoing, true);
    }

    /**
     * Every reference into {@code [start, end]}, with no ceiling. Ghidra's exporter stops at
     * twenty-one and reports that count as the total.
     */
    private List<Reference> incomingReferences(Address start, Address end) {
        List<Reference> collected = new ArrayList<>();
        Address at = start;
        while (at != null && at.compareTo(end) <= 0) {
            if (references.hasReferencesTo(at)) {
                for (Reference reference : references.getReferencesTo(at)) {
                    collected.add(reference);
                }
            }
            at = at.equals(end) ? null : next(at);
        }
        collected.sort(Comparator
            .comparing((Reference reference) -> reference.getToAddress())
            .thenComparing(Reference::getFromAddress));
        collectedReferences += collected.size();
        expect(collected, false);
        return collected;
    }

    /** Records the artifact tokens these references must produce. */
    private void expect(List<Reference> group, boolean outgoing) {
        for (Reference reference : group) {
            expectedReferenceTokens.merge(referenceToken(reference, outgoing), 1, Integer::sum);
        }
    }

    private String referenceToken(Reference reference, boolean outgoing) {
        Address endpoint = outgoing ? reference.getToAddress() : reference.getFromAddress();
        return endpoint + "(" + abbreviate(reference) + ")";
    }

    private void writeReferenceGroup(WidthLimitedWriter out, String heading,
            List<Reference> group, boolean outgoing) {
        if (group.isEmpty()) {
            return;
        }
        String label = ADDRESS_INDENT + "; " + heading + "[" + group.size() + "]: ";
        String continuation = " ".repeat(label.length());
        StringBuilder line = new StringBuilder(label);
        boolean first = true;
        for (Reference reference : group) {
            String item = referenceToken(reference, outgoing);
            if (!first && line.length() + item.length() + 3 > columnWidth) {
                // Trailing comma before the break, so a wrapped list still reads as a list.
                out.println(line.append(",").toString(), 0);
                line = new StringBuilder(continuation);
            }
            else if (!first) {
                line.append(", ");
            }
            line.append(item);
            emittedReferences++;
            first = false;
        }
        out.println(line.toString(), 0);
    }

    private String abbreviate(Reference reference) {
        if (reference.getReferenceType().isCall()) {
            return "c";
        }
        if (reference.getReferenceType().isJump()) {
            return "j";
        }
        // Read-write must be tested before either half, or it reports as write-only and the
        // listing loses the distinction Ghidra's own export shows as (RW).
        boolean read = reference.getReferenceType().isRead();
        boolean write = reference.getReferenceType().isWrite();
        if (read && write) {
            return "RW";
        }
        if (write) {
            return "W";
        }
        if (read) {
            return "R";
        }
        return "*";
    }

    private void writeCodeLine(WidthLimitedWriter out, CodeUnit existing, Address start,
            Address end,
            RangeIndex index, UnitMetadata metadata) {
        StringBuilder line = new StringBuilder();
        line.append(pad(start.toString(), 16));
        line.append(pad(bytesText(existing, start, end, index), 26));

        if (existing instanceof Instruction instruction) {
            line.append(pad(instruction.getMnemonicString(), 10));
            line.append(operandText(instruction));
        }
        else if (existing instanceof Data data) {
            line.append(pad(data.getDataType().getDisplayName(), 10));
            line.append(valueText(data));
        }
        else {
            line.append(pad("??", 10));
            line.append(undefinedText(start, end, index));
        }

        List<String> eol = eolLines(metadata, start);
        if (eol.isEmpty()) {
            out.println(rstrip(line.toString()));
            return;
        }
        int commentColumn = Math.max(line.length() + 2, 58);
        out.println(rstrip(pad(line.toString(), commentColumn) + "; " + eol.get(0)),
            commentColumn);
        for (int index2 = 1; index2 < eol.size(); index2++) {
            out.println(rstrip("; " + eol.get(index2)));
        }
    }

    /**
     * Emits structure fields and pointer-array entries, recursing into nested objects.
     * Scalar arrays are already rendered as values on their parent's row; opaque data is summarized.
     *
     * <p>A structure's own {@code getDefaultValueRepresentation()} is empty, so without this
     * the unit contributes a type name and no content at all: field names, component types and
     * component values are absent. This mirrors {@code ProgramTextWriter.processSubData},
     * including its {@code |_} prefix and three-space indent per level, so a reader used to
     * Ghidra's export recognises the shape.
     */
    private void writeDataComponents(WidthLimitedWriter out, Data data, int depth) {
        if (data.hasProperty(OPAQUE_DATA_PROPERTY) || isScalarArray(data)) {
            return;
        }
        int components = data.getNumComponents();
        for (int index = 0; index < components; index++) {
            Data component = component(data, index);
            StringBuilder line = new StringBuilder();
            line.append(pad(" ".repeat(depth * 3) + "|_" + component.getMinAddress(), 16));
            line.append(pad(component.getFieldName(), 26));
            line.append(pad(component.getDataType().getDisplayName(), 10));
            line.append(valueText(component));
            out.println(rstrip(line.toString()));

            writeDataComponents(out, component, depth + 1);
        }
    }

    private static boolean isByteArray(Data data) {
        if (!(data.getBaseDataType() instanceof Array array)) {
            return false;
        }
        DataType element = array.getDataType();
        if (element instanceof TypeDef alias) {
            element = alias.getBaseDataType();
        }
        return element.getLength() == 1 && (element instanceof ByteDataType
            || element instanceof SignedByteDataType || element instanceof UnsignedCharDataType);
    }

    private static boolean isScalarArray(Data data) {
        if (!data.isArray() || data.getNumComponents() == 0) {
            return false;
        }
        Data element = component(data, 0);
        return element.getNumComponents() == 0 && !element.isPointer();
    }

    private static Data component(Data data, int index) {
        Data component = data.getComponent(index);
        if (component == null) {
            throw new IncompleteListingException("component " + index + " of "
                + data.getNumComponents() + " at " + data.getMinAddress()
                + " disappeared while rendering; the program changed mid-export");
        }
        return component;
    }

    /**
     * A data unit's value. Through {@link CodeUnitFormat}, not
     * {@code getDefaultValueRepresentation}: the latter renders a pointer or vector numerically
     * even where a symbol (including an overlay-qualified one) exists for its target. Falls
     * back for the units the format renders as nothing, such as a structure itself.
     */
    private String valueText(Data data) {
        if (data.hasProperty(OPAQUE_DATA_PROPERTY)) {
            return "opaque (" + data.getLength() + " bytes)";
        }
        boolean byteArray = isByteArray(data);
        if (isScalarArray(data) && (byteArray || !data.hasStringValue())) {
            List<String> values = new ArrayList<>(data.getNumComponents());
            for (int index = 0; index < data.getNumComponents(); index++) {
                Data element = component(data, index);
                if (byteArray && element.getValue() instanceof Character character) {
                    values.add(Integer.toHexString(character).toUpperCase(java.util.Locale.ROOT) + "h");
                } else {
                    values.add(valueText(element));
                }
            }
            return "{" + String.join(", ", values) + "}";
        }
        if (data.getValue() instanceof Address target) {
            recordUnreferencedSymbol(data, 0, new Object[] { target });
        }
        String rendered = format.getOperandRepresentationString(data, 0);
        return rendered == null || rendered.isBlank()
            ? data.getDefaultValueRepresentation() : rendered;
    }

    /**
     * Every authored EOL line, in order. AsciiExporter stops after six.
     *
     * <p>EOL comments do not pass through {@link #writeComments}, so the offcut marker has to
     * be applied here too: without it an EOL comment attached to an interior address is
     * rendered as though the unit itself carried it.
     */
    private List<String> eolLines(UnitMetadata metadata, Address unitStart) {
        List<String> lines = new ArrayList<>();
        for (CommentRecord comment : metadata.comments()) {
            if (comment.type() != CommentType.EOL) {
                continue;
            }
            String prefix = comment.address().equals(unitStart)
                ? "" : "[offcut " + comment.address() + "] ";
            for (String line : bodyLines(comment.text())) {
                lines.add(prefix + line);
            }
            emittedComments.merge(CommentType.EOL, 1, Integer::sum);
        }
        return lines;
    }

    private String bytesText(CodeUnit existing, Address start, Address end,
            RangeIndex index) {
        if (!index.initialized(start, end)) {
            return "";
        }
        if (existing instanceof Data data && data.hasProperty(OPAQUE_DATA_PROPERTY)) {
            return "";
        }
        int length = (int) (end.subtract(start) + 1);
        byte[] bytes = new byte[length];
        int read;
        try {
            read = index.memory().getBytes(start, bytes);
        }
        catch (Exception e) {
            // Never swallow this. Returning an empty byte field would publish a listing
            // that is missing bytes while every completeness counter still agreed.
            throw new IncompleteListingException(
                "could not read bytes at " + start + ": "
                    + (e.getMessage() == null ? e.toString() : e.getMessage()));
        }
        if (read != length) {
            // A short read would otherwise be padded with the array's zero tail and emitted
            // as though those were real bytes.
            throw new IncompleteListingException("short read at " + start + ": got "
                + read + " of " + length + " bytes");
        }
        // Structure fields need not cover alignment padding, including inside arrays.
        if (existing instanceof Data data && (data.hasStringValue() || isScalarArray(data))) {
            return "";
        }
        StringBuilder hex = new StringBuilder(length * 2);
        for (byte value : bytes) {
            hex.append(String.format("%02x", value));
        }
        return hex.toString();
    }

    /**
     * Signals that the listing could not be rendered in full. The runner turns this into a
     * failed export, so nothing is published; the alternative is a file that looks complete.
     */
    static final class IncompleteListingException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        IncompleteListingException(String message) {
            super(message);
        }
    }

    private String undefinedText(Address start, Address end, RangeIndex index) {
        if (!index.initialized(start, end)) {
            long length = end.subtract(start) + 1;
            return "uninitialized (" + length + (length == 1 ? " byte)" : " bytes)");
        }
        return "undefined";
    }

    private String operandText(Instruction instruction) {
        StringBuilder operands = new StringBuilder();
        for (int index = 0; index < instruction.getNumOperands(); index++) {
            recordUnreferencedSymbol(instruction, index, instruction.getOpObjects(index));
            if (index > 0) {
                operands.append(",");
            }
            operands.append(format.getOperandRepresentationString(instruction, index));
        }
        return operands.toString();
    }

    /** Finds exact named targets that Ghidra would otherwise render numerically. */
    private void recordUnreferencedSymbol(CodeUnit unit, int operandIndex,
            Object[] operands) {
        if (operands == null) {
            return;
        }
        Reference primary = unit.getPrimaryReference(operandIndex);
        for (Object element : operands) {
            if (element instanceof Address target && target.isMemoryAddress()) {
                Symbol symbol = namedSymbol(target);
                boolean rendered = unit instanceof Data ? primary != null : matches(primary, target);
                if (!rendered && symbol != null) {
                    numericAddressCandidateCount++;
                    if (numericAddressCandidates.size() < NUMERIC_ADDRESS_CANDIDATE_LIMIT) {
                        Map<String, Object> candidate = new java.util.LinkedHashMap<>();
                        candidate.put("kind", unit instanceof Data
                            ? "data_value" : "instruction_operand");
                        candidate.put("address", unit.getMinAddress().toString());
                        if (!(unit instanceof Data)) {
                            candidate.put("operand_index", operandIndex);
                        }
                        candidate.put("target", target.toString());
                        candidate.put("symbol", symbol.getName());
                        numericAddressCandidates.add(candidate);
                    }
                }
            }
        }
    }

    private static boolean matches(Reference reference, Address target) {
        return reference != null && reference.isMemoryReference() && target != null
            && reference.getToAddress().getPhysicalAddress().equals(target.getPhysicalAddress());
    }

    private Symbol namedSymbol(Address target) {
        Symbol primary = program.getSymbolTable().getPrimarySymbol(target);
        if (primary != null && primary.getSource() != SourceType.DEFAULT) {
            return primary;
        }
        for (Symbol symbol : program.getSymbolTable().getSymbols(target)) {
            if (symbol.getSource() != SourceType.DEFAULT) {
                return symbol;
            }
        }
        return null;
    }

    private void writeSymbolIndex(WidthLimitedWriter out, AddressSetView selection) {
        Set<String> entries = new LinkedHashSet<>();
        List<Symbol> symbols = new ArrayList<>();
        for (Symbol symbol : program.getSymbolTable().getAllSymbols(true)) {
            if (selection.contains(symbol.getAddress())) {
                symbols.add(symbol);
            }
        }
        symbols.sort(Comparator.comparing((Symbol symbol) -> symbol.getName())
            .thenComparing(symbol -> symbol.getAddress().toString()));
        out.println();
        out.println(";" + "=".repeat(78));
        out.println("; symbol index");
        out.println(";" + "=".repeat(78));
        for (Symbol symbol : symbols) {
            entries.add("; " + pad(symbol.getName(), 40) + symbol.getAddress());
        }
        for (String entry : entries) {
            out.println(entry);
        }
    }

    private void tally(UnitMetadata metadata) {
        collectedLabels += metadata.labels().size();
        for (CommentRecord comment : metadata.comments()) {
            collectedComments.merge(comment.type(), 1, Integer::sum);
            for (String line : bodyLines(comment.text())) {
                String body = rstrip(line);
                // isBlank() would misclassify C64 control bytes $1C-$1F as whitespace.
                if (!body.isEmpty()) {
                    expectedCommentLines.merge(body, 1, Integer::sum);
                }
            }
        }
    }

    /**
     * Authored comment text split into lines.
     *
     * <p>The terminators recognised here are exactly the ones {@code BufferedReader} recognises,
     * so a line this writer emits is a line the content audit reads back. A lone carriage
     * return inside a comment would otherwise end a line on readback only, and the audit would
     * report a loss that never happened; it would also corrupt the line it sits on.
     */
    private static String[] bodyLines(String text) {
        return text.split("\r\n|\r|\n", -1);
    }

    /**
     * Emit-side completeness check. Gathering is delegated to already-tested,
     * offcut-correct code, so the realistic remaining defect is a renderer that receives a
     * record and fails to write it. Comment kinds are counted per
     * {@link CommentType#values()}, so a kind added by a future Ghidra release is counted
     * rather than silently skipped.
     *
     * @param emittedLines the artifact's own lines, for the content check
     * @return a description of the shortfall, or null when everything collected was emitted
     */
    String shortfall(java.util.stream.Stream<String> emittedLines) {
        for (CommentType type : CommentType.values()) {
            int collected = collectedComments.getOrDefault(type, 0);
            int emitted = emittedComments.getOrDefault(type, 0);
            if (collected != emitted) {
                return "emitted " + emitted + " of " + collected + " "
                    + type.name().toLowerCase() + " comments";
            }
        }
        if (collectedLabels != emittedLabels) {
            return "emitted " + emittedLabels + " of " + collectedLabels + " labels";
        }
        if (collectedReferences != emittedReferences) {
            return "emitted " + emittedReferences + " of " + collectedReferences
                + " references";
        }
        // Coverage, not just cardinality: without this, an unexpected next() failure ends the
        // walk early and every count still agrees, because uncollected records are also
        // uncounted.
        for (Map.Entry<Address, Address> required : requiredCoverage.entrySet()) {
            Address reached = coverageReached.get(required.getKey());
            if (reached == null || !reached.equals(required.getValue())) {
                return "range " + required.getKey() + " - " + required.getValue()
                    + " stopped at " + (reached == null ? "nothing" : reached);
            }
        }
        List<String> physicalLines = emittedLines.toList();
        if (physicalLines.size() != physicalLineCount) {
            return "artifact has " + physicalLines.size()
                + " lines; expected " + physicalLineCount;
        }
        List<String> logicalLines = new ArrayList<>();
        int lineNumber = 0;
        for (String line : physicalLines) {
            lineNumber++;
            if (line.length() > columnWidth) {
                return "line " + lineNumber + " exceeds column width " + columnWidth
                    + ": " + line.length();
            }
            int lineIndex = lineNumber - 1;
            if (wrappedContinuationLines.get(lineIndex)) {
                if (logicalLines.isEmpty()) {
                    return "orphan wrapped continuation at line " + lineNumber;
                }
                String prefix = commentContinuationLines.get(lineIndex)
                    ? COMMENT_CONTINUATION : DATA_CONTINUATION;
                if (!line.startsWith(prefix)) {
                    return "wrapped continuation marker missing at line " + lineNumber;
                }
                int last = logicalLines.size() - 1;
                int prefixLength = wordWrapContinuationLines.get(lineIndex) ? 1 : 2;
                logicalLines.set(last,
                    logicalLines.get(last) + line.substring(prefixLength));
            }
            else {
                logicalLines.add(line);
            }
        }
        return missingContent(logicalLines.stream());
    }

    /**
     * Looks for every authored comment body line and every reference in the artifact itself.
     *
     * <p>The counts above prove a record was handed to a renderer, not that its text reached the
     * file. A renderer that emits part of a body, a deleted call to the group writer, or a sink
     * that swallows a line all leave every count in agreement — a record is counted as emitted
     * the moment the renderer is entered.
     *
     * <p>Comment bodies are matched as line suffixes rather than by parsing the {@code "; "}
     * introducer out of a line: a data value such as {@code ds "a; b"} contains that sequence,
     * so parsing would pick the wrong offset on exactly the lines that are hardest to check by
     * eye. Candidates are bucketed by last character, which any line ending in a given body
     * shares, so the scan stays proportional to the artifact.
     *
     * @return a description of the first content that did not reach the output, or null
     */
    private String missingContent(java.util.stream.Stream<String> emittedLines) {
        Map<Character, List<String>> byLastCharacter = new java.util.HashMap<>();
        Map<String, Integer> tokens = new java.util.HashMap<>();
        boolean[] referenceContinuation = { false };
        emittedLines.forEach(raw -> {
            String line = rstrip(raw);
            if (line.isEmpty()) {
                referenceContinuation[0] = false;
                return;
            }
            byLastCharacter
                .computeIfAbsent(line.charAt(line.length() - 1), key -> new ArrayList<>())
                .add(line);

            String payload = null;
            if (line.startsWith(ADDRESS_INDENT + "; XREF")) {
                int headingEnd = line.indexOf("]: ");
                if (headingEnd >= 0) {
                    payload = line.substring(headingEnd + 3);
                }
            }
            else if (referenceContinuation[0]) {
                payload = line.stripLeading();
            }
            referenceContinuation[0] = payload != null && payload.endsWith(",");
            if (payload == null) {
                return;
            }
            if (payload.endsWith(",")) {
                payload = payload.substring(0, payload.length() - 1);
            }
            // Address text may itself contain spaces: Ghidra's synthetic external-entry-point
            // source renders as "Entry Point". Commas are the writer's actual token delimiter,
            // including on wrapped continuation lines, so preserve all other characters.
            for (String piece : payload.split(",\\s*")) {
                if (!piece.isEmpty()) {
                    tokens.merge(piece, 1, Integer::sum);
                }
            }
        });

        for (Map.Entry<String, Integer> expected : expectedCommentLines.entrySet()) {
            String body = expected.getKey();
            int found = 0;
            for (String line : byLastCharacter.getOrDefault(
                    body.charAt(body.length() - 1), List.of())) {
                if (line.endsWith(body)) {
                    found++;
                }
            }
            if (found < expected.getValue()) {
                return "comment body line reached the output " + found + " of "
                    + expected.getValue() + " times: \"" + body + "\"";
            }
        }
        for (Map.Entry<String, Integer> expected : expectedReferenceTokens.entrySet()) {
            int found = tokens.getOrDefault(expected.getKey(), 0);
            if (found < expected.getValue()) {
                return "reference " + expected.getKey() + " reached the output "
                    + found + " of " + expected.getValue() + " times";
            }
        }
        for (String expected : expectedEquateDefinitions) {
            if (byLastCharacter.getOrDefault(
                    expected.charAt(expected.length() - 1), List.of()).stream()
                    .noneMatch(expected::equals)) {
                return "equate definition did not reach the output: \"" + expected + "\"";
            }
        }
        return null;
    }

    Map<String, Object> report() {
        Map<String, Object> comments = new java.util.LinkedHashMap<>();
        for (CommentType type : CommentType.values()) {
            comments.put(type.name().toLowerCase(),
                emittedComments.getOrDefault(type, 0));
        }
        Map<String, Object> report = new java.util.LinkedHashMap<>();
        report.put("code_units", codeUnits);
        report.put("labels", emittedLabels);
        report.put("references", emittedReferences);
        report.put("comments", comments);
        report.put("numeric_address_candidates", Map.of(
            "count", numericAddressCandidateCount,
            "returned", numericAddressCandidates.size(),
            "truncated", numericAddressCandidateCount > numericAddressCandidates.size(),
            "items", numericAddressCandidates));
        return report;
    }

    private Address next(Address address) {
        try {
            return address.addNoWrap(1);
        }
        catch (Exception e) {
            return null;
        }
    }

    private static String pad(String value, int width) {
        // Minimum width, never a maximum: an oversized value pushes what follows right
        // instead of being clipped.
        if (value.length() >= width) {
            return value + " ";
        }
        return value + " ".repeat(width - value.length());
    }

    private static String rstrip(String value) {
        int end = value.length();
        while (end > 0 &&
                (value.charAt(end - 1) == ' ' || value.charAt(end - 1) == '\t')) {
            end--;
        }
        return value.substring(0, end);
    }

    /** Enforces the physical line limit without dropping any logical-line characters. */
    private static final class WidthLimitedWriter {
        private final PrintWriter destination;
        private final int width;
        private final BitSet wrappedContinuationLines = new BitSet();
        private final BitSet wordWrapContinuationLines = new BitSet();
        private final BitSet commentContinuationLines = new BitSet();
        private int physicalLineCount;

        WidthLimitedWriter(PrintWriter destination, int width) {
            this.destination = destination;
            this.width = width;
        }

        void println(String value) {
            println(value, value.stripLeading().startsWith(";") ? 0 : -1);
        }

        // Callers supply inline comment boundaries; semicolons inside data values are content.
        void println(String value, int commentStart) {
            if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
                throw new IllegalArgumentException("logical listing line contains a newline");
            }
            if (value.length() <= width) {
                emit(value, false, false, false);
                return;
            }

            String remaining = value;
            String prefix = "";
            boolean continuation = false;
            boolean wordWrapContinuation = false;
            boolean commentContinuation = false;
            while (prefix.length() + remaining.length() > width) {
                int available = width - prefix.length();
                int split = remaining.lastIndexOf(' ', available);
                boolean whitespaceSplit = split > 0;
                if (split <= 0) {
                    split = available;
                }
                else {
                    // Carry an entire space run to the continuation unless that would leave a
                    // nearly empty line and a hard split can end on content instead.
                    while (split > 0 && remaining.charAt(split - 1) == ' ') {
                        split--;
                    }
                    if (split == 0 ||
                            (split < available / 2 && remaining.charAt(available - 1) != ' ')) {
                        split = available;
                        whitespaceSplit = false;
                    }
                }
                // UTF-8 encoding would replace the two halves of a split surrogate pair.
                if (Character.isHighSurrogate(remaining.charAt(split - 1))) {
                    split--;
                    whitespaceSplit = false;
                }
                emit(prefix + remaining.substring(0, split), continuation,
                    wordWrapContinuation, commentContinuation);
                remaining = remaining.substring(split);
                commentContinuation = commentStart >= 0
                    && value.length() - remaining.length() >= commentStart;
                String marker = commentContinuation ? COMMENT_CONTINUATION : DATA_CONTINUATION;
                prefix = whitespaceSplit ? marker.substring(0, 1) : marker;
                continuation = true;
                wordWrapContinuation = whitespaceSplit;
            }
            emit(prefix + remaining, continuation, wordWrapContinuation, commentContinuation);
        }

        void println() {
            emit("", false, false, false);
        }

        void flush() {
            destination.flush();
        }

        private void emit(String value, boolean continuation, boolean wordWrap, boolean comment) {
            if (continuation) {
                wrappedContinuationLines.set(physicalLineCount);
            }
            if (wordWrap) {
                wordWrapContinuationLines.set(physicalLineCount);
            }
            if (comment) {
                commentContinuationLines.set(physicalLineCount);
            }
            physicalLineCount++;
            destination.println(value);
        }

        BitSet wrappedContinuationLines() {
            return (BitSet) wrappedContinuationLines.clone();
        }

        BitSet wordWrapContinuationLines() {
            return (BitSet) wordWrapContinuationLines.clone();
        }

        BitSet commentContinuationLines() {
            return (BitSet) commentContinuationLines.clone();
        }

        int physicalLineCount() {
            return physicalLineCount;
        }
    }
}
