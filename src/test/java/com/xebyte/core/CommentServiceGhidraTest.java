package com.xebyte.core;

import static org.junit.Assert.*;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonParser;
import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.CommentType;
import ghidra.util.task.TaskMonitor;

public class CommentServiceGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private CommentService service;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        GhidraTestRuntime.initialize();
    }

    @Before
    public void setUp() throws Exception {
        builder = new ProgramBuilder("comments", "6502:LE:16:default", "default", this);
        program = builder.getProgram();
        builder.createMemory("ram", "0x1000", 0x100);
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        service = new CommentService(provider, new DirectThreadingStrategy());
    }

    @After
    public void tearDown() {
        if (builder != null) builder.dispose();
    }

    private static Map<String, String> entry(String address, String type, String text) {
        return Map.of("address", address, "comment_type", type, "comment", text);
    }

    @Test
    public void singleCommentKeepsItsResultAndValidation() {
        Response response = service.setComment("1000", "eol", "single", "");
        var result = JsonParser.parseString(response.toJson()).getAsJsonObject();
        assertTrue(result.get("previous").isJsonNull());
        assertEquals("single", result.get("resulting").getAsString());
        assertTrue(result.get("changed").getAsBoolean());
        assertFalse(result.has("index"));
        assertEquals("comment_type must be plate, pre, eol, post, or repeatable",
            JsonParser.parseString(service.setComment("1000", null, "x", "").toJson())
                .getAsJsonObject().get("error").getAsString());
    }

    @Test
    public void writesInOrderAndClearsWithEmptyString() {
        Response response = service.setComments(List.of(
            entry("0x1000", "eol", "first"), entry("0x1000", "eol", "second"),
            entry("0x1001", "pre", "note"), entry("0x1000", "eol", "")), "");
        assertTrue(response.toJson(), response instanceof Response.Ok);
        JsonArray results = JsonParser.parseString(response.toJson()).getAsJsonObject().getAsJsonArray("results");
        assertEquals(4, results.size());
        assertEquals("first", results.get(1).getAsJsonObject().get("previous").getAsString());
        assertEquals("second", results.get(3).getAsJsonObject().get("previous").getAsString());
        assertTrue(results.get(3).getAsJsonObject().get("resulting").isJsonNull());
        assertNull(program.getListing().getComment(CommentType.EOL, program.getAddressFactory().getAddress("1000")));
        assertEquals("note", program.getListing().getComment(CommentType.PRE, program.getAddressFactory().getAddress("1001")));
        Response unchanged = service.setComments(List.of(entry("1001", "pre", "note")), "");
        assertFalse(JsonParser.parseString(unchanged.toJson()).getAsJsonObject()
            .getAsJsonArray("results").get(0).getAsJsonObject().get("changed").getAsBoolean());
    }

    @Test
    public void invalidKindIsRejectedBeforeWriting() {
        Response malformed = service.setComments(List.of(entry("0x1000", "eol", "not written"),
            entry("0x1001", "bad", "invalid")), "");
        assertTrue(malformed.toJson(), malformed.toJson().contains("comments[1]"));
        assertNull(program.getListing().getComment(CommentType.EOL, program.getAddressFactory().getAddress("1000")));
    }

    @Test
    public void scannerDispatchesNativeArrayAndAdvertisesItsSchema() throws Exception {
        AnnotationScanner scanner = new AnnotationScanner(service);
        var descriptor = scanner.getDescriptors().stream()
            .filter(tool -> tool.path().equals("/set_comments")).findFirst().orElseThrow();
        var param = descriptor.params().stream().filter(p -> p.name().equals("comments")).findFirst().orElseThrow();
        var schema = JsonParser.parseString(param.schema()).getAsJsonObject();
        assertEquals("array", schema.get("type").getAsString());
        assertEquals("object", schema.getAsJsonObject("items").get("type").getAsString());
        var endpoint = scanner.getEndpoints().stream()
            .filter(tool -> tool.path().equals("/set_comments")).findFirst().orElseThrow();
        var body = endpoint.parseBody(new ByteArrayInputStream(
            "{\"comments\":[{\"address\":\"1000\",\"comment_type\":\"eol\",\"comment\":\"native\"}]}"
                .getBytes(StandardCharsets.UTF_8)));
        Response response = endpoint.handler().handle(Map.of(), body);
        assertTrue(response.toJson(), response instanceof Response.Ok);
        assertEquals("native", program.getListing().getComment(CommentType.EOL,
            program.getAddressFactory().getAddress("1000")));
    }

    @Test
    public void rejectsAmbiguousAddressBeforeWriting() throws Exception {
        int transaction = program.startTransaction("create overlay");
        try {
            program.getMemory().createInitializedBlock("overlay",
                program.getAddressFactory().getAddress("1000"), 0x100, (byte) 0, TaskMonitor.DUMMY, true);
        } finally {
            program.endTransaction(transaction, true);
        }
        Response response = service.setComments(List.of(
            entry("ram:1001", "pre", "not written"), entry("1000", "eol", "ambiguous")), "");
        assertTrue(response.toJson(), response instanceof Response.Err);
        assertTrue(response.toJson(), response.toJson().contains("comments[1]"));
        assertTrue(response.toJson(), response.toJson().toLowerCase().contains("ambiguous"));
        assertNull(program.getListing().getComment(CommentType.PRE, program.getAddressFactory().getAddress("1001")));
    }
}
