package com.xebyte.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.Test;
import ghidra.trace.model.Trace;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.TraceObjectManager;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.trace.model.target.schema.TraceObjectSchema.SchemaName;

/** Contract tests for the GUI-only generic TraceRMI HTTP surface. */
public class DebuggerTargetMethodServiceTest {
    @Test
    public void detachObjectPathUsesCanonicalObjectAndExplainsStringError() {
        Trace trace = mock(Trace.class);
        TraceObjectManager manager = mock(TraceObjectManager.class);
        TraceObject inferior = mock(TraceObject.class);
        when(trace.getObjectManager()).thenReturn(manager);
        when(manager.getObjectByCanonicalPath(KeyPath.parse("Inferiors[1]")))
            .thenReturn(inferior);
        when(inferior.getTrace()).thenReturn(trace);
        SchemaName type = new SchemaName("Inferior");
        assertSame(inferior, DebuggerTargetMethodCore.decodeValue(trace, 0, type,
            Map.of("object_path", "Inferiors[1]"), "method detach parameter inferior"));
        try {
            DebuggerTargetMethodCore.decodeValue(trace, 0, type, "Inferiors[1]",
                "method detach parameter inferior");
            fail("Expected a helpful validation error");
        } catch (DebuggerTargetMethodCore.TargetMethodException e) {
            assertTrue(e.getMessage().contains("\"object_path\":\"Inferiors[1]\""));
        }
    }
    @Test
    public void snapshotPcIsNotPresentedAsVerifiedLivePc() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("execution_state", "STOPPED");
        result.put("snapshot", 0L);
        result.put("target_snapshot", 0L);
        DebuggerService.addSnapshotPc(result, "ffff:004a");
        assertTrue(result.containsKey("pc"));
        assertEquals(null, result.get("pc"));
        assertEquals("ffff:004a", result.get("snapshot_pc"));
        assertEquals("unverified", result.get("pc_freshness"));

        // A backend snapshot counter ahead of the selected snapshot cannot certify the PC.
        result.put("target_snapshot", 1L);
        DebuggerService.addSnapshotPc(result, "ffff:004a");
        assertEquals(null, result.get("pc"));
        assertEquals("ffff:004a", result.get("snapshot_pc"));
        assertEquals("unverified", result.get("pc_freshness"));
        result.put("snapshot", 1L);
        assertTrue(DebuggerService.snapshotResponse(result).toJson().contains("\"pc\":null"));
        // Equality does not certify the PC either.
        DebuggerService.addSnapshotPc(result, "ffff:004a");
        assertEquals(null, result.get("pc"));
        assertEquals("unverified", result.get("pc_freshness"));

        DebuggerService.addSnapshotPc(result, null);
        assertEquals(null, result.get("pc"));
        assertEquals(null, result.get("snapshot_pc"));
        assertEquals("unavailable", result.get("pc_freshness"));
    }
    @Test
    public void scannerPublishesOnlyTheTwoGenericMethodEndpoints() {
        AnnotationScanner scanner = new AnnotationScanner(
            new DebuggerService(null, null, null));
        Map<String, AnnotationScanner.ToolDescriptor> tools =
            scanner.getDescriptors().stream()
                .collect(Collectors.toMap(
                    AnnotationScanner.ToolDescriptor::path,
                    Function.identity()));

        AnnotationScanner.ToolDescriptor discovery =
            tools.get("/debugger/target_methods");
        assertNotNull(discovery);
        assertEquals("GET", discovery.method());
        assertTrue(discovery.params().isEmpty());

        AnnotationScanner.ToolDescriptor invoke =
            tools.get("/debugger/invoke_target_method");
        assertNotNull(invoke);
        assertEquals("POST", invoke.method());
        assertEquals(
            List.of(
                "target_token", "method", "arguments", "timeout_ms"),
            invoke.params().stream()
                .map(AnnotationScanner.ParamDescriptor::name)
                .toList());
        assertTrue(invoke.params().stream()
            .allMatch(param -> !param.optional()));
        assertFalse(tools.keySet().stream()
            .anyMatch(path -> path.contains("vice")
                || path.contains("c64")));
    }

    @Test
    public void invocationSchemaKeepsNativeObjectAndTimeoutBounds() {
        AnnotationScanner scanner = new AnnotationScanner(
            new DebuggerService(null, null, null));
        AnnotationScanner.ToolDescriptor invoke =
            scanner.getDescriptors().stream()
                .filter(tool -> tool.path().equals(
                    "/debugger/invoke_target_method"))
                .findFirst()
                .orElseThrow();
        Map<String, AnnotationScanner.ParamDescriptor> params =
            invoke.params().stream()
                .collect(Collectors.toMap(
                    AnnotationScanner.ParamDescriptor::name,
                    Function.identity()));

        assertEquals("any", params.get("arguments").type());
        assertEquals(
            "{\"type\":\"object\"}",
            params.get("arguments").schema());
        assertEquals("integer", params.get("timeout_ms").type());
        assertEquals(
            "{\"minimum\":1,\"maximum\":60000}",
            params.get("timeout_ms").schema());
    }
}
