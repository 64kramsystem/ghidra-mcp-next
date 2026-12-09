package com.xebyte.core;

import static org.junit.Assert.*;

import java.util.List;
import java.util.Map;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;

public class DataTypeEditingGhidraTest {
    private ProgramBuilder builder;
    private ProgramDB program;
    private DataTypeService service;
    private final DirectThreadingStrategy threading = new DirectThreadingStrategy();

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        GhidraTestRuntime.initialize();
    }

    @Before
    public void setUp() throws Exception {
        builder = new ProgramBuilder("type-editing", "6502:LE:16:default", "default", this);
        program = builder.getProgram();
        builder.createMemory("ram", "0x1000", 0x100);
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        service = new DataTypeService(provider, threading);
    }

    @After
    public void tearDown() {
        if (builder != null) {
            builder.dispose();
        }
    }

    @Test
    public void deletionRefusesAppliedPointerArrayUnlessForced() throws Exception {
        Address address = builder.addr("0x1000");
        DataTypeManager dtm = program.getDataTypeManager();
        threading.executeWrite(program, "Create data", () -> {
            StructureDataType type = new StructureDataType(new CategoryPath("/Types"), "State", 0);
            type.add(ByteDataType.dataType);
            DataType state = dtm.addDataType(type, DataTypeConflictHandler.DEFAULT_HANDLER);
            program.getListing().createData(address,
                new ArrayDataType(new PointerDataType(state, dtm), 2));
            return null;
        });

        EndpointDef delete = new AnnotationScanner(service).getEndpoints().stream()
            .filter(endpoint -> endpoint.path().equals("/delete_data_type"))
            .findFirst().orElseThrow();
        Response refused = delete.handler().handle(Map.of(), Map.of("type_name", "/Types/State"));
        assertTrue(refused.toJson(), refused instanceof Response.Err);
        assertTrue(refused.toJson(), refused.toJson().contains("Type is in use"));
        assertNotNull(dtm.getDataType("/Types/State"));
        assertNotNull(program.getListing().getDefinedDataAt(address));

        Response forced = delete.handler().handle(Map.of(),
            Map.of("type_name", "/Types/State", "force", true));
        assertTrue(forced.toJson(), forced instanceof Response.Text);
        assertNull(dtm.getDataType("/Types/State"));
        assertNull(program.getListing().getDefinedDataAt(address));
    }

    @Test
    public void replacingPlaceholderValidatesFieldsAndRetainsAppliedType() throws Exception {
        DataTypeManager dtm = program.getDataTypeManager();
        Address address = builder.addr("0x1000");
        threading.executeWrite(program, "Create placeholder", () -> {
            StructureDataType type = new StructureDataType(new CategoryPath("/Types"), "State", 0);
            type.add(ByteDataType.dataType);
            program.getListing().createData(address, dtm.addDataType(type, null));
            return null;
        });

        assertTrue(service.createStruct("State", List.of(Map.of(
            "name", "value", "type", "missing_type")), true, "") instanceof Response.Err);
        assertEquals(1, dtm.getDataType("/Types/State").getLength());
        assertTrue(service.createStruct("State", List.of(
            Map.of("name", "first", "type", "byte"),
            Map.of("name", "second", "type", "byte")), true, "") instanceof Response.Text);
        assertEquals(2, dtm.getDataType("/Types/State").getLength());
        assertEquals("/Types/State",
            program.getListing().getDefinedDataAt(address).getDataType().getPathName());
    }

    @Test
    public void fieldRemovalKeepsOffsetsUnlessShrinkingOrPacked() throws Exception {
        Structure fixed = addLayout("Fixed", false);
        Structure shrinking = addLayout("Shrinking", false);
        Structure packed = addLayout("Packed", true);
        EndpointDef remove = new AnnotationScanner(service).getEndpoints().stream()
            .filter(endpoint -> endpoint.path().equals("/remove_struct_field"))
            .findFirst().orElseThrow();
        Response cleared = remove.handler().handle(Map.of(),
            Map.of("struct_name", "Fixed", "field_name", "first"));
        assertTrue(cleared.toJson(), cleared instanceof Response.Text);
        assertLayout(fixed, 2, 1);
        Response shrunk = service.removeStructField("Shrinking", "first", true, "");
        assertTrue(shrunk.toJson(), shrunk instanceof Response.Text);
        assertLayout(shrinking, 1, 0);
        Response repacked = service.removeStructField("Packed", "first", false, "");
        assertTrue(repacked.toJson(), repacked instanceof Response.Text);
        assertLayout(packed, 1, 0);
    }

    private Structure addLayout(String name, boolean packed) throws Exception {
        return threading.executeWrite(program, "Create layout", () -> {
            StructureDataType type = new StructureDataType(name, 0);
            type.setPackingEnabled(packed);
            type.add(ByteDataType.dataType, "first", null);
            type.add(ByteDataType.dataType, "second", null);
            return (Structure) program.getDataTypeManager().addDataType(type, null);
        });
    }

    private static void assertLayout(Structure structure, int size, int secondOffset) {
        assertEquals(size, structure.getLength());
        DataTypeComponent[] fields = structure.getDefinedComponents();
        assertEquals(1, fields.length);
        assertEquals("second", fields[0].getFieldName());
        assertEquals(secondOffset, fields[0].getOffset());
    }
}
