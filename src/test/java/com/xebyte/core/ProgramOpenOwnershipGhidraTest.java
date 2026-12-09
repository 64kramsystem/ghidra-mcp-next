package com.xebyte.core;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.GhidraApplicationLayout;
import ghidra.app.services.ProgramManager;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ToolManager;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.protocol.ghidra.Handler;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidra.util.classfinder.ClassSearcher;

/** Real-project coverage for program opens when no CodeBrowser exists. */
public class ProgramOpenOwnershipGhidraTest {

    private ProjectData projectData;
    private Project project;
    private ToolManager toolManager;
    private PluginTool tool;
    private MultiToolProgramProvider provider;
    private ProgramScriptService service;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getProperty("ghidra.test.install.dir");
        org.junit.Assert.assertTrue("Pass -Dghidra.test.install.dir for Ghidra 12.2 tests",
            installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            ApplicationConfiguration configuration = new ApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(
                new GhidraApplicationLayout(new File(installDir)), configuration);
        }
        Handler.registerHandler();
        ClassSearcher.search(TaskMonitor.DUMMY);
    }

    @Before
    public void setUp() throws Exception {
        Path directory = Files.createTempDirectory("mcp-open-program");
        projectData = new DefaultProjectData(
            new ProjectLocator(directory.toString(), "fixtureproject"), null, true);

        ProgramBuilder builder = new ProgramBuilder(
            "fixture", "6502:LE:16:default", "default", null);
        try {
            projectData.getRootFolder().createFile(
                "fixture", builder.getProgram(), TaskMonitor.DUMMY);
        } finally {
            builder.dispose();
        }

        project = mock(Project.class);
        toolManager = mock(ToolManager.class);
        tool = mock(PluginTool.class);
        when(project.getProjectData()).thenReturn(projectData);
        when(project.getToolManager()).thenReturn(toolManager);
        when(toolManager.getRunningTools()).thenReturn(new PluginTool[0]);
        when(tool.getProject()).thenReturn(project);
        when(tool.getService(ProgramManager.class)).thenReturn(null);

        Map<String, PluginTool> tools = new ConcurrentHashMap<>();
        tools.put("front-end", tool);
        provider = new MultiToolProgramProvider(
            tools, new AtomicReference<>("front-end"));
        service = new ProgramScriptService(provider, new SwingThreadingStrategy());
    }

    @After
    public void tearDown() {
        if (provider != null) {
            provider.releaseOwnedPrograms();
        }
        if (projectData != null) {
            projectData.close();
        }
    }

    @Test
    public void openWithoutCodeBrowserIsRetainedListedAndClosed() throws Exception {
        JsonObject opened = json(service.openProgramFromProject("/fixture", false));

        assertEquals("mcp", opened.get("held_by").getAsString());
        assertTrue(opened.get("is_current").getAsBoolean());
        assertEquals("/fixture", opened.get("path").getAsString());
        Program program = provider.getProgram("/fixture");
        assertNotNull(program);
        assertTrue(provider.ownsProgram(program));
        assertEquals(program, provider.getCurrentProgram());
        assertNull(provider.resolveProgram("/missing"));
        assertTrue(service.closeProgram("/fixt") instanceof Response.Err);
        assertEquals(1, provider.getAllOpenPrograms().length);
        JsonObject listed = json(service.listOpenPrograms());
        assertEquals("mcp", listed.getAsJsonArray("programs").get(0)
            .getAsJsonObject().get("held_by").getAsString());

        JsonObject again = json(service.openProgramFromProject("/fixture", false));
        assertEquals("mcp", again.get("held_by").getAsString());
        assertTrue(again.get("is_current").getAsBoolean());
        assertEquals(1, provider.getAllOpenPrograms().length);

        int transaction = program.startTransaction("unsaved close fixture");
        try {
            program.getOptions("MCP test").setString("changed", "yes");
        } finally {
            program.endTransaction(transaction, true);
        }
        json(service.openProgramFromProject("/fixture", false));
        assertTrue(program.isChanged());
        JsonObject refused = json(service.closeProgram("/fixture"));
        assertTrue(refused.get("error").getAsString().contains("Save modified"));
        assertTrue(provider.ownsProgram(program));
        program.save("test", TaskMonitor.DUMMY);

        JsonObject closed = json(service.closeProgram("/fixture"));
        assertEquals(1, closed.get("closed_count").getAsInt());
        assertTrue(program.isClosed());
        assertFalse(provider.ownsProgram(program));
        assertEquals(0, provider.getAllOpenPrograms().length);

        verify(project, never()).getLocalToolChest();
        verify(toolManager, never()).getActiveWorkspace();
    }

    @Test
    public void deleteProjectFileRefusesUnsavedProgramThenClosesAndDeletesIt() throws Exception {
        ProgramBuilder siblingBuilder = new ProgramBuilder(
            "fixture_v2", "6502:LE:16:default", "default", null);
        try {
            projectData.getRootFolder().createFile(
                "fixture_v2", siblingBuilder.getProgram(), TaskMonitor.DUMMY);
        } finally {
            siblingBuilder.dispose();
        }
        JsonObject opened = json(service.openProgramFromProject("/fixture", false));
        assertEquals("/fixture", opened.get("path").getAsString());
        Program program = provider.getProgram("/fixture");
        assertNotNull(program);
        service.openProgramFromProject("/fixture_v2", false);
        Program sibling = provider.getProgram("/fixture_v2");
        assertNotNull(sibling);

        int transaction = program.startTransaction("unsaved delete fixture");
        try {
            program.getOptions("MCP test").setString("changed", "yes");
        } finally {
            program.endTransaction(transaction, true);
        }
        JsonObject refused = json(service.deleteProjectFile("/fixture"));
        assertTrue(refused.get("error").getAsString().contains("Save modified"));
        assertNotNull(projectData.getFile("/fixture"));

        program.save("test", TaskMonitor.DUMMY);
        JsonObject deleted = json(service.deleteProjectFile("/fixture"));
        assertTrue(deleted.get("success").getAsBoolean());
        assertTrue(program.isClosed());
        assertNull(projectData.getFile("/fixture"));
        assertFalse(sibling.isClosed());
        assertNotNull(projectData.getFile("/fixture_v2"));

        JsonObject repeated = json(service.deleteProjectFile("/fixture"));
        assertTrue(repeated.get("error").getAsString().contains("not found"));
    }

    @Test
    public void closeRefusesUnsavedToolHeldProgram() throws Exception {
        Program program = (Program) projectData.getFile("/fixture")
            .getDomainObject(this, false, false, TaskMonitor.DUMMY);
        try {
            ProgramManager pm = mock(ProgramManager.class);
            when(pm.getAllOpenPrograms()).thenReturn(new Program[] { program });
            when(tool.getService(ProgramManager.class)).thenReturn(pm);
            assertEquals("tool", json(service.listOpenPrograms()).getAsJsonArray("programs")
                .get(0).getAsJsonObject().get("held_by").getAsString());

            int transaction = program.startTransaction("unsaved tool close fixture");
            try {
                program.getOptions("MCP test").setString("changed", "yes");
            } finally {
                program.endTransaction(transaction, true);
            }
            JsonObject refused = json(service.closeProgram("/fixture"));
            assertEquals("Save modified program before closing: /fixture",
                refused.get("error").getAsString());
            verify(pm, never()).closeProgram(program, false);
            assertFalse(program.isClosed());
        } finally {
            program.release(this);
        }
    }

    private static JsonObject json(Response response) {
        return JsonParser.parseString(response.toJson()).getAsJsonObject();
    }

    @Test
    public void archiveRetriesRealTransactionThenWritesNativeGar() throws Exception {
        DomainFile file = projectData.getFile("/fixture");
        Program program = (Program) file.getDomainObject(this, false, false, TaskMonitor.DUMMY);
        ProjectLocator locator = file.getProjectLocator();
        when(project.getName()).thenReturn(locator.getName());
        when(project.getProjectLocator()).thenReturn(locator);
        when(project.getOpenData()).thenReturn(java.util.List.of(file));
        SecurityConfig security = mock(SecurityConfig.class);
        when(security.resolveWithinFileRoot(org.mockito.ArgumentMatchers.anyString()))
            .thenAnswer(i -> Path.of(i.getArgument(0, String.class)));
        CountDownLatch attempted = new CountDownLatch(1);
        SwingThreadingStrategy swing = new SwingThreadingStrategy();
        ThreadingStrategy threading = new ThreadingStrategy() {
            public <T> T executeRead(java.util.concurrent.Callable<T> action) throws Exception {
                try {
                    return swing.executeRead(action);
                } catch (java.io.IOException e) {
                    attempted.countDown();
                    throw e;
                }
            }
            public <T> T executeWrite(Program p, String name,
                    java.util.concurrent.Callable<T> action) throws Exception {
                return swing.executeWrite(p, name, action);
            }
        };
        ProjectArchiveService service = new ProjectArchiveService(() -> project, threading,
            security, ghidra.app.plugin.core.archive.ProjectArchiveBridge::archive);
        Path destination = locator.getMarkerFile().toPath().getParent().resolve("fixture.gar");
        AtomicReference<Response> result = new AtomicReference<>();
        int transaction = program.startTransaction("archive retry test");
        Thread worker = null;
        try {
            program.getOptions("MCP test").setString("changed", "yes");
            worker = new Thread(() -> result.set(service.exportProjectArchive(destination.toString())));
            worker.start();
            assertTrue("save must encounter the active transaction", attempted.await(5, TimeUnit.SECONDS));
        } finally {
            program.endTransaction(transaction, true);
            if (worker != null) worker.join(5000);
            program.release(this);
        }
        assertTrue(result.get().toJson(), result.get() instanceof Response.Ok);
        assertTrue(Files.isRegularFile(destination));
    }

    @Test
    public void importsDosComUsingTheNative122Loader() throws Exception {
        Path com = Files.createTempDirectory("dos-com").resolve("hello.com");
        Files.write(com, new byte[]{(byte) 0xb4, 9, (byte) 0xcd, 0x21,
            (byte) 0xb4, 9, (byte) 0xcd, 0x21,
            (byte) 0xb4, 0x4c, (byte) 0xcd, 0x21, (byte) 0xc3});
        JsonObject result = json(service.importFile(com.toString(), "/", "", "", false));
        assertTrue(result.toString(), result.has("success"));
        assertEquals("x86:LE:16:Real Mode", result.get("language").getAsString());
        Program loaded = provider.getProgram(result.get("path").getAsString());
        assertNotNull(loaded);
        assertEquals("Old-style DOS Executable (COM)", loaded.getExecutableFormat());
        assertEquals((byte) 0xb4, loaded.getMemory().getByte(loaded.getAddressFactory().getAddress("0100")));
    }
}
