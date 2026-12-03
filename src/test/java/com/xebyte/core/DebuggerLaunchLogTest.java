package com.xebyte.core;

import com.google.gson.JsonParser;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.nio.file.Files;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class DebuggerLaunchLogTest {
    @Rule
    public TemporaryFolder temp = new TemporaryFolder();

    @Test
    public void appendsOneJsonObjectPerEvent() throws Exception {
        var path = temp.getRoot().toPath().resolve("launches.jsonl");
        var log = new DebuggerLaunchLog(path, "debugger_launch", "gdb\nremote",
                Map.of("env:OPT_PORT", "2162", "OPT_ARCH", "auto", "env:OTHER", "omitted"));
        log.outcome("launched", null, List.of());

        var lines = Files.readAllLines(path);
        assertEquals(2, lines.size());
        var start = JsonParser.parseString(lines.get(0)).getAsJsonObject();
        var outcome = JsonParser.parseString(lines.get(1)).getAsJsonObject();
        assertEquals("start", start.get("event").getAsString());
        Instant.parse(start.get("time").getAsString());
        assertEquals("gdb\nremote", start.get("offer_title").getAsString());
        var options = start.getAsJsonObject("launcher_args");
        assertEquals("2162", options.get("OPT_PORT").getAsString());
        assertEquals("auto", options.get("OPT_ARCH").getAsString());
        assertFalse(options.has("OTHER"));
        assertEquals("outcome", outcome.get("event").getAsString());
        assertEquals(start.get("sequence"), outcome.get("sequence"));
        assertEquals("launched", outcome.get("status").getAsString());
    }

    @Test
    public void ignoresUnwritablePath() {
        var log = new DebuggerLaunchLog(temp.getRoot().toPath(), "debugger_attach",
                "gdb", Map.of());
        log.outcome("attached", null, List.of());
    }
}
