package com.xebyte.core;

import ghidra.debug.api.tracermi.TerminalSession;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class DebuggerLauncherProcessesTest {
    @Test
    public void onlyUsesLocalPtySessionDescriptions() {
        assumeUnix();
        long pid = ProcessHandle.current().pid() + 1;
        var sessions = Map.of(
                "local", session("process " + pid + " on /dev/ttys008"),
                "localJVM", session("process " + ProcessHandle.current().pid() + " on /dev/ttys009"),
                "init", session("process 1 on /dev/ttys010"),
                "ssh", session("ssh process " + pid + " on /dev/pts/2"),
                "ttyOnly", session("/dev/ttys011"));
        assertEquals(List.of(pid), DebuggerLauncherProcesses.sessionLeaders(sessions));
    }

    @Test
    public void rejectsALivePidWithTheWrongStartTime() throws Exception {
        assumeUnix();
        Process sleeper = new ProcessBuilder("/bin/sleep", "15").start();
        try {
            var stale = new DebuggerLauncherProcesses.Leader(sleeper.pid(), Instant.EPOCH);
            var result = DebuggerLauncherProcesses.terminate(stale, true);
            assertEquals("unconfirmed", result.leaderResult());
            assertEquals("unconfirmed", result.groupResult());
            assertTrue(sleeper.isAlive());
        } finally {
            sleeper.destroyForcibly().waitFor(5, TimeUnit.SECONDS);
        }
    }

    private static TerminalSession session(String description) {
        TerminalSession session = mock(TerminalSession.class);
        when(session.description()).thenReturn(description);
        return session;
    }

    private static void assumeUnix() {
        assumeTrue(Files.isExecutable(Path.of("/bin/sleep")));
    }
}
