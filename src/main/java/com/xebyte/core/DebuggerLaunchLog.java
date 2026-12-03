package com.xebyte.core;

import com.xebyte.core.DebuggerLauncherProcesses.Leader;
import com.xebyte.core.DebuggerLauncherProcesses.Termination;
import ghidra.debug.api.ValStr;
import ghidra.debug.api.tracermi.TraceRmiAcceptor;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** Best-effort diagnostics for one Trace RMI launcher invocation. */
final class DebuggerLaunchLog {
    private static final String PROPERTY = "ghidra.mcp.debugger.launchLog";
    private static final AtomicLong SEQUENCES = new AtomicLong();
    private static final List<String> REMOTE_OPTIONS = List.of("OPT_HOST", "OPT_PORT", "OPT_ARCH");

    private static final class FollowUps {
        private static final ScheduledThreadPoolExecutor EXECUTOR =
                new ScheduledThreadPoolExecutor(1, task -> {
                    Thread thread = new Thread(task, "debugger-launch-log");
                    thread.setDaemon(true);
                    return thread;
                });
    }

    private final Path path;
    private final long sequence = SEQUENCES.incrementAndGet();
    private final long jvmPid = ProcessHandle.current().pid();
    private final Instant startedAt = Instant.now();
    private final long startedNanos = System.nanoTime();
    private final String operation;
    private final String offerTitle;
    private final Map<String, String> options = new LinkedHashMap<>();
    private final Set<Leader> reported = new HashSet<>();
    private String acceptorAddress;
    private boolean started;
    private boolean finished;
    private boolean failed;
    private int snapshot;

    static DebuggerLaunchLog open(String operation, TraceRmiLaunchOffer offer,
            Map<String, String> overrides) {
        try {
            String filename = System.getProperty(PROPERTY);
            return filename == null || filename.isBlank() ? null :
                    new DebuggerLaunchLog(Path.of(filename), operation, offer.getTitle(), overrides);
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    DebuggerLaunchLog(Path path, String operation, String offerTitle, Map<String, String> overrides) {
        this.path = path;
        this.operation = operation;
        this.offerTitle = offerTitle;
        for (String name : REMOTE_OPTIONS) {
            String value = overrides.getOrDefault("env:" + name, overrides.get(name));
            if (value != null) options.put(name, value);
        }
    }

    synchronized void configured(Map<String, ValStr<?>> args) {
        try {
            for (String name : REMOTE_OPTIONS) {
                ValStr<?> value = args.getOrDefault("env:" + name, args.get(name));
                if (value != null) options.put(name, value.str());
            }
        } catch (RuntimeException ignored) {
            // Diagnostics must stay out of launcher argument handling.
        }
    }

    synchronized void accepting(TraceRmiAcceptor acceptor) {
        try {
            var address = acceptor.getAddress();
            if (address != null) acceptorAddress = address.toString();
        } catch (RuntimeException ignored) {
            // The socket address is best-effort.
        }
        writeStart();
    }

    private void writeStart() {
        if (started) return;
        started = true;
        append("start", startedAt, JsonHelper.mapOf("offer_title", offerTitle,
                "launcher_args", options, "acceptor_address", acceptorAddress));
    }

    synchronized void outcome(String status, Throwable error, List<Leader> leaders) {
        if (finished) return;
        long elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos);
        finished = true;
        failed = !status.equals("launched") && !status.equals("attached");
        writeStart();
        while (error instanceof ExecutionException && error.getCause() != null) {
            error = error.getCause();
        }
        append("outcome", Instant.now(), JsonHelper.mapOf("status", status,
                "error_type", error == null ? null : error.getClass().getSimpleName(),
                "elapsed_ms", elapsedMillis, "acceptor_address", acceptorAddress));
        if (failed) processGroups(leaders);
    }

    synchronized void processGroups(List<Leader> leaders) {
        if (!failed) return;
        try {
            List<Leader> fresh = leaders.stream().filter(reported::add).toList();
            if (snapshot != 0 && fresh.isEmpty()) return;
            int currentSnapshot = ++snapshot;
            var groups = fresh.stream().map(leader -> JsonHelper.mapOf(
                    "leader_pid", leader.pid(), "process_group", leader.pid(),
                    "leader_command", DebuggerLauncherProcesses.command(leader))).toList();
            append("process_groups", Instant.now(), JsonHelper.mapOf("snapshot", currentSnapshot,
                    "groups", groups, "acceptor_address", acceptorAddress));
            FollowUps.EXECUTOR.schedule(() -> {
                var survivors = fresh.stream().map(leader -> JsonHelper.mapOf("leader_pid", leader.pid(),
                        "process_group", leader.pid(), "status", DebuggerLauncherProcesses.groupStatus(leader)))
                        .toList();
                append("survivors", Instant.now(), JsonHelper.mapOf("snapshot", currentSnapshot,
                        "groups", survivors));
            }, 10, TimeUnit.SECONDS);
        } catch (RuntimeException ignored) {
            // Diagnostics must stay out of launcher cleanup.
        }
    }

    void kill(Leader leader, Termination termination) {
        append("kill", Instant.now(), JsonHelper.mapOf("leader_pid", leader.pid(),
                "process_group", leader.pid(), "leader_result", termination.leaderResult(),
                "result", termination.groupResult()));
    }

    private void append(String event, Instant timestamp, Map<String, Object> fields) {
        try {
            Map<String, Object> line = JsonHelper.mapOf("event", event, "time", timestamp.toString(),
                    "jvm_pid", jvmPid, "sequence", sequence, "tool", operation);
            line.putAll(fields);
            appendLine(path, line);
        } catch (RuntimeException ignored) {
            // A logging failure must never replace a debugger tool response.
        }
    }

    private static synchronized void appendLine(Path path, Map<String, Object> line) {
        try {
            Files.writeString(path, JsonHelper.toJson(line) + "\n",
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException | RuntimeException ignored) {
            // The optional log may be unavailable.
        }
    }
}
