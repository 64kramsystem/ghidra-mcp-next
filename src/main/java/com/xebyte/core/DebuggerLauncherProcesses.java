package com.xebyte.core;

import ghidra.debug.api.tracermi.TerminalSession;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/** Identifies and signals the Unix session created by Ghidra for a local PTY. */
final class DebuggerLauncherProcesses {
    private static final String LOCAL_PTY = "ghidra.pty.local.LocalProcessPtySession";
    private static final Pattern SESSION_PID = Pattern.compile("^process ([0-9]+) on ");
    private static final ThreadLocal<Consumer<Leader>> OBSERVER = new ThreadLocal<>();
    private static final Runnable NOOP = () -> {};
    private static final String OS = System.getProperty("os.name", "");
    private static final boolean UNIX = OS.equals("Linux") || OS.startsWith("Mac");

    private static ErrorLogger installed;
    private static ErrorLogger original;
    private static int observers;

    record Leader(long pid, Instant started) {}

    record Termination(String leaderResult, String groupResult) {
        boolean groupSignalled() {
            return groupResult.equals("signalled");
        }
    }

    private DebuggerLauncherProcesses() {}

    /**
     * Ghidra 12.2 synchronously reports the initialized LocalProcessPtySession from its
     * constructor, before it exposes the TerminalSession or installs the cancel listener.
     * Forward its logger unchanged and observe that object on this launch thread only.
     */
    static synchronized Runnable observe(Consumer<Leader> observer) {
        if (!UNIX) return NOOP;
        try {
            var field = Msg.class.getDeclaredField("errorLogger");
            field.setAccessible(true);
            ErrorLogger delegate = (ErrorLogger) field.get(null);
            if (observers == 0) {
                installed = (ErrorLogger) Proxy.newProxyInstance(ErrorLogger.class.getClassLoader(),
                        new Class<?>[] { ErrorLogger.class }, (proxy, method, args) -> {
                            if (method.getName().equals("info") && args.length == 2) {
                                observeSession(args[0]);
                            }
                            try {
                                return method.invoke(delegate, args);
                            } catch (InvocationTargetException error) {
                                throw error.getCause();
                            }
                        });
                original = delegate;
                Msg.setErrorLogger(installed);
            } else if (delegate != installed) {
                return NOOP;
            }
            observers++;
            Consumer<Leader> previous = OBSERVER.get();
            OBSERVER.set(observer);
            return () -> {
                if (previous == null) OBSERVER.remove();
                else OBSERVER.set(previous);
                synchronized (DebuggerLauncherProcesses.class) {
                    if (--observers == 0) {
                        try {
                            if (field.get(null) == installed) Msg.setErrorLogger(original);
                        } catch (ReflectiveOperationException | RuntimeException error) {
                            warn("Could not restore Ghidra's PTY logger", error);
                        } finally {
                            installed = null;
                            original = null;
                        }
                    }
                }
            };
        } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
            warn("Could not observe local debugger PTY creation", error);
            return NOOP;
        }
    }

    private static void observeSession(Object originator) {
        Consumer<Leader> observer = OBSERVER.get();
        if (observer == null || originator == null || !originator.getClass().getName().equals(LOCAL_PTY)) return;
        try {
            var handle = (ProcessHandle) originator.getClass().getMethod("handle").invoke(originator);
            leaderFor(handle).ifPresent(observer);
        } catch (ReflectiveOperationException | RuntimeException | LinkageError error) {
            warn("Could not identify the local debugger PTY leader", error);
        }
    }

    static List<Long> sessionLeaders(Map<String, TerminalSession> sessions) {
        if (!UNIX) return List.of();
        List<Long> pids = new ArrayList<>();
        for (TerminalSession session : sessions.values()) {
            try {
                var match = SESSION_PID.matcher(session.description());
                if (match.find()) {
                    long pid = Long.parseLong(match.group(1));
                    if (safePid(pid)) pids.add(pid);
                }
            } catch (RuntimeException error) {
                warn("Could not read the debugger PTY session description", error);
            }
        }
        return pids;
    }

    static Optional<Leader> localLeader(long pid) {
        try {
            return safePid(pid) ? ProcessHandle.of(pid)
                    .filter(handle -> handle.parent().map(ProcessHandle::pid).orElse(-1L) ==
                            ProcessHandle.current().pid())
                    .flatMap(DebuggerLauncherProcesses::leaderFor) : Optional.empty();
        } catch (RuntimeException error) {
            warn("Could not identify debugger PTY leader " + pid, error);
            return Optional.empty();
        }
    }

    private static Optional<Leader> leaderFor(ProcessHandle process) {
        return safePid(process.pid()) ? process.info().startInstant()
                .map(started -> new Leader(process.pid(), started)) : Optional.empty();
    }

    private static boolean safePid(long pid) {
        return pid > 1 && pid != ProcessHandle.current().pid();
    }

    /** A probe can distinguish a vanished leader from a PID Seatbelt denies us access to. */
    private static Optional<ProcessHandle> checkedLeader(Leader leader) throws IOException, InterruptedException {
        Optional<ProcessHandle> handle;
        try {
            handle = ProcessHandle.of(leader.pid());
            if (handle.isPresent() && handle.get().info().startInstant()
                    .filter(leader.started()::equals).isEmpty()) {
                throw new IOException("PTY PID " + leader.pid() + " no longer identifies the original leader");
            }
        } catch (RuntimeException error) {
            if (probe(leader.pid()).equals("not_running")) return Optional.empty();
            throw error;
        }
        return handle;
    }

    static String command(Leader leader) {
        try {
            return checkedLeader(leader).flatMap(handle -> handle.info().command())
                    .map(command -> command.substring(command.lastIndexOf('/') + 1)).orElse(null);
        } catch (Exception error) {
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            return null;
        }
    }

    static Termination terminate(Leader leader, boolean stopLeader) {
        if (!UNIX || !safePid(leader.pid())) return new Termination("skipped", "skipped");
        String leaderResult = "skipped";
        if (stopLeader) {
            try {
                var process = checkedLeader(leader);
                leaderResult = process.isEmpty() ? "not_running" :
                        process.get().destroyForcibly() ? "signalled" : "not_signalled";
            } catch (Exception error) {
                leaderResult = "unconfirmed";
                if (error instanceof InterruptedException) Thread.currentThread().interrupt();
                warn("Could not terminate debugger PTY leader " + leader.pid(), error);
            }
        }
        return new Termination(leaderResult, killProcessGroup(leader));
    }

    private static String killProcessGroup(Leader leader) {
        try {
            checkedLeader(leader);
            if (runKill("KILL", -leader.pid(), false).exitCode() == 0) return "signalled";
            String state = probe(-leader.pid());
            if (state.equals("not_running")) return state;
            warn("Could not terminate debugger process group " + leader.pid(), null);
        } catch (Exception error) {
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            warn("Could not terminate debugger process group " + leader.pid(), error);
        }
        return "unconfirmed";
    }

    static String groupStatus(Leader leader) {
        if (!UNIX || !safePid(leader.pid())) return "unconfirmed";
        try {
            checkedLeader(leader);
            return probe(-leader.pid());
        } catch (Exception error) {
            if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            return "unconfirmed";
        }
    }

    private static String probe(long target) throws IOException, InterruptedException {
        KillResult result = runKill("0", target, true);
        if (result.exitCode() == 0) return "alive";
        return result.output().stripTrailing().endsWith(": No such process") ?
                "not_running" : "unconfirmed";
    }

    private record KillResult(int exitCode, String output) {}

    private static KillResult runKill(String signal, long target, boolean capture)
            throws IOException, InterruptedException {
        var builder = new ProcessBuilder("/bin/kill", "-" + signal, "--", Long.toString(target))
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(capture ? ProcessBuilder.Redirect.PIPE : ProcessBuilder.Redirect.DISCARD);
        builder.environment().put("LC_ALL", "C");
        Process process = builder.start();
        try (var error = process.getErrorStream()) {
            if (!process.waitFor(2, TimeUnit.SECONDS)) throw new IOException("/bin/kill timed out");
            return new KillResult(process.exitValue(), new String(error.readAllBytes(), StandardCharsets.UTF_8));
        } finally {
            if (process.isAlive()) process.destroyForcibly();
        }
    }

    static void warn(String message, Throwable error) {
        try {
            Msg.warn(DebuggerLauncherProcesses.class, message, error);
        } catch (RuntimeException | LinkageError ignored) {
            // Cleanup and diagnostics must preserve the original tool response.
        }
    }
}
