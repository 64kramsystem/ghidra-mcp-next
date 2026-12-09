package com.xebyte.core;

import static com.xebyte.core.DebuggerMemorySemantics.MAX_MEMORY_READ;

import com.xebyte.core.DebuggerLauncherProcesses.Leader;
import docking.ActionContext;
import ghidra.app.plugin.core.debug.gui.tracermi.launcher.AbstractTraceRmiLaunchOffer.NoStaticMappingException;
import ghidra.app.plugin.core.terminal.TerminalProvider;
import ghidra.app.services.DebuggerLogicalBreakpointService;
import ghidra.app.services.DebuggerStaticMappingService;
import ghidra.app.services.DebuggerTargetService;
import ghidra.app.services.DebuggerTraceManagerService;
import ghidra.app.services.TraceRmiService;
import ghidra.app.services.TraceRmiLauncherService;
import ghidra.debug.api.ValStr;
import ghidra.debug.api.model.DebuggerSingleObjectPathActionContext;
import ghidra.debug.api.target.ActionName;
import ghidra.debug.api.target.Target;
import ghidra.debug.api.tracermi.LaunchParameter;
import ghidra.debug.api.tracermi.RemoteMethod;
import ghidra.debug.api.tracermi.TerminalSession;
import ghidra.debug.api.tracermi.TraceRmiAcceptor;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer;
import ghidra.debug.api.tracermi.TraceRmiConnection;
import ghidra.debug.api.tracermi.TraceRmiServiceListener;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.LaunchConfigurator;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.LaunchResult;
import ghidra.debug.api.tracermi.TraceRmiLaunchOffer.RelPrompt;
import ghidra.debug.api.tracemgr.DebuggerCoordinates;
import ghidra.framework.model.Project;
import ghidra.framework.model.DomainObjectListener;
import ghidra.framework.model.ToolManager;
import ghidra.framework.model.ToolTemplate;
import ghidra.framework.model.Workspace;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.trace.model.Trace;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.TraceExecutionState;
import ghidra.trace.model.breakpoint.TraceBreakpointKind;
import ghidra.trace.model.guest.TracePlatform;
import ghidra.trace.model.memory.TraceMemoryManager;
import ghidra.trace.model.memory.TraceMemoryRegion;
import ghidra.trace.model.memory.TraceMemorySpace;
import ghidra.trace.model.modules.TraceModule;
import ghidra.trace.model.stack.TraceStack;
import ghidra.trace.model.stack.TraceStackFrame;
import ghidra.trace.model.thread.TraceThread;
import ghidra.trace.model.target.path.KeyPath;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.target.schema.TraceObjectSchema;
import ghidra.trace.model.target.schema.TraceObjectSchema.SchemaName;
import ghidra.util.Msg;
import ghidra.util.Swing;
import ghidra.util.task.CancelledListener;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;

import javax.swing.SwingUtilities;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

/**
 * MCP endpoints for driving Ghidra's built-in debugger.
 *
 * <p>The GhidraMCPPlugin runs in the FrontEnd tool, which does NOT have
 * debugger services. This service finds a running CodeBrowser/Debugger tool
 * via {@link ToolManager#getRunningTools()} — the same pattern used by
 * {@link FrontEndProgramProvider} for ProgramManager access.</p>
 *
 * <p>The user must have a CodeBrowser open with the Debugger view active
 * (Window → Debugger). The AI then uses these endpoints to control the
 * debug session while the user sees everything in Ghidra's synchronized UI.</p>
 */
public class DebuggerService {

    private static final long ACTION_TIMEOUT_MS = 15_000;
    static final String GDB_REMOTE_CONFIG = "UNIX_SHELL:remote-gdb.sh";
    private static final String LAUNCH_HINT =
            " Check Ghidra's launcher terminal and the debugger backend setup.";
    private static final String GDB_REMOTE_LAUNCH_HINT =
            " For a GDB stub, check OPT_HOST and OPT_PORT, set OPT_ARCH to the target architecture" +
            " (for 16-bit real-mode x86: i8086), and make sure no other debugger is connected;" +
            " many stubs serve one client at a time.";

    /**
     * Tool templates that startDebuggerTool may launch, in order of preference. Only a tool built
     * from the "Debugger" template provides DebuggerTraceManagerService, so this must not include
     * CodeBrowser: launching one would open a spurious second window and still fail the wait.
     */
    static final List<String> DEBUGGER_TOOL_TEMPLATES = List.of("Debugger");

    /**
     * How long to wait for DebuggerTraceManagerService after launching the tool. A cold start
     * instantiates the whole Debugger plugin set and can exceed 20s, so this budget must stay
     * comfortably above that while remaining under the callers' 60s overall timeout.
     */
    static final int TOOL_SERVICE_POLL_ATTEMPTS = 60;
    static final long TOOL_SERVICE_POLL_INTERVAL_MS = 500L;

    /** Distinct, accurate messages: not-running is a different situation from start-failed. */
    static final String MSG_NO_DEBUGGER =
            "No Debugger tool is running, and this read-only endpoint does not start one. " +
            "Open the Debugger tool in the project window, or call debugger_launch, " +
            "debugger_attach or debugger_launch_offers, which start it automatically." +
            " To attach to a running GDB stub (for example DOSBox-X), call debugger_launch with" +
            " offer \"gdb remote\" and launcher_args {\"OPT_HOST\": host, \"OPT_PORT\": port," +
            " \"OPT_ARCH\": architecture}, e.g. \"i8086\" for 16-bit real-mode x86;" +
            " executable_path is optional for that offer.";

    static final String MSG_DEBUGGER_START_FAILED =
            "Could not start a Debugger tool. Check that a tool template named 'Debugger' exists " +
            "in the project tool chest (Tools > Import Default Tools if it is missing), then " +
            "retry, or open the Debugger tool manually.";

    private final ProgramProvider programProvider;
    private final PluginTool frontEndTool;
    private final DebuggerTargetMethodCore targetMethodCore =
            new DebuggerTargetMethodCore();

    /** Cached reference to the tool that has debugger services. */
    private volatile PluginTool cachedDebuggerTool;

    public DebuggerService(ProgramProvider programProvider,
                           ThreadingStrategy threadingStrategy,
                           PluginTool frontEndTool) {
        this.programProvider = programProvider;
        this.frontEndTool = frontEndTool;
    }

    // ========================================================================
    // Tool discovery
    // ========================================================================

    /**
     * Find a running tool that has DebuggerTraceManagerService loaded.
     * Mirrors FrontEndProgramProvider's ToolManager pattern.
     */
    private PluginTool findDebuggerTool() {
        Project project = frontEndTool.getProject();
        if (project == null) return null;
        ToolManager tm = project.getToolManager();
        if (tm == null) return null;
        try {
            for (PluginTool tool : tm.getRunningTools()) {
                if (tool.getService(DebuggerTraceManagerService.class) != null) {
                    return tool;
                }
            }
        } catch (Exception e) {
            Msg.warn(this, "Error scanning for debugger tool: " + e.getMessage());
        }
        return null;
    }

    private PluginTool startDebuggerTool() {
        Project project = frontEndTool.getProject();
        if (project == null) return null;
        ToolManager tm = project.getToolManager();
        if (tm == null) return null;
        try {
            Workspace workspace = tm.getActiveWorkspace();
            if (workspace == null) return null;
            for (String templateName : DEBUGGER_TOOL_TEMPLATES) {
                ToolTemplate template = project.getLocalToolChest().getToolTemplate(templateName);
                if (template == null) {
                    continue;
                }
                AtomicReference<PluginTool> launched = new AtomicReference<>();
                AtomicReference<Exception> launchError = new AtomicReference<>();
                Runnable launcher = () -> {
                    try {
                        launched.set(workspace.runTool(template));
                    } catch (Exception e) {
                        launchError.set(e);
                    }
                };
                if (SwingUtilities.isEventDispatchThread()) {
                    launcher.run();
                } else {
                    SwingUtilities.invokeAndWait(launcher);
                }
                if (launchError.get() != null) {
                    throw launchError.get();
                }
                PluginTool tool = launched.get();
                if (tool == null) {
                    continue;
                }
                for (int i = 0; i < TOOL_SERVICE_POLL_ATTEMPTS; i++) {
                    if (tool.getService(DebuggerTraceManagerService.class) != null) {
                        return tool;
                    }
                    Thread.sleep(TOOL_SERVICE_POLL_INTERVAL_MS);
                }
            }
        } catch (Exception e) {
            Msg.warn(this, "Failed to launch debugger tool: " + e.getMessage());
        }
        return null;
    }

    private PluginTool getDebuggerTool() {
        PluginTool cached = cachedDebuggerTool;
        if (cached != null) {
            try {
                if (cached.getService(DebuggerTraceManagerService.class) != null) {
                    return cached;
                }
            } catch (Exception e) {
                // Tool gone, re-scan
            }
            cachedDebuggerTool = null;
        }
        PluginTool found = findDebuggerTool();
        cachedDebuggerTool = found;
        return found;
    }

    private PluginTool getOrStartDebuggerTool(int timeoutSeconds) throws TimeoutException {
        PluginTool tool = getDebuggerTool();
        if (tool != null) {
            return tool;
        }
        CompletableFuture<PluginTool> future = CompletableFuture.supplyAsync(this::startDebuggerTool);
        try {
            tool = future.get(Math.max(1, timeoutSeconds), TimeUnit.SECONDS);
        } catch (TimeoutException e) {
            future.cancel(true);
            throw e;
        } catch (Exception e) {
            Msg.warn(this, "Failed to auto-start debugger tool: " + e.getMessage());
            return null;
        }
        cachedDebuggerTool = tool;
        return tool;
    }

    private <T> T getService(Class<T> serviceClass) {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return null;
        return tool.getService(serviceClass);
    }

    /**
     * No Debugger tool is running, and this endpoint deliberately does not start one -- read-only
     * queries should not spawn a heavyweight GUI tool as a side effect. Says only what is true.
     */
    private Response noDebugger() {
        return Response.err(MSG_NO_DEBUGGER);
    }

    /**
     * This endpoint did try to start a Debugger tool and could not. Distinguishing this from
     * {@link #noDebugger()} matters: the two have completely different causes and fixes.
     */
    private Response debuggerStartFailed() {
        return Response.err(MSG_DEBUGGER_START_FAILED);
    }

    private Response noTrace() {
        return Response.err("No active debug trace. Attach to a process first via the " +
                "Debugger's connection panel or debugger_launch.");
    }

    private Response noTarget() {
        return Response.err("No live target connection. The trace exists but the target " +
                "is not connected. Re-attach to the process.");
    }

    // ========================================================================
    // Helper: get current trace context
    // ========================================================================

    private record TraceContext(
            PluginTool tool,
            DebuggerTraceManagerService traceMgr,
            Trace trace,
            DebuggerCoordinates coords,
            TracePlatform platform,
            TraceThread thread,
            long snap
    ) {}

    private TraceContext getContext() {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return null;
        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (traceMgr == null) return null;
        DebuggerCoordinates coords = traceMgr.getCurrent();
        Trace trace = coords.getTrace();
        if (trace == null) return null;
        TracePlatform platform = coords.getPlatform();
        if (platform == null) {
            platform = trace.getPlatformManager().getHostPlatform();
        }
        return new TraceContext(tool, traceMgr, trace, coords,
                platform, coords.getThread(), coords.getSnap());
    }

    private DebuggerTargetMethodCore.TargetContext
            getTargetMethodContext() {
        if (getDebuggerTool() == null) {
            throw new DebuggerTargetMethodCore.TargetMethodException(
                    "debugger_unavailable",
                    "no debugger tool with TraceRMI services is active");
        }
        TraceContext ctx = getContext();
        if (ctx == null) {
            throw new DebuggerTargetMethodCore.TargetMethodException(
                    "no_active_trace",
                    "no active debugger trace is selected");
        }
        return getTargetMethodContext(ctx);
    }

    private DebuggerTargetMethodCore.TargetContext getTargetMethodContext(TraceContext ctx) {
        Target target = getTarget(ctx);
        if (target == null || !target.isValid()) {
            throw new DebuggerTargetMethodCore.TargetMethodException(
                    "no_live_target",
                    "the active trace has no valid live target");
        }
        TraceRmiService traceRmi =
                ctx.tool.getService(TraceRmiService.class);
        if (traceRmi == null) {
            throw new DebuggerTargetMethodCore.TargetMethodException(
                    "trace_rmi_service_unavailable",
                    "the active debugger tool has no TraceRMI service");
        }
        TraceRmiConnection owner =
                DebuggerTargetMethodCore.selectUniqueOwner(
                        traceRmi.getAllConnections(), ctx.trace);
        KeyPath path =
                ctx.coords == null ? null : ctx.coords.getPath();
        DebuggerStateWaiter.ExecutionState state =
                executionState(ctx, target);
        return new DebuggerTargetMethodCore.TargetContext(
                ctx.trace, owner, ctx.trace.getName(), ctx.snap, target.getSnap(),
                state.name(), path == null ? null : path.toString(),
                currentProgramCounter(ctx));
    }

    private String currentProgramCounter(TraceContext ctx) {
        if (ctx.thread == null) {
            return null;
        }
        try {
            TraceStack stack = ctx.trace.getStackManager()
                    .getLatestStack(ctx.thread, ctx.snap);
            if (stack == null) {
                return null;
            }
            int frameLevel =
                    ctx.coords == null ? 0 : ctx.coords.getFrame();
            TraceStackFrame frame =
                    stack.getFrame(
                            ctx.snap, Math.max(0, frameLevel), false);
            Address pc =
                    frame == null ? null :
                        frame.getProgramCounter(ctx.snap);
            return pc == null ? null : pc.toString();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private Map<String, Object> targetState(
            DebuggerTargetMethodCore.TargetContext context) {
        Map<String, Object> state = new LinkedHashMap<>();
        state.put("trace_name", context.traceName());
        state.put("snapshot", context.snapshot());
        state.put("target_snapshot", context.targetSnapshot());
        state.put("execution_state", context.executionState());
        state.put("execution_state_source", "trace_execution_state_at_target_snapshot");
        state.put("connection_description",
                context.owner().getDescription());
        state.put("active_object_path", context.activeObjectPath());
        addSnapshotPc(state, context.programCounter());
        return state;
    }

    static void addSnapshotPc(Map<String, Object> state, String snapshotPc) {
        // A live stop and the selected trace coordinates are observed independently.
        // Neither PC equality nor a transaction event proves that they describe the same stop.
        state.put("pc", null);
        state.put("snapshot_pc", snapshotPc);
        state.put("pc_freshness", snapshotPc == null ? "unavailable" : "unverified");
    }

    static Response snapshotResponse(Map<String, Object> state) {
        return Response.text(JsonHelper.toJsonWithNulls(state));
    }

    private Response targetMethodFailure(
            DebuggerTargetMethodCore.TargetMethodException error) {
        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("code", error.code());
        detail.put("message", error.getMessage());
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("ok", false);
        response.put("error", detail);
        if ("target_method_timeout".equals(error.code())) {
            response.put("timeout_layer", "generic");
        }
        response.put("outcome_unknown", error.outcomeUnknown());
        return Response.ok(response);
    }

    private Target getTarget(TraceContext ctx) {
        DebuggerTargetService targetSvc =
                ctx.tool.getService(DebuggerTargetService.class);
        if (targetSvc == null) return null;
        return targetSvc.getTarget(ctx.trace);
    }

    private Address parseAddress(Trace trace, String addrStr) {
        if (addrStr == null || addrStr.isEmpty()) return null;
        String normalized = addrStr.startsWith("0x")
                ? addrStr.substring(2) : addrStr;
        AddressFactory factory = trace.getBaseAddressFactory();
        return factory.getAddress(normalized);
    }

    private Program resolveExplicitProgram(String requestedName) {
        if (requestedName == null || requestedName.isBlank()) {
            return null;
        }
        String requested = requestedName.trim();
        List<Program> matches = Arrays.stream(programProvider.getAllOpenPrograms())
                .filter(Objects::nonNull)
                .filter(program -> program.getName().equalsIgnoreCase(requested) ||
                        program.getDomainFile() != null &&
                                requested.equals(program.getDomainFile().getPathname()))
                .toList();
        return matches.size() == 1 ? matches.get(0) : null;
    }

    // ========================================================================
    // Session management
    // ========================================================================

    static TraceRmiLaunchOffer selectLaunchOffer(Collection<TraceRmiLaunchOffer> offers,
                                                 String preferredOffer) {
        if (preferredOffer != null && !preferredOffer.isBlank()) {
            return DebuggerAttachSemantics.selectOffer(offers, preferredOffer);
        }

        List<TraceRmiLaunchOffer> candidates = offers.stream()
                .filter(TraceRmiLaunchOffer::supportsImage)
                .toList();
        if (candidates.isEmpty()) {
            candidates = List.copyOf(offers);
        }
        for (TraceRmiLaunchOffer offer : candidates) {
            if ("dbgeng".equalsIgnoreCase(offer.getTitle()) ||
                    offer.getConfigName().toLowerCase(Locale.ROOT).contains("local-dbgeng")) {
                return offer;
            }
        }
        return candidates.isEmpty() ? null : candidates.get(0);
    }

    private ValStr<?> decodeLaunchValue(LaunchParameter<?> param, String value) {
        return param.decode(value);
    }

    private void setLaunchArgument(Map<String, ValStr<?>> args,
                                   Map<String, LaunchParameter<?>> parameters,
                                   String name,
                                   String value) {
        LaunchParameter<?> param = parameters.get(name);
        if (param != null) {
            args.put(name, decodeLaunchValue(param, value));
        }
    }

    private List<Map<String, Object>> describeLaunchParameters(TraceRmiLaunchOffer offer) {
        List<Map<String, Object>> result = new ArrayList<>();
        for (Map.Entry<String, LaunchParameter<?>> entry : offer.getParameters().entrySet()) {
            LaunchParameter<?> param = entry.getValue();
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("name", entry.getKey());
            info.put("display", param.display());
            info.put("type", param.type().getSimpleName());
            info.put("required", param.required());
            info.put("default", param.defaultValue() != null ? param.defaultValue().str() : null);
            result.add(info);
        }
        return result;
    }

    private DebuggerStateWaiter.ExecutionState executionState(TraceContext ctx, Target target) {
        return DebuggerStateWaiter.state(target, ctx.trace,
                ctx.coords == null ? null : ctx.coords.getObject());
    }

    private Map<String, Target.ActionEntry> collectTargetActions(Target target,
                                                                 ActionName actionName) {
        return target.collectActions(actionName, null,
                Target.ObjectArgumentPolicy.CURRENT_AND_RELATED);
    }

    private Target.ActionEntry enabledAction(Map<String, Target.ActionEntry> actions) {
        return actions.values().stream().filter(a -> a.isEnabled() && !a.requiresPrompt())
                .max(java.util.Comparator.comparingLong(Target.ActionEntry::specificity))
                .orElseThrow(() -> new IllegalStateException("No enabled action is available for the selected target"));
    }

    private void invokeTargetAction(Target.ActionEntry action) throws Exception {
        if (action.requiresPrompt()) {
            throw new IllegalStateException("Action requires a Ghidra UI prompt: " +
                    action.display());
        }
        action.invokeAsync(false).get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS);
    }

    private long remainingAttachNanos(long startedNanos, long timeoutNanos)
            throws TimeoutException {
        long remaining = timeoutNanos - (System.nanoTime() - startedNanos);
        if (remaining <= 0) {
            throw new TimeoutException("Attach timeout expired");
        }
        return remaining;
    }

    /** Retains the otherwise unreferenced acceptor::cancel listener held weakly by Ghidra. */
    private static final class LaunchMonitor extends ConsoleTaskMonitor {
        private final List<CancelledListener> retained = new ArrayList<>();
        private final Map<Long, Leader> spawned = new LinkedHashMap<>();
        private final Set<Leader> cleanupStarted = new HashSet<>();
        private DebuggerLaunchLog log;
        private TraceRmiAcceptor acceptor;
        private boolean aborted;

        LaunchMonitor() {
            setCancelEnabled(true);
        }

        LaunchResult launchProgram(PluginTool tool, TraceRmiLaunchOffer offer,
                LaunchConfigurator configurator) {
            Runnable stopObserving = DebuggerLauncherProcesses.observe(this::leaderStarted);
            Runnable stopListening = listen(tool);
            try {
                if (isCancelled()) throw new CancellationException();
                return offer.launchProgram(this, configurator);
            } finally {
                try {
                    stopListening.run();
                } finally {
                    stopObserving.run();
                }
            }
        }

        private Runnable listen(PluginTool tool) {
            try {
                TraceRmiService service = tool.getService(TraceRmiService.class);
                if (service != null) {
                    Thread launcher = Thread.currentThread();
                    TraceRmiServiceListener listener = new TraceRmiServiceListener() {
                        @Override
                        public void waitingAccept(TraceRmiAcceptor waiting) {
                            if (Thread.currentThread() == launcher) accepting(waiting);
                        }
                    };
                    service.addTraceServiceListener(listener);
                    return () -> {
                        try {
                            service.removeTraceServiceListener(listener);
                        } catch (RuntimeException error) {
                            DebuggerLauncherProcesses.warn("Could not remove the debugger acceptor listener", error);
                        }
                    };
                }
            } catch (RuntimeException error) {
                DebuggerLauncherProcesses.warn("Could not observe the debugger acceptor", error);
            }
            return () -> {};
        }

        private synchronized void accepting(TraceRmiAcceptor waiting) {
            acceptor = waiting;
            if (log != null) log.accepting(waiting);
            // Ghidra installs its own listener only after spawning the PTY.
            if (aborted) cancelAcceptor();
        }

        private void cancelAcceptor() {
            try {
                if (acceptor != null && !acceptor.isClosed()) acceptor.cancel();
            } catch (RuntimeException error) {
                DebuggerLauncherProcesses.warn("Could not cancel the debugger acceptor", error);
            }
        }

        private void leaderStarted(Leader leader) {
            synchronized (this) {
                spawned.put(leader.pid(), leader);
                if (!aborted) return;
            }
            // A timeout can precede PTY creation, even when Ghidra later returns no sessions.
            terminate(List.of(leader), true);
        }

        synchronized List<Leader> leaders(LaunchResult result) {
            try {
                if (result == null || result.sessions().isEmpty()) return List.copyOf(spawned.values());
                List<Leader> leaders = new ArrayList<>();
                for (long pid : DebuggerLauncherProcesses.sessionLeaders(result.sessions())) {
                    Leader observed = spawned.get(pid);
                    if (observed != null) leaders.add(observed);
                    else DebuggerLauncherProcesses.localLeader(pid).ifPresent(leaders::add);
                }
                return leaders;
            } catch (RuntimeException error) {
                DebuggerLauncherProcesses.warn("Could not identify the debugger launcher leaders", error);
                return List.of();
            }
        }

        synchronized List<Leader> beginAbort() {
            if (aborted) return null;
            List<Leader> leaders = List.copyOf(spawned.values());
            aborted = true;
            try {
                cancel();
            } catch (RuntimeException error) {
                DebuggerLauncherProcesses.warn("Could not cancel the debugger launch monitor", error);
            }
            cancelAcceptor();
            return leaders;
        }

        boolean terminate(List<Leader> leaders, boolean stopLeader) {
            if (log != null) log.processGroups(leaders);
            boolean groupsSignalled = !leaders.isEmpty();
            for (Leader leader : leaders) {
                synchronized (this) {
                    if (!cleanupStarted.add(leader)) continue;
                }
                var termination = DebuggerLauncherProcesses.terminate(leader, stopLeader);
                if (log != null) log.kill(leader, termination);
                groupsSignalled &= termination.groupSignalled();
            }
            return groupsSignalled;
        }

        void configured(Map<String, ValStr<?>> args) {
            if (log != null) log.configured(args);
        }

        void outcome(String status, Throwable error, LaunchResult result) {
            if (log != null) log.outcome(status, error, leaders(result));
        }

        @Override
        public synchronized void addCancelledListener(CancelledListener listener) {
            retained.add(listener);
            super.addCancelledListener(listener);
        }

        @Override
        public synchronized void removeCancelledListener(CancelledListener listener) {
            retained.remove(listener);
            super.removeCancelledListener(listener);
        }
    }

    private static Set<Long> terminalIds(PluginTool tool) {
        return Swing.runNow(() -> tool.getWindowManager()
                .getComponentProviders(TerminalProvider.class).stream()
                .map(TerminalProvider::getInstanceID)
                .collect(Collectors.toSet()));
    }

    private static String launchTerminalTail(PluginTool tool, Set<Long> terminalsBefore) {
        return Swing.runNow(() -> {
            List<String> lines = tool.getWindowManager()
                    .getComponentProviders(TerminalProvider.class).stream()
                    .filter(terminal -> !terminalsBefore.contains(terminal.getInstanceID()))
                    .flatMap(terminal -> readTerminalText(terminal, Integer.MAX_VALUE).text().lines())
                    .filter(line -> !line.isBlank())
                    .toList();
            return String.join("\n", lines.subList(Math.max(0, lines.size() - 15), lines.size()));
        });
    }

    private void releaseLaunch(LaunchResult result) {
        if (result.connection() != null) {
            try {
                result.connection().close();
            } catch (Exception e) {
                Msg.warn(this, "Failed to close debugger launch connection", e);
            }
        }
        if (result.acceptor() != null) {
            try {
                result.acceptor().cancel();
            } catch (Exception e) {
                Msg.warn(this, "Failed to cancel debugger launch acceptor", e);
            }
        }
        for (TerminalSession session : result.sessions().values()) {
            try {
                session.terminate();
            } catch (Exception e) {
                Msg.warn(this, "Failed to terminate debugger launch session", e);
            }
        }
    }

    private void releaseFailedLaunch(LaunchMonitor monitor, LaunchResult result) {
        boolean interrupted = Thread.interrupted();
        try {
            List<Leader> leaders = monitor.leaders(result);
            try {
                releaseLaunch(result);
            } catch (RuntimeException error) {
                DebuggerLauncherProcesses.warn("Could not release the debugger launch result", error);
            } finally {
                monitor.terminate(leaders, false);
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private boolean cancelFailedLaunch(LaunchMonitor monitor, CompletableFuture<LaunchResult> future) {
        boolean interrupted = Thread.interrupted();
        try {
            List<Leader> leaders = monitor.beginAbort();
            if (leaders == null) return false;
            boolean groupsSignalled = monitor.terminate(leaders, true);
            future.thenAccept(result -> releaseFailedLaunch(monitor, result));
            return groupsSignalled;
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static String describeFailure(Throwable failure) {
        String type = failure.getClass().getSimpleName();
        String message = failure.getMessage();
        return message == null || message.isBlank() ? type : type + ": " + message;
    }

    private static String launchTailSection(String tail) {
        return tail.isEmpty() ? "" : "\nLauncher terminal (last lines):\n" + tail;
    }

    private static boolean awaitThread(Trace trace, long deadlineNanos) throws InterruptedException {
        while (trace.getThreadManager().getAllThreads().isEmpty()) {
            long remainingNanos = deadlineNanos - System.nanoTime();
            if (remainingNanos <= 0) {
                return false;
            }
            TimeUnit.NANOSECONDS.sleep(Math.min(remainingNanos, TimeUnit.MILLISECONDS.toNanos(100)));
        }
        return true;
    }

    @McpTool(path = "/debugger/launch", method = "POST",
            description = "Launch an executable through Ghidra's Trace RMI debugger launcher")
    public Response launch(
            @Param(value = "executable_path", source = ParamSource.BODY, defaultValue = "",
                    description = "Absolute path to the executable to launch. Omit for connector "
                            + "offers that attach to an already-running target and expose no "
                            + "image parameter, such as the VICE C64 debugger.") String executablePath,
            @Param(value = "args", source = ParamSource.BODY, defaultValue = "",
                    description = "Command-line arguments to pass to the executable") String args,
            @Param(value = "cwd", source = ParamSource.BODY, defaultValue = "",
                    description = "Working directory hint for launchers that expose one") String cwd,
            @Param(value = "timeout_seconds", source = ParamSource.BODY, defaultValue = "60",
                    description = "Maximum seconds to wait for the debugger trace") int timeoutSeconds,
            @Param(value = "program", source = ParamSource.BODY, defaultValue = "",
                    description = "Program path/name to use for static mapping") String programName,
            @Param(value = "offer", source = ParamSource.BODY, defaultValue = "",
                    description = "Optional launcher title or config name, e.g. dbgeng") String preferredOffer,
            @Param(value = "launcher_args", source = ParamSource.BODY, optional = true,
                    schemaFragment = "{\"type\":\"object\"}",
                    description = "Optional JSON object keyed by exact parameter names returned "
                            + "by debugger_launch_offers. Values must be strings, numbers, or "
                            + "booleans and override the launcher's saved/default values. Names may omit the env: prefix.") Object launcherArgs,
            @Param(value = "python_executable", source = ParamSource.BODY, defaultValue = "",
                    description = "Optional Python executable for Python-backed debugger launchers") String pythonExecutable) {
        PluginTool tool;
        try {
            // Cold-start of the Debugger tool template takes longer than 20s
            // when its plugin set hasn't been instantiated yet in this process.
            // Subsequent /debugger/launch calls hit the cached tool instantly.
            tool = getOrStartDebuggerTool(60);
        } catch (TimeoutException e) {
            return Response.err("Timed out while auto-starting Ghidra's Debugger tool. " +
                    "Open the Debugger tool manually, then retry debugger_launch.");
        }
        if (tool == null) return debuggerStartFailed();

        TraceRmiLauncherService launcherSvc =
                tool.getService(TraceRmiLauncherService.class);
        if (launcherSvc == null) {
            return Response.err("Trace RMI launcher service not available. Open CodeBrowser, " +
                    "enable Window > Debugger, and make sure the debugger launcher plugins are loaded.");
        }

        LaunchMonitor monitor = new LaunchMonitor();
        CompletableFuture<LaunchResult> launchFuture = null;
        LaunchResult result = null;
        boolean keepSession = false;
        try {
            ghidra.program.model.listing.Program program =
                    programProvider.resolveProgram(programName);
            if (program == null && programName != null && !programName.isEmpty()) {
                return Response.err("Open program missing or ambiguous: " + programName);
            }
            Collection<TraceRmiLaunchOffer> offers = launcherSvc.getOffers(program);
            if (offers.isEmpty()) {
                return Response.err("No debugger launch offers are available for " +
                        (program != null ? program.getName() : "the current program") +
                        ". Install/enable a backend such as Ghidra's dbgeng agent and " +
                        "open the executable in CodeBrowser first.");
            }

            TraceRmiLaunchOffer offer;
            try {
                offer = selectLaunchOffer(offers, preferredOffer);
            } catch (IllegalArgumentException e) {
                return Response.err(e.getMessage());
            }
            if (offer == null) {
                String available = offers.stream().map(TraceRmiLaunchOffer::getTitle)
                        .collect(Collectors.joining(", "));
                return Response.err("No debugger launch offer could be selected. " +
                        "Available offers: " + available);
            }

            // Connector-style offers attach to an already-running target (an emulator, a stub) and
            // expose no image parameter. Requiring one made every such offer unlaunchable.
            LaunchParameter<?> imageParam = offer.imageParameter();
            boolean haveExecutable = executablePath != null && !executablePath.isBlank();
            if (imageParam == null && haveExecutable) {
                return Response.err("Selected launcher '" + offer.getTitle() +
                        "' attaches to an already-running target and takes no executable, but " +
                        "executable_path was given. Omit it. Available parameters: " +
                        offer.getParameters().keySet());
            }
            if (imageParam != null && !haveExecutable && offer.requiresImage()) {
                return Response.err("Selected launcher '" + offer.getTitle() +
                        "' launches an executable, so executable_path is required.");
            }
            Map<String, String> launcherOverrides =
                    DebuggerLaunchSemantics.decodeLauncherArguments(
                            launcherArgs, offer.getParameters().keySet());

            boolean gdbRemote = GDB_REMOTE_CONFIG.equals(offer.getConfigName());
            String launchHint = gdbRemote ? GDB_REMOTE_LAUNCH_HINT : LAUNCH_HINT;
            int waitSeconds = Math.max(1, timeoutSeconds);
            monitor.log = DebuggerLaunchLog.open("debugger_launch", offer, launcherOverrides);
            long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(waitSeconds);
            Set<Long> terminalsBefore = terminalIds(tool);
            // Effective gdb remote target type, saved values included: extended-remote may
            // legitimately connect to a gdbserver --multi that has no process yet.
            AtomicReference<String> gdbTargetType = new AtomicReference<>("");
            launchFuture = CompletableFuture.supplyAsync(() ->
                    monitor.launchProgram(tool, offer, new LaunchConfigurator() {
                        @Override
                        public Map<String, ValStr<?>> configureLauncher(
                                TraceRmiLaunchOffer launchOffer,
                                Map<String, ValStr<?>> launchArgs,
                                RelPrompt relPrompt) {
                            if (monitor.isCancelled()) return null;
                            Map<String, ValStr<?>> configured = new LinkedHashMap<>(launchArgs);
                            if (imageParam != null) {
                                if (haveExecutable) {
                                    configured.put(imageParam.name(),
                                            decodeLaunchValue(imageParam, executablePath));
                                } else if (imageParam.defaultValue() != null) {
                                    configured.put(imageParam.name(), imageParam.defaultValue());
                                } else {
                                    configured.remove(imageParam.name());
                                }
                            }
                            if (args != null && !args.isBlank()) {
                                setLaunchArgument(configured, launchOffer.getParameters(), "args", args);
                                setLaunchArgument(configured, launchOffer.getParameters(), "env:OPT_TARGET_ARGS", args);
                            }
                            if (cwd != null && !cwd.isBlank()) {
                                setLaunchArgument(configured, launchOffer.getParameters(), "cwd", cwd);
                                setLaunchArgument(configured, launchOffer.getParameters(), "env:CWD", cwd);
                                setLaunchArgument(configured, launchOffer.getParameters(), "env:OPT_CWD", cwd);
                                setLaunchArgument(configured, launchOffer.getParameters(), "env:OPT_TARGET_DIR", cwd);
                            }
                            if (pythonExecutable != null && !pythonExecutable.isBlank()) {
                                setLaunchArgument(configured, launchOffer.getParameters(),
                                        "env:OPT_PYTHON_EXE", pythonExecutable);
                            }
                            for (Map.Entry<String, String> entry :
                                    launcherOverrides.entrySet()) {
                                setLaunchArgument(configured, launchOffer.getParameters(),
                                        entry.getKey(), entry.getValue());
                            }
                            gdbTargetType.set(ValStr.normStr(configured.get("env:OPT_TARGET_TYPE")));
                            monitor.configured(configured);
                            return configured;
                        }
                    }));

            try {
                result = launchFuture.get(waitSeconds, TimeUnit.SECONDS);
            } catch (TimeoutException e) {
                monitor.outcome("timed_out", e, null);
                String tail = launchTerminalTail(tool, terminalsBefore);
                boolean groupsSignalled = cancelFailedLaunch(monitor, launchFuture);
                return Response.err("Debugger launch using '" + offer.getTitle() + "' timed out after " +
                        waitSeconds + "s and was cancelled." +
                        (groupsSignalled ? " Its launcher process group was terminated." : "") +
                        launchHint + launchTailSection(tail));
            }

            if (result.exception() instanceof NoStaticMappingException) {
                monitor.outcome("failed", result.exception(), result);
                keepSession = true; // Ghidra leaves this trace open for the user to map.
                return Response.err("Debugger launch failed using '" + offer.getTitle() + "': " +
                        result.exception().getMessage() +
                        ". Check Ghidra's launcher terminal and debugger backend setup.");
            }
            if (result.exception() != null) {
                monitor.outcome("failed", result.exception(), result);
                String tail = launchTerminalTail(tool, terminalsBefore);
                return Response.err("Debugger launch failed using '" + offer.getTitle() + "': " +
                        describeFailure(result.exception()) + ". The launch was terminated." +
                        launchHint + launchTailSection(tail));
            }
            if (result.trace() == null) {
                monitor.outcome("no_trace", null, result);
                String tail = launchTerminalTail(tool, terminalsBefore);
                return Response.err("Debugger launch using '" + offer.getTitle() +
                        "' produced no trace. The launch was terminated." +
                        launchHint + launchTailSection(tail));
            }
            if (gdbRemote && !"extended-remote".equals(gdbTargetType.get())) {
                // At most 5 s within the launch budget, but at least 1 s, so a launch that
                // finished just before its deadline is not failed before its thread appears.
                long threadWaitNanos = Math.max(TimeUnit.SECONDS.toNanos(1), Math.min(
                        TimeUnit.SECONDS.toNanos(5), deadlineNanos - System.nanoTime()));
                long threadDeadlineNanos = System.nanoTime() + threadWaitNanos;
                boolean hasThread;
                try {
                    hasThread = awaitThread(result.trace(), threadDeadlineNanos);
                } catch (InterruptedException e) {
                    monitor.outcome("interrupted", e, result);
                    Thread.currentThread().interrupt();
                    return Response.err("Debugger launch using '" + offer.getTitle() +
                            "' was interrupted while waiting for a GDB target thread." + launchHint);
                }
                if (!hasThread) {
                    monitor.outcome("no_target_thread", null, result);
                    String tail = launchTerminalTail(tool, terminalsBefore);
                    return Response.err("Debugger launch using 'gdb remote' created a trace but GDB has no " +
                            "target thread, so 'target remote' most likely failed. The launch was terminated." +
                            launchHint + launchTailSection(tail));
                }
            }

            Map<String, Object> response = new LinkedHashMap<>();
            response.put("status", "launched");
            response.put("offer_title", offer.getTitle());
            response.put("offer_config_name", offer.getConfigName());
            response.put("trace_name", result.trace().getName());
            response.put("executable_path", executablePath);
            response.put("args", args);
            response.put("program", program != null ? program.getName() : null);
            Response launched = Response.ok(response);
            monitor.outcome("launched", null, result);
            keepSession = true;
            return launched;
        } catch (Exception e) {
            monitor.outcome(e instanceof InterruptedException ? "interrupted" : "failed", e, result);
            return Response.err("Debugger launch failed: " + e.getMessage());
        } finally {
            if (!keepSession && result != null) releaseFailedLaunch(monitor, result);
            else if (!keepSession && launchFuture != null) cancelFailedLaunch(monitor, launchFuture);
        }
    }

    @McpTool(path = "/debugger/attach", method = "POST",
            description = "Attach a selected TraceRMI backend to a native process by PID")
    public Response attach(
            @Param(value = "offer", source = ParamSource.BODY,
                    description = "Offer configuration name or title (exact or unique substring, case-insensitive)") String requestedOffer,
            @Param(value = "pid", source = ParamSource.BODY,
                    description = "Positive operating-system process ID") int pid,
            @Param(value = "program", source = ParamSource.BODY,
                    description = "Open Ghidra program used to discover launch offers") String programName,
            @Param(value = "timeout_seconds", source = ParamSource.BODY, defaultValue = "60",
                    description = "Overall backend launch and attach timeout") int timeoutSeconds) {
        if (pid <= 0) {
            return Response.err("PID must be positive");
        }
        if (programName == null || programName.isBlank()) {
            return Response.err("An explicit open program is required for debugger attach");
        }
        if (timeoutSeconds <= 0) {
            return Response.err("Attach timeout must be positive");
        }

        PluginTool tool;
        try {
            tool = getOrStartDebuggerTool(60);
        } catch (TimeoutException e) {
            return Response.err("Timed out while auto-starting Ghidra's Debugger tool");
        }
        if (tool == null) return debuggerStartFailed();

        TraceRmiLauncherService launcherSvc = tool.getService(TraceRmiLauncherService.class);
        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (launcherSvc == null || traceMgr == null) {
            return Response.err("Trace RMI launcher services are not available");
        }

        LaunchResult result = null;
        CompletableFuture<LaunchResult> launchFuture = null;
        LaunchMonitor monitor = new LaunchMonitor();
        Set<Long> terminalsBefore = null;
        boolean attached = false;
        long startedNanos = System.nanoTime();
        long timeoutNanos = TimeUnit.SECONDS.toNanos(timeoutSeconds);
        try {
            ghidra.program.model.listing.Program program =
                    programProvider.resolveProgram(programName);
            if (program == null) {
                return Response.err("Open program not found: " + programName);
            }

            Collection<TraceRmiLaunchOffer> offers = launcherSvc.getOffers(program);
            TraceRmiLaunchOffer offer;
            try {
                offer = DebuggerAttachSemantics.selectOffer(offers, requestedOffer);
            } catch (IllegalArgumentException e) {
                return Response.err(e.getMessage());
            }
            DebuggerAttachSemantics.requireAttachOnlyOffer(offer);
            LaunchParameter<?> imageParameter = offer.imageParameter();

            terminalsBefore = terminalIds(tool);
            monitor.log = DebuggerLaunchLog.open("debugger_attach", offer, Map.of());
            launchFuture = CompletableFuture.supplyAsync(() ->
                    monitor.launchProgram(tool, offer, new LaunchConfigurator() {
                        @Override
                        public Map<String, ValStr<?>> configureLauncher(
                                TraceRmiLaunchOffer launchOffer,
                                Map<String, ValStr<?>> launchArgs,
                                RelPrompt relPrompt) {
                            if (monitor.isCancelled()) return null;
                            if (imageParameter == null) {
                                monitor.configured(launchArgs);
                                return launchArgs;
                            }
                            Map<String, ValStr<?>> configured =
                                    new LinkedHashMap<>(launchArgs);
                            configured.put(imageParameter.name(),
                                    decodeLaunchValue(imageParameter, ""));
                            monitor.configured(configured);
                            return configured;
                        }
                    }));
            try {
                result = launchFuture.get(
                        remainingAttachNanos(startedNanos, timeoutNanos),
                        TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                monitor.outcome("timed_out", e, null);
                return Response.err("Debugger attach timed out while starting '" +
                        offer.getTitle() + "'" +
                        launchTailSection(launchTerminalTail(tool, terminalsBefore)));
            }

            if (result.exception() != null) {
                monitor.outcome("failed", result.exception(), result);
                return Response.err("Debugger backend failed using '" + offer.getTitle() +
                        "': " + describeFailure(result.exception()) +
                        launchTailSection(launchTerminalTail(tool, terminalsBefore)));
            }
            if (result.connection() == null || result.trace() == null) {
                monitor.outcome("no_trace", null, result);
                return Response.err("Debugger backend '" + offer.getTitle() +
                        "' did not create a Trace RMI connection and trace" +
                        launchTailSection(launchTerminalTail(tool, terminalsBefore)));
            }

            RemoteMethod method = DebuggerAttachSemantics.selectAttachMethod(
                    result.connection().getMethods().getByAction(ActionName.ATTACH));
            DebuggerCoordinates launchCoordinates = traceMgr.getCurrentFor(result.trace());
            var objectManager = result.trace().getObjectManager();
            var rootSchema = objectManager.getRootSchema();
            if (rootSchema == null) {
                monitor.outcome("no_object_schema", null, result);
                return Response.err("Debugger backend '" + offer.getTitle() +
                        "' created a trace without an object schema" +
                        launchTailSection(launchTerminalTail(tool, terminalsBefore)));
            }
            var currentObject = launchCoordinates == null ? null :
                    launchCoordinates.getObject();
            var rootObject = objectManager.getRootObject();
            Map<String, Object> arguments = DebuggerAttachSemantics.buildArguments(
                    method,
                    rootSchema.getContext(),
                    schema -> currentObject == null ? null :
                            currentObject.findSuitableSchema(schema),
                    schema -> rootObject == null ? null : rootObject.findSuitableSchema(schema),
                    pid);
            method.invokeAsync(arguments).get(
                    remainingAttachNanos(startedNanos, timeoutNanos),
                    TimeUnit.NANOSECONDS);

            DebuggerCoordinates postAttachCoordinates =
                    traceMgr.getCurrentFor(result.trace());
            DebuggerTargetService targetSvc = tool.getService(DebuggerTargetService.class);
            Target target = targetSvc == null ? null : targetSvc.getTarget(result.trace());
            TraceExecutionState state = target == null || postAttachCoordinates == null ||
                    postAttachCoordinates.getThread() == null ? null :
                    target.getThreadExecutionState(postAttachCoordinates.getThread());
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("status", "attached");
            response.put("pid", pid);
            response.put("offer_title", offer.getTitle());
            response.put("offer_config_name", offer.getConfigName());
            response.put("trace_name", result.trace().getName());
            response.put("method", method.name());
            response.put("target_description", target == null ? null : target.describe());
            response.put("execution_state", state == null ? "UNKNOWN" : state.name());
            attached = true;
            Response responseOk = Response.ok(response);
            monitor.outcome("attached", null, result);
            return responseOk;
        } catch (InterruptedException e) {
            monitor.outcome("interrupted", e, result);
            String tail = launchTerminalTail(tool, terminalsBefore);
            Thread.currentThread().interrupt();
            return Response.err("Debugger attach was interrupted" + launchTailSection(tail));
        } catch (TimeoutException e) {
            monitor.outcome("timed_out", e, result);
            return Response.err("Debugger attach timed out after " + timeoutSeconds + "s" +
                    launchTailSection(launchTerminalTail(tool, terminalsBefore)));
        } catch (Exception e) {
            monitor.outcome("failed", e, result);
            String tail = terminalsBefore == null ? "" : launchTerminalTail(tool, terminalsBefore);
            return Response.err("Debugger attach failed: " + describeFailure(e) +
                    launchTailSection(tail));
        } finally {
            if (!attached && result != null) {
                releaseFailedLaunch(monitor, result);
            } else if (!attached && launchFuture != null) {
                cancelFailedLaunch(monitor, launchFuture);
            }
        }
    }

    @McpTool(path = "/debugger/status",
            description = "Get debugger status: active trace, thread, execution state, module count; snapshot_pc belongs to the selected trace snapshot and may precede the live stop")
    public Response getStatus() {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return noDebugger();

        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (traceMgr == null) return noDebugger();

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("debugger_active", true);

        TraceContext ctx = getContext();
        if (ctx == null) {
            status.put("trace_active", false);
            status.put("open_traces", traceMgr.getOpenTraces().size());
            return Response.ok(status);
        }

        Trace trace = ctx.trace;

        status.put("trace_active", true);
        status.put("trace_name", trace.getName());
        status.put("open_traces", traceMgr.getOpenTraces().size());

        DebuggerCoordinates coords = ctx.coords;
        status.put("snap", coords.getSnap());

        TraceThread thread = coords.getThread();
        if (thread != null) {
            status.put("thread", thread.getName(coords.getSnap()));
        }

        // Check target/execution state
        DebuggerTargetService targetSvc =
                tool.getService(DebuggerTargetService.class);
        if (targetSvc != null) {
            Target target = targetSvc.getTarget(trace);
            if (target != null && target.isValid()) {
                status.put("target_connected", true);
                status.put("target_description", target.describe());
                status.put("execution_state", executionState(ctx, target).name());
                status.put("execution_state_source", "trace_execution_state_at_target_snapshot");
            } else {
                status.put("target_connected", false);
            }
        }

        // Module count
        try {
            Collection<? extends TraceModule> modules =
                    trace.getModuleManager().getAllModules();
            status.put("module_count", modules.size());
        } catch (Exception e) {
            status.put("module_count", 0);
        }

        try {
            DebuggerTargetMethodCore.Discovery discovery =
                    targetMethodCore.describe(
                            getTargetMethodContext(ctx));
            DebuggerTargetMethodCore.TargetContext targetContext =
                    discovery.context();
            status.put("target_valid", true);
            status.put("target_token", discovery.targetToken());
            status.put("snapshot", targetContext.snapshot());
            status.put("target_snapshot", targetContext.targetSnapshot());
            status.put("connection_description",
                    targetContext.owner().getDescription());
            status.put("active_object_path",
                    targetContext.activeObjectPath());
            status.put("execution_state",
                    targetContext.executionState());
            addSnapshotPc(status, targetContext.programCounter());
        } catch (DebuggerTargetMethodCore.TargetMethodException e) {
            status.put("target_valid", false);
            status.put("target_error",
                    Map.of("code", e.code(),
                            "message", e.getMessage()));
        } catch (RuntimeException e) {
            status.put("target_valid", false);
            status.put("target_error",
                    Map.of("code", "target_status_failed",
                            "message",
                            "failed to inspect active target: "
                                    + e.getMessage()));
        }

        return snapshotResponse(status);
    }

    private record TerminalText(String text, int availableLines, int returnedLines) {}

    private static TerminalText readTerminalText(TerminalProvider terminal, int maxLines) {
        int columns = terminal.getColumns();
        int lastLine = terminal.getRows() - 1;
        while (lastLine >= 0 &&
                terminal.getRangeText(0, lastLine, columns, lastLine).isEmpty()) {
            lastLine--;
        }
        int availableLines = terminal.getScrollBackRows() + lastLine + 1;
        int returnedLines = Math.min(maxLines, availableLines);
        String text = returnedLines == 0 ? "" : terminal.getRangeText(
                0, lastLine - returnedLines + 1, columns, lastLine);
        return new TerminalText(text, availableLines, returnedLines);
    }

    @McpTool(path = "/debugger/terminal_output",
            description = "Read retained debugger terminal tails, including terminated sessions. " +
                    "Check after debugger operations and shutdown for asynchronous errors. " +
                    "Starting another terminal removes terminated tabs.")
    public Response terminalOutput(
            @Param(value = "max_lines", defaultValue = "100",
                    schemaFragment = "{\"minimum\":1}",
                    description = "Maximum terminal rows per tab; request available_lines " +
                            "to read all retained text") int maxLines) {
        if (maxLines < 1) {
            return Response.err("max_lines must be positive");
        }
        return Swing.runNow(() -> {
            PluginTool tool = getDebuggerTool();
            if (tool == null) return noDebugger();

            List<Map<String, Object>> terminals = new ArrayList<>();
            for (TerminalProvider terminal : tool.getWindowManager()
                    .getComponentProviders(TerminalProvider.class)) {
                TerminalText text = readTerminalText(terminal, maxLines);
                Map<String, Object> result = new LinkedHashMap<>();
                result.put("terminal_id", terminal.getInstanceID());
                result.put("title", terminal.getTitle());
                result.put("subtitle", terminal.getSubTitle());
                result.put("terminated", terminal.isTerminated());
                result.put("text", text.text());
                result.put("available_lines", text.availableLines());
                result.put("returned_lines", text.returnedLines());
                result.put("truncated", text.returnedLines() < text.availableLines());
                terminals.add(result);
            }
            return Response.ok(Map.of("terminals", terminals));
        });
    }

    @McpTool(path = "/debugger/target_methods",
            description = "Discover typed remote methods exposed by the exact active TraceRMI target")
    public Response targetMethods() {
        try {
            DebuggerTargetMethodCore.Discovery discovery =
                    targetMethodCore.describe(
                            getTargetMethodContext());
            Map<String, Object> response =
                    targetState(discovery.context());
            response.put("ok", true);
            response.put("target_token",
                    discovery.targetToken());
            List<Map<String, Object>> methods = new ArrayList<>();
            for (DebuggerTargetMethodCore.MethodDescription method :
                    discovery.methods()) {
                Map<String, Object> described =
                        new LinkedHashMap<>();
                described.put("name", method.name());
                described.put("action", method.action());
                described.put("display", method.display());
                described.put("description",
                        method.description());
                described.put("return_type",
                        method.returnType());
                List<Map<String, Object>> parameters =
                        new ArrayList<>();
                for (DebuggerTargetMethodCore.ParameterDescription
                        parameter : method.parameters()) {
                    Map<String, Object> item =
                            new LinkedHashMap<>();
                    item.put("name", parameter.name());
                    item.put("type", parameter.type());
                    TraceObjectSchema rootSchema = discovery.context().trace()
                            .getObjectManager().getRootSchema();
                    TraceObjectSchema schema = rootSchema == null ? null : rootSchema.getContext()
                            .getSchemaOrNull(new SchemaName(parameter.type()));
                    if (schema != null && schema.getType() == TraceObject.class) {
                        item.put("input_format", "{\"object_path\":\"<canonical trace object path>\"}");
                    }
                    item.put("required",
                            parameter.required());
                    item.put("default_available",
                            parameter.defaultAvailable());
                    item.put("default",
                            parameter.defaultAvailable()
                                    ? parameter.defaultValue()
                                    : null);
                    item.put("display",
                            parameter.display());
                    item.put("description",
                            parameter.description());
                    parameters.add(item);
                }
                described.put("parameters", parameters);
                methods.add(described);
            }
            response.put("methods", methods);
            return snapshotResponse(response);
        } catch (DebuggerTargetMethodCore.TargetMethodException e) {
            return targetMethodFailure(e);
        } catch (RuntimeException e) {
            return targetMethodFailure(
                    new DebuggerTargetMethodCore.TargetMethodException(
                            "target_discovery_failed",
                            "failed to inspect active target: "
                                    + e.getMessage(), e));
        }
    }

    @McpTool(path = "/debugger/invoke_target_method",
            method = "POST",
            description = "Invoke one exact typed remote method on the active TraceRMI target; before and after snapshot_pc values may precede the live stop")
    public Response invokeTargetMethod(
            @Param(value = "target_token",
                    source = ParamSource.BODY,
                    description = "Opaque token returned by debugger_target_methods") String targetToken,
            @Param(value = "method",
                    source = ParamSource.BODY,
                    description = "Exact remote method name") String method,
            @Param(value = "arguments",
                    source = ParamSource.BODY,
                    schemaFragment = "{\"type\":\"object\"}",
                    description = "Native JSON object of typed remote-method arguments; trace object values use {\"object_path\":\"<canonical path>\"}") Object arguments,
            @Param(value = "timeout_ms",
                    source = ParamSource.BODY,
                    strictInteger = true,
                    schemaFragment = "{\"minimum\":1,\"maximum\":60000}",
                    description = "Invocation timeout from 1 through 60000 milliseconds") long timeoutMs) {
        try {
            DebuggerTargetMethodCore.TargetContext before =
                    getTargetMethodContext();
            Object result = targetMethodCore.invoke(
                    before, targetToken, method,
                    arguments, timeoutMs);
            Map<String, Object> response =
                    new LinkedHashMap<>();
            response.put("ok", true);
            response.put("target_token", targetToken);
            response.put("method", method);
            response.put("result", result);
            response.put("before", targetState(before));
            try {
                DebuggerTargetMethodCore.TargetContext after =
                        getTargetMethodContext();
                response.put("after", targetState(after));
            } catch (DebuggerTargetMethodCore.TargetMethodException e) {
                response.put("after", null);
                response.put("after_error",
                        Map.of("code", e.code(),
                                "message", e.getMessage()));
            } catch (RuntimeException e) {
                response.put("after", null);
                response.put("after_error",
                        Map.of("code", "target_status_failed",
                                "message",
                                "failed to inspect target after "
                                        + "successful invocation: "
                                        + e.getMessage()));
            }
            return snapshotResponse(response);
        } catch (DebuggerTargetMethodCore.TargetMethodException e) {
            return targetMethodFailure(e);
        } catch (RuntimeException e) {
            return targetMethodFailure(
                    new DebuggerTargetMethodCore.TargetMethodException(
                            "target_method_failed",
                            "remote method invocation failed: "
                                    + e.getMessage(), e));
        }
    }

    @McpTool(path = "/debugger/wait_for_stop", method = "POST",
            description = "Wait for an inferred stopped or terminated state, or timeout; the recorded target snapshot may lag live execution and does not verify a committed or activated trace snapshot")
    public Response waitForStop(
            @Param(value = "timeout_ms", source = ParamSource.BODY,
                    description = "Maximum wait in milliseconds; zero performs a state check") long timeoutMs) {
        if (timeoutMs < 0) {
            return Response.err("Timeout must be non-negative");
        }
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target initialTarget = getTarget(ctx);
        if (initialTarget == null || !initialTarget.isValid()) return noTarget();

        DebuggerStateWaiter.EventSource events = new DebuggerStateWaiter.EventSource() {
            @Override
            public void addListener(DomainObjectListener listener) {
                ctx.trace.addListener(listener);
            }

            @Override
            public void removeListener(DomainObjectListener listener) {
                ctx.trace.removeListener(listener);
            }
        };
        try {
            DebuggerStateWaiter.WaitResult result = DebuggerStateWaiter.waitForStop(
                    events,
                    () -> {
                        Target current = getTarget(ctx);
                        if (current != null && current != initialTarget)
                            throw new IllegalStateException("Target changed while waiting");
                        return executionState(ctx, current);
                    },
                    timeoutMs);
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("state", result.state().name());
            response.put("stopped", result.stopped());
            response.put("terminated",
                    result.state() == DebuggerStateWaiter.ExecutionState.TERMINATED);
            response.put("timed_out", result.timedOut());
            response.put("timeout_ms", timeoutMs);
            response.put("state_source", "trace_execution_state_at_target_snapshot");
            response.put("trace_stop_committed", result.stopped() ? "unverified" : "not_applicable");
            response.put("state_note", "State is recorded at the target snapshot and may lag the live target; selected trace coordinates and snapshot PC may differ.");
            return Response.ok(response);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Response.err("Debugger stop wait was interrupted");
        } catch (Exception e) {
            return Response.err("Failed while waiting for debugger stop: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/traces",
            description = "List all open debug traces")
    public Response listTraces() {
        PluginTool tool = getDebuggerTool();
        if (tool == null) return noDebugger();

        DebuggerTraceManagerService traceMgr =
                tool.getService(DebuggerTraceManagerService.class);
        if (traceMgr == null) return noDebugger();

        Trace current = traceMgr.getCurrentTrace();
        List<Map<String, Object>> traces = new ArrayList<>();
        for (Trace t : traceMgr.getOpenTraces()) {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("name", t.getName());
            info.put("path", t.getDomainFile() == null ? null : t.getDomainFile().getPathname());
            info.put("current", t == current);
            try {
                info.put("module_count",
                        t.getModuleManager().getAllModules().size());
                info.put("thread_count",
                        t.getThreadManager().getAllThreads().size());
            } catch (Exception e) {
                // Non-critical
            }
            traces.add(info);
        }
        return Response.ok(traces);
    }

    @McpTool(path = "/debugger/close_trace", method = "POST",
            description = "Close an open trace by exact project path; disconnects its live target and discards unsaved trace changes")
    public Response closeTrace(
            @Param(value = "path", source = ParamSource.BODY,
                    description = "Exact project path from debugger_traces") String path) {
        if (path == null || !path.startsWith("/") || path.endsWith("/")) {
            return Response.err("path must be an exact absolute project file path");
        }
        PluginTool tool = getDebuggerTool();
        if (tool == null) return noDebugger();
        DebuggerTraceManagerService manager = tool.getService(DebuggerTraceManagerService.class);
        if (manager == null) return noDebugger();
        Project project = tool.getProject();
        if (project == null) return Response.err("No project is currently open");
        var file = project.getProjectData().getFile(path);
        if (file == null) return Response.err("Project file not found: " + path);
        AtomicReference<String> error = new AtomicReference<>();
        try {
            SwingUtilities.invokeAndWait(() -> {
                List<Trace> matches = manager.getOpenTraces().stream()
                    .filter(trace -> trace.getDomainFile() != null
                        && path.equals(trace.getDomainFile().getPathname())
                        && Objects.equals(file.getProjectLocator(),
                            trace.getDomainFile().getProjectLocator())).toList();
                if (matches.size() != 1) {
                    error.set("Expected one open trace at " + path + "; found " + matches.size());
                    return;
                }
                manager.closeTraceNoConfirm(matches.get(0));
            });
        } catch (Exception e) {
            return Response.err("Failed to close trace: " + e.getMessage());
        }
        if (error.get() != null) return Response.err(error.get());
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        try {
            while (file.isOpen() && System.nanoTime() < deadline) {
                Thread.sleep(100);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Response.err("Trace close was requested, but waiting for release was interrupted: " + path);
        }
        boolean released = !file.isOpen();
        return Response.ok(Map.of("success", true, "path", path, "released", released,
            "note", released ? "Trace released; delete_project_file can now delete it."
                : "Trace close was requested, but the file is still in use after 10 seconds; inspect other consumers before deleting."));
    }

    // ========================================================================
    // Execution control
    // ========================================================================

    @McpTool(path = "/debugger/resume", method = "POST",
            description = "Resume execution of the debugged process")
    public Response resume() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        try {
            Map<String, Target.ActionEntry> actions =
                    collectTargetActions(target, ActionName.RESUME);
            if (actions.isEmpty()) {
                return Response.err("Resume action not available in current state");
            }
            Target.ActionEntry action = enabledAction(actions);
            invokeTargetAction(action);
            return Response.ok(Map.of("status", "resumed"));
        } catch (Exception e) {
            return Response.err("Resume failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/interrupt", method = "POST",
            description = "Interrupt (break into) the running target")
    public Response interrupt() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        try {
            Map<String, Target.ActionEntry> actions =
                    collectTargetActions(target, ActionName.INTERRUPT);
            if (actions.isEmpty()) {
                return Response.err("Interrupt action not available in current state");
            }
            Target.ActionEntry action = actions.values().iterator().next();
            invokeTargetAction(action);
            return Response.ok(Map.of("status", "interrupted"));
        } catch (Exception e) {
            return Response.err("Interrupt failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_into", method = "POST",
            description = "Single-step into the next instruction (follows calls)")
    public Response stepInto() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        try {
            Map<String, Target.ActionEntry> actions =
                    collectTargetActions(target, ActionName.STEP_INTO);
            if (actions.isEmpty()) {
                return Response.err("Step into not available in current state");
            }
            Target.ActionEntry action = actions.values().iterator().next();
            invokeTargetAction(action);
            return Response.ok(Map.of("status", "stepped"));
        } catch (Exception e) {
            return Response.err("Step into failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_over", method = "POST",
            description = "Step over the next instruction (does not follow calls)")
    public Response stepOver() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        try {
            Map<String, Target.ActionEntry> actions =
                    collectTargetActions(target, ActionName.STEP_OVER);
            if (actions.isEmpty()) {
                return Response.err("Step over not available in current state");
            }
            Target.ActionEntry action = actions.values().iterator().next();
            invokeTargetAction(action);
            return Response.ok(Map.of("status", "stepped"));
        } catch (Exception e) {
            return Response.err("Step over failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/step_out", method = "POST",
            description = "Step out of the current function (run to return)")
    public Response stepOut() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        try {
            Map<String, Target.ActionEntry> actions =
                    collectTargetActions(target, ActionName.STEP_OUT);
            if (actions.isEmpty()) {
                return Response.err("Step out not available in current state");
            }
            Target.ActionEntry action = actions.values().iterator().next();
            invokeTargetAction(action);
            return Response.ok(Map.of("status", "stepped_out"));
        } catch (Exception e) {
            return Response.err("Step out failed: " + e.getMessage());
        }
    }

    // ========================================================================
    // Breakpoints
    // ========================================================================

    private boolean isCurrentBreakpointProcess(TraceContext ctx, Target target,
            DebuggerStateWaiter.ProcessResolution original) {
        TraceContext current = getContext();
        if (current == null || current.trace != ctx.trace || getTarget(ctx) != target ||
                !target.isValid()) {
            return false;
        }
        DebuggerStateWaiter.ProcessResolution now = DebuggerStateWaiter.resolveProcess(
                current.trace, current.coords.getObject(), target.getSnap());
        return !now.ambiguous() &&
                java.util.Objects.equals(original.process(), now.process());
    }

    @FunctionalInterface
    private interface BreakpointEdit {
        void run() throws Exception;
    }

    private boolean editBreakpoint(TraceContext ctx, Target target, boolean resumeAfterInterrupt,
                                   BreakpointEdit edit) throws Exception {
        if (!target.isValid()) {
            throw new IllegalStateException("Target is no longer available");
        }
        TraceObject selected = ctx.coords.getObject();
        long snap = target.getSnap();
        DebuggerStateWaiter.ProcessResolution capturedProcess =
                DebuggerStateWaiter.resolveProcess(ctx.trace, selected, snap);
        if (capturedProcess.state(selected, snap) != DebuggerStateWaiter.ExecutionState.RUNNING) {
            edit.run();
            return false;
        }
        KeyPath path = capturedProcess.process() == null ? ctx.coords.getPath() :
                capturedProcess.process().getCanonicalPath();
        ActionContext capturedContext = new DebuggerSingleObjectPathActionContext(
                path == null ? KeyPath.of() : path);
        invokeTargetAction(enabledAction(target.collectActions(ActionName.INTERRUPT, capturedContext,
                Target.ObjectArgumentPolicy.EITHER_AND_RELATED)));
        DebuggerStateWaiter.EventSource events = new DebuggerStateWaiter.EventSource() {
            public void addListener(DomainObjectListener listener) { ctx.trace.addListener(listener); }
            public void removeListener(DomainObjectListener listener) { ctx.trace.removeListener(listener); }
        };
        DebuggerStateWaiter.WaitResult stopped = DebuggerStateWaiter.waitForStop(events,
                () -> getTarget(ctx) == target && target.isValid()
                        ? capturedProcess.state(selected, target.getSnap())
                        : DebuggerStateWaiter.ExecutionState.TERMINATED,
                ACTION_TIMEOUT_MS);
        if (!stopped.stopped()) {
            throw new IllegalStateException("Interrupt did not produce a recorded stopped state; breakpoint was not edited and target was not resumed");
        }
        if (!isCurrentBreakpointProcess(ctx, target, capturedProcess)) {
            throw new IllegalStateException("Target or process changed before breakpoint edit; no edit or resume was attempted");
        }
        try {
            edit.run();
        } catch (Exception e) {
            throw new IllegalStateException("Breakpoint edit failed; no automatic resume was attempted: " + e.getMessage(), e);
        }
        if (resumeAfterInterrupt) {
            if (!isCurrentBreakpointProcess(ctx, target, capturedProcess) ||
                    capturedProcess.state(selected, target.getSnap()) !=
                            DebuggerStateWaiter.ExecutionState.STOPPED) {
                throw new IllegalStateException("Breakpoint edit succeeded, but target state changed; it was not resumed");
            }
            try {
                invokeTargetAction(enabledAction(target.collectActions(ActionName.RESUME, capturedContext,
                        Target.ObjectArgumentPolicy.EITHER_AND_RELATED)));
            } catch (Exception e) {
                throw new IllegalStateException("Breakpoint edit succeeded, but resume failed; target may remain stopped: " + e.getMessage(), e);
            }
        }
        return true;
    }

    public Response setBreakpoint(String address, String kind, long length) {
        return setBreakpoint(address, kind, length, false);
    }

    @McpTool(path = "/debugger/set_breakpoint", method = "POST",
            description = "Set a breakpoint/watchpoint. A running target is interrupted and left stopped unless resume_after_interrupt is true; a concurrent independent stop cannot be distinguished; x=software execute, X=hardware execute, " +
                    "R=read, W=write, RW=read/write. Execute breakpoints require length 1.")
    public Response setBreakpoint(
            @Param(value = "address",
                    description = "Address to break at (in trace address space)") String addressStr,
            @Param(value = "kind", defaultValue = "x",
                    schemaFragment = "{\"enum\":[\"x\",\"X\",\"R\",\"W\",\"RW\"]}") String kind,
            @Param(value = "length", defaultValue = "1", strictInteger = true,
                    description = "Watchpoint range length in bytes (1..65536)") long length,
            @Param(value = "resume_after_interrupt", defaultValue = "false",
                    description = "Resume after automatically interrupting; may also resume an independent concurrent stop") boolean resumeAfterInterrupt) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        Target target = getTarget(ctx);
        if (target == null) return noTarget();

        Address addr = parseAddress(ctx.trace, addressStr);
        if (addr == null) {
            return Response.err("Invalid address: " + addressStr);
        }

        try {
            Set<TraceBreakpointKind> kinds = DebuggerBreakpointRequest.kinds(kind, length);
            if (!target.getSupportedBreakpointKinds().containsAll(kinds)) {
                return Response.err("Target does not support breakpoint kind " + kind);
            }
            AddressRange range = new AddressRangeImpl(addr, length);
            boolean interrupted = editBreakpoint(ctx, target, resumeAfterInterrupt, () -> target.placeBreakpointAsync(range, kinds, "", "")
                    .get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS));
            return Response.ok(Map.of(
                    "address", addr.toString(),
                    "kind", kind,
                    "length", length,
                    "status", "set",
                    "auto_interrupted", interrupted,
                    "resumed_after_interrupt", interrupted && resumeAfterInterrupt));
        } catch (Exception e) {
            return Response.err("Failed to set breakpoint: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/search_memory_history",
            description = "Find exact hex bytes in recorded trace memory across an inclusive " +
                    "snapshot interval. Matches must fit inside start..end; returned lifespans " +
                    "are clipped to first_snap..last_snap. Does not read the live target.")
    public Response searchMemoryHistory(
            @Param(value = "pattern", description = "Exact hex bytes, no wildcards") String pattern,
            @Param(value = "start") String startText,
            @Param(value = "end") String endText,
            @Param(value = "first_snap", strictInteger = true) long firstSnap,
            @Param(value = "last_snap", strictInteger = true) long lastSnap,
            @Param(value = "limit", defaultValue = "100", strictInteger = true,
                    description = "Maximum matches to return",
                    schemaFragment = "{\"minimum\":1,\"maximum\":"
                        + DebuggerMemoryHistory.MAX_MATCHES + "}") int limit) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        try {
            Address start = parseAddress(ctx.trace, startText);
            Address end = parseAddress(ctx.trace, endText);
            if (start == null || end == null) {
                return Response.err("Invalid trace address");
            }
            return Response.ok(DebuggerMemoryHistory.search(
                    ctx.trace.getMemoryManager(), new AddressRangeImpl(start, end),
                    Lifespan.span(firstSnap, lastSnap), pattern, limit));
        } catch (Exception e) {
            return Response.err("Trace memory search failed: " + e.getMessage());
        }
    }

    public Response removeBreakpoint(String address) {
        return removeBreakpoint(address, false);
    }

    @McpTool(path = "/debugger/remove_breakpoint", method = "POST",
            description = "Remove a breakpoint at an address. A running target is interrupted and left stopped unless resume_after_interrupt is true; a concurrent independent stop cannot be distinguished")
    public Response removeBreakpoint(
            @Param(value = "address",
                    description = "Address of breakpoint to remove") String addressStr,
            @Param(value = "resume_after_interrupt", defaultValue = "false",
                    description = "Resume after automatically interrupting; may also resume an independent concurrent stop") boolean resumeAfterInterrupt) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        DebuggerLogicalBreakpointService bpSvc =
                ctx.tool.getService(DebuggerLogicalBreakpointService.class);
        if (bpSvc == null) {
            return Response.err("Breakpoint service not available");
        }

        Address addr = parseAddress(ctx.trace, addressStr);
        if (addr == null) {
            return Response.err("Invalid address: " + addressStr);
        }

        try {
            NavigableMap<Address, Set<ghidra.debug.api.breakpoint.LogicalBreakpoint>> bpMap =
                    bpSvc.getBreakpoints(ctx.trace);
            Set<ghidra.debug.api.breakpoint.LogicalBreakpoint> atAddr =
                    bpMap.getOrDefault(addr, Set.of());
            if (atAddr.isEmpty()) {
                return Response.err("No breakpoint at " + addr);
            }
            Target target = getTarget(ctx);
            ghidra.app.services.DebuggerControlService control =
                    ctx.tool.getService(ghidra.app.services.DebuggerControlService.class);
            boolean emulated = control != null && control.getCurrentMode(ctx.trace) != null &&
                    control.getCurrentMode(ctx.trace).useEmulatedBreakpoints();
            boolean interrupted = false;
            if (target == null || !target.isValid() || emulated) {
                bpSvc.deleteAll(atAddr, ctx.trace).get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } else {
                interrupted = editBreakpoint(ctx, target, resumeAfterInterrupt,
                        () -> bpSvc.deleteAll(atAddr, ctx.trace).get(ACTION_TIMEOUT_MS, TimeUnit.MILLISECONDS));
            }
            return Response.ok(Map.of("address", addr.toString(), "status", "removed",
                    "auto_interrupted", interrupted, "resumed_after_interrupt", interrupted && resumeAfterInterrupt));
        } catch (Exception e) {
            return Response.err("Failed to remove breakpoint: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/list_breakpoints",
            description = "List all breakpoints in the current trace")
    public Response listBreakpoints() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        DebuggerLogicalBreakpointService bpSvc =
                ctx.tool.getService(DebuggerLogicalBreakpointService.class);
        if (bpSvc == null) {
            return Response.err("Breakpoint service not available");
        }

        try {
            List<Map<String, Object>> result = new ArrayList<>();
            NavigableMap<Address, Set<ghidra.debug.api.breakpoint.LogicalBreakpoint>> bpMap =
                    bpSvc.getBreakpoints(ctx.trace);
            for (Map.Entry<Address, Set<ghidra.debug.api.breakpoint.LogicalBreakpoint>> entry :
                    bpMap.entrySet()) {
                for (ghidra.debug.api.breakpoint.LogicalBreakpoint bp : entry.getValue()) {
                    Map<String, Object> bpInfo = new LinkedHashMap<>();
                    bpInfo.put("address", entry.getKey().toString());
                    bpInfo.put("name", bp.getName());
                    bpInfo.put("kinds", bp.getKinds().stream()
                            .map(Enum::name).collect(Collectors.toList()));
                    bpInfo.put("state", bp.computeState().name());
                    result.add(bpInfo);
                }
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list breakpoints: " + e.getMessage());
        }
    }

    // ========================================================================
    // State inspection
    // ========================================================================

    @McpTool(path = "/debugger/registers",
            description = "Read CPU registers from the current debug trace snapshot. " +
                    "Shows general-purpose registers (EAX-EDI, EIP, ESP, EFLAGS for x86)")
    public Response getRegisters() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        if (ctx.thread == null) {
            return Response.err("No active thread in trace");
        }

        try {
            Language lang = ctx.platform.getLanguage();
            TraceMemoryManager memMgr = ctx.trace.getMemoryManager();
            TraceMemorySpace regSpace =
                    memMgr.getMemoryRegisterSpace(ctx.thread, false);

            if (regSpace == null) {
                // Try to force a register read from target
                Target target = getTarget(ctx);
                if (target != null) {
                    Set<Register> baseRegs = new LinkedHashSet<>();
                    for (Register r : lang.getRegisters()) {
                        if (r.isBaseRegister() && !r.isHidden()) {
                            baseRegs.add(r);
                        }
                    }
                    target.readRegisters(ctx.platform, ctx.thread,
                            0, baseRegs);
                    regSpace = memMgr.getMemoryRegisterSpace(ctx.thread, false);
                }
                if (regSpace == null) {
                    return Response.err("Register space not available for current thread");
                }
            }

            Map<String, String> regs = new LinkedHashMap<>();
            for (Register reg : lang.getRegisters()) {
                if (!reg.isBaseRegister() || reg.isHidden()) continue;
                // Focus on useful registers, skip huge vector registers
                if (reg.getBitLength() > 64) continue;
                try {
                    RegisterValue val = regSpace.getValue(ctx.snap, reg);
                    if (val != null && val.hasValue()) {
                        BigInteger v = val.getUnsignedValue();
                        String hex = reg.getBitLength() <= 32
                                ? String.format("0x%08X", v.longValue())
                                : String.format("0x%016X", v.longValue());
                        regs.put(reg.getName(), hex);
                    }
                } catch (Exception e) {
                    // Skip unreadable registers
                }
            }
            return Response.ok(regs);
        } catch (Exception e) {
            return Response.err("Failed to read registers: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/read_memory",
            description = "Read memory from the debugged process. Returns hex dump and DWORD interpretation.")
    public Response readMemory(
            @Param(value = "address",
                    description = "Start address to read from") String addressStr,
            @Param(value = "size", defaultValue = "64",
                    description = "Number of bytes to read (1 to " + MAX_MEMORY_READ + ")",
                    schemaFragment = "{\"minimum\":1,\"maximum\":" + MAX_MEMORY_READ + "}") int size) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        Address addr = parseAddress(ctx.trace, addressStr);
        if (addr == null) {
            return Response.err("Invalid address: " + addressStr);
        }

        try {
            byte[] data = DebuggerMemorySemantics.readKnownBytes(
                    ctx.trace.getMemoryManager(), ctx.snap, addr, size,
                    getTarget(ctx), new ConsoleTaskMonitor());

            // Format as hex dump
            StringBuilder hexStr = new StringBuilder();
            for (byte b : data) hexStr.append(String.format("%02x", b & 0xFF));

            // Format as DWORDs (little-endian)
            List<String> dwords = new ArrayList<>();
            for (int i = 0; i + 3 < data.length; i += 4) {
                long val = (data[i] & 0xFFL) | ((data[i + 1] & 0xFFL) << 8)
                        | ((data[i + 2] & 0xFFL) << 16) | ((data[i + 3] & 0xFFL) << 24);
                dwords.add(String.format("0x%08X", val));
            }

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("address", addr.toString());
            result.put("size", data.length);
            result.put("hex", hexStr.toString());
            result.put("dwords", dwords);
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to read memory: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/stack_trace",
            description = "Get the call stack backtrace for the current thread")
    public Response getStackTrace(
            @Param(value = "depth", defaultValue = "20",
                    description = "Maximum stack frames to return") int depth) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        if (ctx.thread == null) {
            return Response.err("No active thread");
        }

        try {
            TraceStack stack = ctx.trace.getStackManager()
                    .getLatestStack(ctx.thread, ctx.snap);

            if (stack == null) {
                return Response.err("No stack data available. The target may need to " +
                        "be interrupted first.");
            }

            List<Map<String, Object>> frames = new ArrayList<>();
            int frameCount = stack.getDepth(ctx.snap);
            for (int i = 0; i < Math.min(frameCount, depth); i++) {
                TraceStackFrame frame = stack.getFrame(ctx.snap, i, false);
                if (frame == null) continue;

                Map<String, Object> info = new LinkedHashMap<>();
                info.put("level", i);
                Address pc = frame.getProgramCounter(ctx.snap);
                if (pc != null) {
                    info.put("address", pc.toString());
                    // Symbol resolution is best-effort via module+offset
                    try {
                        for (TraceModule mod : ctx.trace.getModuleManager().getAllModules()) {
                            AddressRange modRange = mod.getRange(ctx.snap);
                            if (modRange != null && modRange.contains(pc)) {
                                long offset = pc.subtract(modRange.getMinAddress());
                                info.put("symbol", mod.getName(ctx.snap)
                                        + "+0x" + Long.toHexString(offset));
                                break;
                            }
                        }
                    } catch (Exception e) {
                        // Skip
                    }
                }
                frames.add(info);
            }
            return Response.ok(frames);
        } catch (Exception e) {
            return Response.err("Failed to get stack trace: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/modules",
            description = "List modules (DLLs/EXEs) loaded in the debugged process")
    public Response listModules() {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        try {
            Collection<? extends TraceModule> modules =
                    ctx.trace.getModuleManager().getAllModules();
            long snap = ctx.snap;
            List<Map<String, Object>> result = new ArrayList<>();
            for (TraceModule mod : modules) {
                Map<String, Object> info = new LinkedHashMap<>();
                info.put("name", mod.getName(snap));
                Address base = mod.getBase(snap);
                if (base != null) {
                    info.put("base", base.toString());
                }
                try {
                    info.put("path", mod.getPath());
                } catch (Exception e) {
                    // Path may not be available
                }
                AddressRange range = mod.getRange(snap);
                if (range != null) {
                    info.put("size", String.format("0x%X", range.getLength()));
                }
                result.add(info);
            }
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to list modules: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/memory_maps",
            description = "List memory regions at the active trace snapshot, optionally by process PID")
    public Response memoryMaps(
            @Param(value = "pid", defaultValue = "0",
                    description = "Optional process PID; zero lists every process") long pid) {
        if (pid < 0) {
            return Response.err("PID must be non-negative");
        }
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        try {
            Collection<? extends ghidra.trace.model.memory.TraceMemoryRegion> regions =
                    ctx.trace.getMemoryManager().getRegionsAtSnap(ctx.snap);
            List<DebuggerMemorySemantics.RegionInfo> regionInfo = regions.stream()
                    .map(region -> DebuggerMemorySemantics.fromRegion(region, ctx.snap))
                    .toList();
            Long requestedPid = pid == 0 ? null : pid;
            List<Map<String, Object>> described =
                    DebuggerMemorySemantics.describeRegions(regionInfo, requestedPid);
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("snap", ctx.snap);
            response.put("pid", requestedPid);
            response.put("count", described.size());
            response.put("regions", described);
            return Response.ok(response);
        } catch (Exception e) {
            return Response.err("Failed to list debugger memory maps: " + e.getMessage());
        }
    }

    @McpTool(path = "/copy_debugger_memory_to_program", method = "POST",
            description = "Create and populate a program memory block from the active trace")
    public Response copyDebuggerMemoryToProgram(
            @Param(value = "source_address", source = ParamSource.BODY, description = "Trace source address")
                    String sourceAddress,
            @Param(value = "length", source = ParamSource.BODY,
                    description = "Positive byte count") long length,
            @Param(value = "program", source = ParamSource.BODY,
                    description = "Explicitly selected open destination program")
                    String programName,
            @Param(value = "destination_address", source = ParamSource.BODY, description = "Program block start address")
                    String destinationAddress,
            @Param(value = "block_name", source = ParamSource.BODY,
                    description = "Unique destination memory-block name") String blockName) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();
        if (length <= 0) {
            return Response.err("Length must be positive");
        }
        if (programName == null || programName.isBlank()) {
            return Response.err("An explicit destination program is required");
        }
        if (blockName == null || blockName.isBlank()) {
            return Response.err("Block name must not be blank");
        }
        if (!Memory.isValidMemoryBlockName(blockName)) {
            return Response.err("Invalid memory-block name: " + blockName);
        }

        try {
            Program program = resolveExplicitProgram(programName);
            if (program == null) {
                return Response.err("Destination program not found or ambiguous: " +
                        programName);
            }
            Address source = parseAddress(ctx.trace, sourceAddress);
            if (source == null) {
                return Response.err("Invalid trace source address: " + sourceAddress);
            }
            String normalizedDestination = destinationAddress != null &&
                    destinationAddress.startsWith("0x")
                            ? destinationAddress.substring(2) : destinationAddress;
            Address destination = normalizedDestination == null ? null :
                    program.getAddressFactory().getAddress(normalizedDestination);
            if (destination == null) {
                return Response.err("Invalid program destination address: " +
                        destinationAddress);
            }

            DebuggerTransferSemantics.OffsetRange extent =
                    DebuggerTransferSemantics.checkedRange(0, length);
            AddressRange sourceRange = new AddressRangeImpl(
                    source, source.addNoWrap(extent.end()));
            AddressRange destinationRange = new AddressRangeImpl(
                    destination, destination.addNoWrap(extent.end()));
            TraceMemoryManager traceMemory = ctx.trace.getMemoryManager();
            Collection<? extends TraceMemoryRegion> currentRegions =
                    traceMemory.getRegionsAtSnap(ctx.snap);
            TraceMemoryRegion region = DebuggerMemorySemantics.requireContainingRegion(
                    currentRegions, ctx.snap, sourceRange);

            Memory programMemory = program.getMemory();
            if (programMemory.getBlock(blockName) != null) {
                return Response.err("Program memory block already exists: " + blockName);
            }
            DebuggerMemorySemantics.requireDestinationFree(programMemory, destinationRange);

            List<DebuggerTransferSemantics.Chunk> chunkPlan =
                    DebuggerTransferSemantics.planChunks(length, MAX_MEMORY_READ);
            Target target = getTarget(ctx);
            if (target != null && target.isValid()) {
                DebuggerStateWaiter.ExecutionState state = executionState(ctx, target);
                if (state != DebuggerStateWaiter.ExecutionState.STOPPED) {
                    return Response.err("Live target must be stopped before copying memory; " +
                            "use debugger_wait_for_stop (state: " +
                            state.name().toLowerCase(Locale.ROOT) + ")");
                }
                for (DebuggerTransferSemantics.Chunk chunk : chunkPlan) {
                    Address chunkStart = source.addNoWrap(chunk.offset());
                    Address chunkEnd = chunkStart.addNoWrap(chunk.length() - 1L);
                    target.readMemory(new AddressSet(chunkStart, chunkEnd), TaskMonitor.DUMMY);
                }
            }

            DebuggerMemorySemantics.requireKnown(traceMemory, ctx.snap, sourceRange);
            List<byte[]> chunks = new ArrayList<>(chunkPlan.size());
            for (DebuggerTransferSemantics.Chunk chunk : chunkPlan) {
                Address chunkStart = source.addNoWrap(chunk.offset());
                ByteBuffer buffer = ByteBuffer.allocate(chunk.length());
                int bytesRead = traceMemory.getBytes(ctx.snap, chunkStart, buffer);
                if (bytesRead != chunk.length()) {
                    return Response.err("Short trace-memory read at " + chunkStart +
                            ": expected " + chunk.length() + ", read " + bytesRead);
                }
                chunks.add(buffer.array());
            }

            DebuggerMemorySemantics.programBlockWriter(TaskMonitor.DUMMY).create(
                    program, blockName, destination, length,
                    region.isRead(ctx.snap), region.isWrite(ctx.snap),
                    region.isExecute(ctx.snap), chunks);

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("source_address", source.toString());
            result.put("destination_address", destination.toString());
            result.put("length", length);
            result.put("block_name", blockName);
            result.put("program", program.getName());
            result.put("region", region.getPath());
            result.put("permissions", Map.of(
                    "read", region.isRead(ctx.snap),
                    "write", region.isWrite(ctx.snap),
                    "execute", region.isExecute(ctx.snap)));
            result.put("chunk_count", chunkPlan.size());
            return Response.ok(result);
        } catch (Exception e) {
            return Response.err("Failed to copy debugger memory: " + e.getMessage());
        }
    }

    // ========================================================================
    // Address translation
    // ========================================================================

    @McpTool(path = "/debugger/static_to_dynamic",
            description = "Translate a static Ghidra program address to a runtime " +
                    "dynamic address in the current trace")
    public Response staticToDynamic(
            @Param(value = "address",
                    description = "Static address from a Ghidra program") String addressStr,
            @Param(value = "program", defaultValue = "",
                    description = "Program name for context") String programName) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        DebuggerStaticMappingService mappingSvc =
                ctx.tool.getService(DebuggerStaticMappingService.class);
        if (mappingSvc == null) {
            return Response.err("Static mapping service not available");
        }

        try {
            ghidra.program.model.listing.Program program =
                    programProvider.resolveProgram(programName);
            if (program == null) {
                return Response.err("Program not found: " + programName);
            }

            Address staticAddr = program.getAddressFactory().getAddress(
                    addressStr.startsWith("0x") ? addressStr.substring(2) : addressStr);
            if (staticAddr == null) {
                return Response.err("Invalid address: " + addressStr);
            }

            ghidra.program.util.ProgramLocation staticLoc =
                    new ghidra.program.util.ProgramLocation(program, staticAddr);

            ghidra.program.util.ProgramLocation dynLoc =
                    mappingSvc.getDynamicLocationFromStatic(
                            ctx.trace.getFixedProgramView(ctx.snap), staticLoc);

            if (dynLoc == null) {
                return Response.err("No mapping found for " + addressStr +
                        ". Ensure modules are loaded and mapped in the debugger.");
            }

            return Response.ok(Map.of(
                    "static_address", staticAddr.toString(),
                    "dynamic_address", dynLoc.getAddress().toString(),
                    "program", program.getName()));
        } catch (Exception e) {
            return Response.err("Address translation failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/debugger/dynamic_to_static",
            description = "Translate a runtime dynamic address from the current trace " +
                    "back to a static Ghidra program address")
    public Response dynamicToStatic(
            @Param(value = "address",
                    description = "Dynamic address from the trace") String addressStr) {
        TraceContext ctx = getContext();
        if (ctx == null) return noTrace();

        DebuggerStaticMappingService mappingSvc =
                ctx.tool.getService(DebuggerStaticMappingService.class);
        if (mappingSvc == null) {
            return Response.err("Static mapping service not available");
        }

        try {
            Address dynAddr = parseAddress(ctx.trace, addressStr);
            if (dynAddr == null) {
                return Response.err("Invalid address: " + addressStr);
            }

            // Compute static address by finding the module and using its mapping.
            // Walk loaded modules in the trace to find which contains this address,
            // then look up the corresponding program's image base.
            TraceModule containingMod = null;
            for (TraceModule mod : ctx.trace.getModuleManager().getAllModules()) {
                AddressRange range = mod.getRange(ctx.snap);
                if (range != null && range.contains(dynAddr)) {
                    containingMod = mod;
                    break;
                }
            }

            if (containingMod == null) {
                return Response.err("Dynamic address " + addressStr
                        + " not in any loaded module");
            }

            long offset = dynAddr.subtract(containingMod.getBase(ctx.snap));
            return Response.ok(Map.of(
                    "dynamic_address", dynAddr.toString(),
                    "module", containingMod.getName(ctx.snap),
                    "offset", String.format("0x%X", offset),
                    "note", "Use the module name and offset to find the " +
                            "corresponding address in the Ghidra program"));
        } catch (Exception e) {
            return Response.err("Address translation failed: " + e.getMessage());
        }
    }

    // ========================================================================
    // Launch / Attach (via Trace RMI launcher system)
    // ========================================================================

    @McpTool(path = "/debugger/launch_offers",
            description = "List debugger launch/attach options; specify config_name or title to get parameters and image support")
    public Response listLaunchOffers(
            @Param(value = "program", defaultValue = "",
                    description = "Program to get offers for") String programName,
            @Param(value = "config_name", defaultValue = "",
                    description = "Offer configuration name or title (exact or unique substring, case-insensitive)") String configName) {
        // Listing offers is the first step of starting a session, so start the Debugger tool if
        // it is not up yet -- same contract as debugger_launch and debugger_attach. Without this,
        // the natural first call fails and there is no way to bootstrap the tool over MCP.
        PluginTool tool;
        try {
            tool = getOrStartDebuggerTool(60);
        } catch (TimeoutException e) {
            return debuggerStartFailed();
        }
        if (tool == null) return debuggerStartFailed();

        TraceRmiLauncherService launcherSvc =
                tool.getService(TraceRmiLauncherService.class);
        if (launcherSvc == null) {
            return Response.err("Launcher service not available");
        }

        try {
            ghidra.program.model.listing.Program program =
                    programProvider.resolveProgram(programName);
            if (program == null) {
                return Response.err(programName == null || programName.isEmpty()
                        ? "No program available. Open a program first."
                        : "Open program missing or ambiguous: " + programName);
            }

            return launchOfferResponse(launcherSvc.getOffers(program), configName);
        } catch (Exception e) {
            return Response.err("Failed to list launch offers: " + e.getMessage());
        }
    }
    Response launchOfferResponse(Collection<TraceRmiLaunchOffer> offers, String configName) {
        boolean detailed = configName != null && !configName.isBlank();
        Collection<TraceRmiLaunchOffer> selected = offers;
        if (detailed) {
            TraceRmiLaunchOffer offer;
            try {
                offer = selectLaunchOffer(offers, configName);
            } catch (IllegalArgumentException e) {
                return Response.err(e.getMessage());
            }
            selected = List.of(offer);
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (var offer : selected) {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("title", offer.getTitle());
            info.put("config_name", offer.getConfigName());
            if (detailed) {
                info.put("requires_image", offer.requiresImage());
                info.put("supports_image", offer.supportsImage());
                info.put("parameters", describeLaunchParameters(offer));
            }
            result.add(info);
        }
        return Response.ok(result);
    }

}
