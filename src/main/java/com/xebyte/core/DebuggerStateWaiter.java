package com.xebyte.core;

import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import ghidra.debug.api.target.Target;
import ghidra.framework.model.DomainObjectListener;
import ghidra.trace.model.Lifespan;
import ghidra.trace.model.Trace;
import ghidra.trace.model.target.TraceObject;
import ghidra.trace.model.thread.TraceProcess;

final class DebuggerStateWaiter {
    interface EventSource {
        void addListener(DomainObjectListener listener);

        void removeListener(DomainObjectListener listener);
    }

    enum ExecutionState {
        ALIVE,
        STOPPED,
        RUNNING,
        TERMINATED
    }

    record WaitResult(ExecutionState state, boolean timedOut) {
        boolean stopped() {
            return state == ExecutionState.STOPPED;
        }
    }

    private DebuggerStateWaiter() {}

    record ProcessResolution(TraceObject process, boolean ambiguous) {
        ExecutionState state(TraceObject selected, long snap) {
            if (ambiguous) return ExecutionState.ALIVE;
            TraceObject object = process != null ? process : selected;
            if (object == null) return ExecutionState.ALIVE;
            var state = object.getExecutionState(snap);
            if (state == null) return ExecutionState.ALIVE;
            return switch (state) {
                case RUNNING -> ExecutionState.RUNNING;
                case STOPPED -> ExecutionState.STOPPED;
                case TERMINATED -> ExecutionState.TERMINATED;
                default -> ExecutionState.ALIVE;
            };
        }
    }

    static ProcessResolution resolveProcess(Trace trace, TraceObject selected, long snap) {
        TraceObject process = selected == null ? null :
                selected.findSuitableInterface(TraceProcess.class);
        if (process != null) return new ProcessResolution(process, false);
        var processes = trace.getObjectManager().queryAllInterface(
                Lifespan.at(snap), TraceProcess.class).limit(2).toList();
        if (processes.size() > 1) return new ProcessResolution(null, true);
        return new ProcessResolution(processes.isEmpty() ? null : processes.get(0).getObject(), false);
    }

    static ExecutionState state(Target target, Trace trace, TraceObject selected) {
        if (target == null || !target.isValid()) return ExecutionState.TERMINATED;
        long snap = target.getSnap();
        return resolveProcess(trace, selected, snap).state(selected, snap);
    }

    static WaitResult waitForStop(EventSource events,
                                  Supplier<ExecutionState> stateSupplier,
                                  long timeoutMs) throws InterruptedException {
        if (timeoutMs < 0) {
            throw new IllegalArgumentException("Timeout must be non-negative");
        }
        ExecutionState initial = stateSupplier.get();
        if (initial == ExecutionState.STOPPED || initial == ExecutionState.TERMINATED) {
            return new WaitResult(initial, false);
        }

        Object signal = new Object();
        DomainObjectListener listener = event -> {
            synchronized (signal) { signal.notifyAll(); }
        };
        events.addListener(listener);
        try {
            long started = System.nanoTime();
            long timeoutNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            while (true) {
                synchronized (signal) {
                    ExecutionState current = stateSupplier.get();
                    if (current == ExecutionState.STOPPED || current == ExecutionState.TERMINATED) {
                        return new WaitResult(current, false);
                    }
                    long remaining = timeoutNanos - (System.nanoTime() - started);
                    if (remaining <= 0) return new WaitResult(current, true);
                    TimeUnit.NANOSECONDS.timedWait(signal,
                            Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(100)));
                }
            }
        } finally {
            events.removeListener(listener);
        }
    }
}
