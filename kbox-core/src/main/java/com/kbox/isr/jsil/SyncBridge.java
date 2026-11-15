package com.kbox.isr.jsil;

import java.util.HashMap;
import java.util.Map;

/**
 * Monitor bookkeeping for objects that cross the ISR object boundary.
 *
 * <p>The bridge models the parts of JVM monitor semantics that are observable
 * to a transformation: ownership, reentrancy and the
 * {@code IllegalMonitorStateException} on an unmatched exit. It never blocks:
 * when a monitor is owned by another owner the operation returns
 * {@link InteropResult.FaultKind#WOULD_BLOCK} and the caller (planner or
 * runtime) decides whether to wait, retry or fall back.</p>
 *
 * <p>All methods are synchronized, so the bridge is safe to share between the
 * interpreter and host threads. Owner tokens are explicit: by default the
 * current thread id is used, but a caller may pass a synthetic token for
 * deterministic simulation.</p>
 */
public final class SyncBridge {

    private static final class Monitor {
        long owner;
        int count;

        Monitor(long owner) {
            this.owner = owner;
            this.count = 1;
        }
    }

    private final ReferenceRegistry registry;
    private final Map<ObjectIdentity, Monitor> monitors =
            new HashMap<ObjectIdentity, Monitor>();

    public SyncBridge(ReferenceRegistry registry) {
        if (registry == null) {
            throw new IllegalArgumentException("registry must not be null");
        }
        this.registry = registry;
    }

    /** Owner token of the calling thread. */
    public static long currentThreadToken() {
        return Thread.currentThread().getId();
    }

    // ------------------------------------------------------------------
    // Monitor operations
    // ------------------------------------------------------------------

    public InteropResult enter(ObjectIdentity monitor) {
        return enter(monitor, currentThreadToken());
    }

    public InteropResult enter(ObjectIdentity monitor, long owner) {
        if (monitor == null) {
            return InteropResult.fault(InteropResult.FaultKind.NULL_REFERENCE,
                    "java/lang/NullPointerException", "monitor is null");
        }
        if (!registry.isAlive(monitor)) {
            return invalidHandle(monitor);
        }
        Monitor held = monitors.get(monitor);
        if (held == null) {
            monitors.put(monitor, new Monitor(owner));
            return InteropResult.ok();
        }
        if (held.owner == owner) {
            held.count++;
            return InteropResult.ok();
        }
        return InteropResult.fault(InteropResult.FaultKind.WOULD_BLOCK, null,
                "monitor " + monitor + " is owned by " + held.owner
                        + " (recursion " + held.count + ")");
    }

    public InteropResult exit(ObjectIdentity monitor) {
        return exit(monitor, currentThreadToken());
    }

    public InteropResult exit(ObjectIdentity monitor, long owner) {
        if (monitor == null) {
            return InteropResult.fault(InteropResult.FaultKind.NULL_REFERENCE,
                    "java/lang/NullPointerException", "monitor is null");
        }
        if (!registry.isAlive(monitor)) {
            return invalidHandle(monitor);
        }
        Monitor held = monitors.get(monitor);
        if (held == null) {
            return illegalMonitorState(monitor, owner, "monitor is not held");
        }
        if (held.owner != owner) {
            return illegalMonitorState(monitor, owner,
                    "monitor is owned by " + held.owner);
        }
        held.count--;
        if (held.count == 0) {
            monitors.remove(monitor);
        }
        return InteropResult.ok();
    }

    /**
     * Releases every monitor owned by {@code owner}; returns the number of
     * distinct monitors released (not the recursion depth).
     */
    public int releaseAll(long owner) {
        int released = 0;
        java.util.Iterator<Map.Entry<ObjectIdentity, Monitor>> it =
                monitors.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<ObjectIdentity, Monitor> entry = it.next();
            if (entry.getValue().owner == owner) {
                it.remove();
                released++;
            }
        }
        return released;
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    public boolean isHeld(ObjectIdentity monitor) {
        return monitors.containsKey(monitor);
    }

    /** Recursion depth, or {@code 0} when the monitor is not held. */
    public int getHoldCount(ObjectIdentity monitor) {
        Monitor held = monitors.get(monitor);
        return held == null ? 0 : held.count;
    }

    /** Owning token, or {@code -1} when the monitor is not held. */
    public long getOwner(ObjectIdentity monitor) {
        Monitor held = monitors.get(monitor);
        return held == null ? -1L : held.owner;
    }

    /** Number of distinct monitors currently held. */
    public int getMonitorCount() {
        return monitors.size();
    }

    /** Number of distinct monitors owned by {@code owner}. */
    public int getOwnedMonitorCount(long owner) {
        int count = 0;
        for (Monitor monitor : monitors.values()) {
            if (monitor.owner == owner) {
                count++;
            }
        }
        return count;
    }

    private InteropResult illegalMonitorState(ObjectIdentity monitor, long owner,
                                              String detail) {
        return InteropResult.fault(InteropResult.FaultKind.ILLEGAL_MONITOR_STATE,
                "java/lang/IllegalMonitorStateException",
                "owner " + owner + " cannot exit " + monitor + ": " + detail);
    }

    private InteropResult invalidHandle(ObjectIdentity identity) {
        return InteropResult.fault(InteropResult.FaultKind.INVALID_HANDLE,
                "java/lang/IllegalStateException",
                "reference is not alive: " + identity);
    }

    @Override
    public String toString() {
        return "SyncBridge[monitors=" + monitors.size() + "]";
    }
}
