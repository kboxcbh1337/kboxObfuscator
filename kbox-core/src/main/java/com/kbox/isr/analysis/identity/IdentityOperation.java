package com.kbox.isr.analysis.identity;

/**
 * One identity-sensitive operation of a method.
 *
 * <p>Only operations whose JVM semantics genuinely depend on object identity
 * are listed. {@code Object.equals} and {@code Object.hashCode} are
 * deliberately absent: they are overridable and therefore not identity
 * operations.</p>
 */
public final class IdentityOperation {

    /** Identity-sensitive instruction or well-known API use. */
    public enum Kind {
        /** {@code if_acmpeq} / {@code if_acmpne}. */
        REFERENCE_COMPARE,
        /** {@code java.lang.System.identityHashCode}. */
        IDENTITY_HASH_CODE,
        /** Any use of {@code java.util.IdentityHashMap}. */
        IDENTITY_MAP,
        /** Use of a {@code java.lang.ref} reference type. */
        REFERENCE_OBJECT,
        /** {@code java.lang.ref.WeakReference}. */
        WEAK_REFERENCE,
        /** {@code java.lang.ref.SoftReference}. */
        SOFT_REFERENCE,
        /** {@code java.lang.ref.PhantomReference}. */
        PHANTOM_REFERENCE,
        /** {@code java.lang.ref.ReferenceQueue}. */
        REFERENCE_QUEUE,
        /** {@code monitorenter}. */
        MONITOR_ENTER,
        /** {@code monitorexit}. */
        MONITOR_EXIT
    }

    private final int id;
    private final int bci;
    private final Kind kind;
    private final String detail;
    private final boolean heuristic;

    IdentityOperation(int id, int bci, Kind kind, String detail, boolean heuristic) {
        this.id = id;
        this.bci = bci;
        this.kind = kind;
        this.detail = detail;
        this.heuristic = heuristic;
    }

    public int getId() {
        return id;
    }

    public int getBci() {
        return bci;
    }

    public Kind getKind() {
        return kind;
    }

    /** Owner/name of the matched API, or {@code null} for bytecode ops. */
    public String getDetail() {
        return detail;
    }

    /** True when the operation was recognized by a name-based rule. */
    public boolean isHeuristic() {
        return heuristic;
    }

    @Override
    public String toString() {
        return "#" + id + " " + kind + " @" + bci
                + (detail == null ? "" : " " + detail);
    }
}
