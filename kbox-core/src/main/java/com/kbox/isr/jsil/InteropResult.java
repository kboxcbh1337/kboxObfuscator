package com.kbox.isr.jsil;

import com.kbox.isr.graph.ExecutionState;

/**
 * Result of one object-interoperability operation.
 *
 * <p>Faults are values, not exceptions: a bridge never throws for a JVM fault
 * such as {@code NullPointerException} or {@code ArrayStoreException}. The
 * caller (eventually the graph evaluator or the JVM Bridge) decides whether a
 * fault becomes a thrown value, a bridge fallback or an abort.</p>
 */
public final class InteropResult {

    /** Overall outcome. */
    public enum Status {
        OK,
        FAULT
    }

    /** Stable fault taxonomy, independent of the JVM exception name. */
    public enum FaultKind {
        NULL_REFERENCE,
        INDEX_OUT_OF_BOUNDS,
        ARRAY_STORE,
        NEGATIVE_SIZE,
        INVALID_HANDLE,
        UNSUPPORTED_TYPE,
        TYPE_MISMATCH,
        ILLEGAL_MONITOR_STATE,
        WOULD_BLOCK
    }

    private final Status status;
    private final ExecutionState.Value value;
    private final ObjectIdentity identity;
    private final FaultKind faultKind;
    private final String exceptionType;
    private final String message;

    private InteropResult(Status status, ExecutionState.Value value,
                          ObjectIdentity identity, FaultKind faultKind,
                          String exceptionType, String message) {
        this.status = status;
        this.value = value;
        this.identity = identity;
        this.faultKind = faultKind;
        this.exceptionType = exceptionType;
        this.message = message;
    }

    public static InteropResult ok() {
        return new InteropResult(Status.OK, null, null, null, null, null);
    }

    public static InteropResult ok(ExecutionState.Value value) {
        if (value == null) {
            throw new IllegalArgumentException("value must not be null");
        }
        return new InteropResult(Status.OK, value, null, null, null, null);
    }

    public static InteropResult ok(ObjectIdentity identity) {
        if (identity == null) {
            throw new IllegalArgumentException("identity must not be null");
        }
        return new InteropResult(Status.OK, null, identity, null, null, null);
    }

    /**
     * Creates a fault. {@code exceptionType} is the internal JVM name (for
     * example {@code java/lang/ArrayStoreException}) or {@code null} when the
     * situation has no JVM exception equivalent (for example {@code WOULD_BLOCK}).
     */
    public static InteropResult fault(FaultKind kind, String exceptionType,
                                      String message) {
        if (kind == null) {
            throw new IllegalArgumentException("fault kind must not be null");
        }
        return new InteropResult(Status.FAULT, null, null, kind, exceptionType,
                message == null ? "" : message);
    }

    public Status getStatus() {
        return status;
    }

    public boolean isOk() {
        return status == Status.OK;
    }

    public boolean isFault() {
        return status == Status.FAULT;
    }

    /** Produced value for loads, {@code length} and similar operations. */
    public ExecutionState.Value getValue() {
        return value;
    }

    /** Produced identity for allocation, otherwise {@code null}. */
    public ObjectIdentity getIdentity() {
        return identity;
    }

    public FaultKind getFaultKind() {
        return faultKind;
    }

    /**
     * Internal JVM exception name of the fault, or {@code null} when the fault
     * has no JVM equivalent.
     */
    public String getExceptionType() {
        return exceptionType;
    }

    public String getMessage() {
        return message;
    }

    public boolean isFault(FaultKind kind) {
        return status == Status.FAULT && faultKind == kind;
    }

    @Override
    public String toString() {
        if (status == Status.OK) {
            if (identity != null) {
                return "OK(" + identity + ")";
            }
            return value == null ? "OK" : "OK(" + value + ")";
        }
        return "FAULT(" + faultKind
                + (exceptionType == null ? "" : " " + exceptionType)
                + (message.isEmpty() ? "" : ": " + message) + ")";
    }
}
