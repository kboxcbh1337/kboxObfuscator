package com.kbox.isr.analysis.cfg;

/**
 * One directed edge of a {@link ControlFlowGraph}.
 *
 * <p>Normal edges carry the branch semantics of the terminating instruction.
 * Exception edges additionally carry the exact protected range from the
 * exception table, so a later layer can tell whether the whole source block or
 * only a part of it is protected.</p>
 */
public final class CfgEdge {

    /** Semantic kind of the edge. */
    public enum Kind {
        /** Sequential fall-through into the next block. */
        FALLTHROUGH,
        /** Unconditional branch ({@code goto}). */
        GOTO,
        /** Conditional branch where the branch was taken. */
        CONDITIONAL_TAKEN,
        /** Conditional branch that fell through to the next block. */
        CONDITIONAL_NOT_TAKEN,
        /** One {@code tableswitch} / {@code lookupswitch} case. */
        SWITCH_CASE,
        /** Default target of a switch. */
        SWITCH_DEFAULT,
        /** Exceptional control transfer described by the exception table. */
        EXCEPTION
    }

    private final int sourceBlockId;
    private final int targetBlockId;
    private final Kind kind;
    private final int switchKey;
    private final String exceptionType;
    private final int tryStartBci;
    private final int tryEndBci;
    private final boolean wholeBlockProtected;

    CfgEdge(int sourceBlockId, int targetBlockId, Kind kind, int switchKey,
            String exceptionType, int tryStartBci, int tryEndBci,
            boolean wholeBlockProtected) {
        this.sourceBlockId = sourceBlockId;
        this.targetBlockId = targetBlockId;
        this.kind = kind;
        this.switchKey = switchKey;
        this.exceptionType = exceptionType;
        this.tryStartBci = tryStartBci;
        this.tryEndBci = tryEndBci;
        this.wholeBlockProtected = wholeBlockProtected;
    }

    public int getSourceBlockId() {
        return sourceBlockId;
    }

    public int getTargetBlockId() {
        return targetBlockId;
    }

    public Kind getKind() {
        return kind;
    }

    /** Switch key for {@link Kind#SWITCH_CASE}, otherwise -1. */
    public int getSwitchKey() {
        return switchKey;
    }

    /**
     * Internal exception type of an {@link Kind#EXCEPTION} edge, or
     * {@code null} when the handler catches every throwable (finally / any).
     */
    public String getExceptionType() {
        return exceptionType;
    }

    /** First BCI of the protected range, or -1 for non-exception edges. */
    public int getTryStartBci() {
        return tryStartBci;
    }

    /** Exclusive end BCI of the protected range, or -1. */
    public int getTryEndBci() {
        return tryEndBci;
    }

    /**
     * True when the source block is fully inside the protected range. False
     * means the range covers only part of the block and the edge must be read
     * as a conservative over-approximation.
     */
    public boolean isWholeBlockProtected() {
        return wholeBlockProtected;
    }

    public boolean isExceptionEdge() {
        return kind == Kind.EXCEPTION;
    }

    String dedupeKey() {
        return kind + "|" + sourceBlockId + "|" + targetBlockId + "|" + switchKey
                + "|" + exceptionType + "|" + tryStartBci + "|" + tryEndBci;
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();
        sb.append(sourceBlockId).append(" -").append(kind).append("-> ")
                .append(targetBlockId);
        if (kind == Kind.SWITCH_CASE) {
            sb.append(" [key=").append(switchKey).append(']');
        }
        if (kind == Kind.EXCEPTION) {
            sb.append(" [").append(exceptionType == null ? "any" : exceptionType)
                    .append(" @[").append(tryStartBci).append(',')
                    .append(tryEndBci).append(')')
                    .append(wholeBlockProtected ? "" : " partial").append(']');
        }
        return sb.toString();
    }
}
