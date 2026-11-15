package com.kbox.isr.analysis.identity;

import com.kbox.isr.analysis.type.IsrType;

/**
 * One object / array allocation found in a method, with its static type, its
 * block, its escape state and the derived lifetime scope.
 */
public final class AllocationSite {

    /** Instruction family that created the object. */
    public enum Kind {
        OBJECT, PRIMITIVE_ARRAY, REFERENCE_ARRAY, MULTI_ARRAY
    }

    /** Derived lifetime scope; never stronger than the escape information. */
    public enum LifetimeScope {
        /** Proven non-escaping and the method has a single basic block. */
        BLOCK,
        /** Proven non-escaping but used across more than one block. */
        METHOD,
        /** Escape state unknown, therefore lifetime unknown. */
        UNKNOWN
    }

    private final int id;
    private final int bci;
    private final int blockId;
    private final Kind kind;
    private final IsrType type;
    private final EscapeState escapeState;
    private final LifetimeScope lifetime;

    AllocationSite(int id, int bci, int blockId, Kind kind, IsrType type,
                   EscapeState escapeState, LifetimeScope lifetime) {
        this.id = id;
        this.bci = bci;
        this.blockId = blockId;
        this.kind = kind;
        this.type = type;
        this.escapeState = escapeState;
        this.lifetime = lifetime;
    }

    public int getId() {
        return id;
    }

    public int getBci() {
        return bci;
    }

    /** Basic block id, or -1 when no usable CFG exists. */
    public int getBlockId() {
        return blockId;
    }

    public Kind getKind() {
        return kind;
    }

    public IsrType getType() {
        return type;
    }

    public EscapeState getEscapeState() {
        return escapeState;
    }

    public LifetimeScope getLifetime() {
        return lifetime;
    }

    @Override
    public String toString() {
        return "#" + id + " " + kind + " " + type + " @" + bci
                + " escape=" + escapeState + " lifetime=" + lifetime;
    }
}
