package com.kbox.isr.sdg;

/**
 * One node of a semantic dependency graph.
 *
 * <p>Nodes are either concrete program positions (method entry, parameter
 * slots, instructions) or symbolic memory locations. Memory locations are
 * deliberately not instance-sensitive: {@code instance:Owner.field} represents
 * every instance of that field inside the analysed method, which is the only
 * sound choice without points-to information.</p>
 */
public final class SdgNode {

    /** Node category. */
    public enum Kind {
        /** Synthetic method-entry node (one per method with code). */
        METHOD_ENTRY,
        /** Incoming parameter slot (including {@code this} for instance methods). */
        PARAMETER,
        /** One real JVM instruction, located by its exact BCI. */
        INSTRUCTION,
        /** Symbolic instance field location. */
        FIELD,
        /** Symbolic static field location. */
        STATIC_FIELD,
        /** Single symbolic array location (all arrays may alias). */
        ARRAY
    }

    private final int id;
    private final Kind kind;
    private final String methodKey;
    private final int bci;
    private final int blockId;
    private final int varIndex;
    private final String owner;
    private final String name;
    private final String descriptor;
    private final String label;

    SdgNode(int id, Kind kind, String methodKey, int bci, int blockId,
            int varIndex, String owner, String name, String descriptor,
            String label) {
        this.id = id;
        this.kind = kind;
        this.methodKey = methodKey;
        this.bci = bci;
        this.blockId = blockId;
        this.varIndex = varIndex;
        this.owner = owner;
        this.name = name;
        this.descriptor = descriptor;
        this.label = label;
    }

    /** Dense, deterministic node id (0-based). */
    public int getId() {
        return id;
    }

    public Kind getKind() {
        return kind;
    }

    /** Name plus descriptor of the owning method. */
    public String getMethodKey() {
        return methodKey;
    }

    /** Exact bytecode offset, or -1 for synthetic nodes. */
    public int getBci() {
        return bci;
    }

    /** Containing CFG block id, or -1 for synthetic nodes. */
    public int getBlockId() {
        return blockId;
    }

    /** Local-variable slot for {@link Kind#PARAMETER}, otherwise -1. */
    public int getVarIndex() {
        return varIndex;
    }

    public String getOwner() {
        return owner;
    }

    public String getName() {
        return name;
    }

    public String getDescriptor() {
        return descriptor;
    }

    /** Human-readable, stable description. */
    public String getLabel() {
        return label;
    }

    public boolean isInstruction() {
        return kind == Kind.INSTRUCTION;
    }

    public boolean isMemory() {
        return kind == Kind.FIELD || kind == Kind.STATIC_FIELD
                || kind == Kind.ARRAY;
    }

    @Override
    public String toString() {
        return "#" + id + " " + kind + " " + label;
    }
}
