package com.kbox.isr.sdg;

/**
 * One directed semantic dependency edge.
 *
 * <p>Every edge carries a non-empty evidence string that names the fact which
 * created it (reaching definition, aliasing assumption, protected range,
 * post-dominance, ...). The validator rejects an edge whose evidence would be
 * missing, so a consumer never has to guess why two nodes are related.</p>
 */
public final class SdgEdge {

    /** Semantic category of a dependency. */
    public enum Kind {
        /** Local-variable definition reaches a use. */
        DATA_LOCAL,
        /** Instruction writes the symbolic instance-field location. */
        DATA_FIELD_WRITE,
        /** Symbolic instance-field location flows into an instruction. */
        DATA_FIELD_READ,
        /** Instruction writes the symbolic static-field location. */
        DATA_STATIC_WRITE,
        /** Symbolic static-field location flows into an instruction. */
        DATA_STATIC_READ,
        /** Instruction writes the symbolic array location. */
        DATA_ARRAY_WRITE,
        /** Symbolic array location flows into an instruction. */
        DATA_ARRAY_READ,
        /** Post-dominance based control dependency between basic blocks. */
        CONTROL,
        /** Ordering between two effect sites. */
        EFFECT_ORDER,
        /** Identity operation may observe an allocation. */
        IDENTITY,
        /** A throwing instruction can transfer control to a handler. */
        EXCEPTION
    }

    private final int sourceId;
    private final int targetId;
    private final Kind kind;
    private final String evidence;

    SdgEdge(int sourceId, int targetId, Kind kind, String evidence) {
        this.sourceId = sourceId;
        this.targetId = targetId;
        this.kind = kind;
        this.evidence = evidence;
    }

    public int getSourceId() {
        return sourceId;
    }

    public int getTargetId() {
        return targetId;
    }

    public Kind getKind() {
        return kind;
    }

    /** Why this edge exists; never empty for an edge emitted by the builder. */
    public String getEvidence() {
        return evidence;
    }

    @Override
    public String toString() {
        return sourceId + " -" + kind + "-> " + targetId + " (" + evidence + ")";
    }
}
