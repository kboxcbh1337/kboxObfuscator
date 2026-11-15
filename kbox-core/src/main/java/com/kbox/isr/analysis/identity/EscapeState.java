package com.kbox.isr.analysis.identity;

/**
 * Escape state of one allocation site.
 *
 * <p>P2 computes only the sound method-level answer: {@link #NO_ESCAPE} when
 * the method contains no instruction that can publish a reference (no field /
 * array store, no return, no throw, no call), otherwise {@link #UNKNOWN}.</p>
 *
 * <p>{@link #ARG_ESCAPE} and {@link #GLOBAL_ESCAPE} are part of the vocabulary
 * but are <em>never</em> produced by the conservative P2 analysis; a later
 * points-to layer may refine {@link #UNKNOWN} into them.</p>
 */
public enum EscapeState {
    /** The reference provably cannot leave the method. */
    NO_ESCAPE,
    /** Not produced by the P2 analysis (reserved for points-to refinement). */
    ARG_ESCAPE,
    /** Not produced by the P2 analysis (reserved for points-to refinement). */
    GLOBAL_ESCAPE,
    /** The method has at least one publishing instruction. */
    UNKNOWN;

    public boolean isProvenNonEscaping() {
        return this == NO_ESCAPE;
    }
}
