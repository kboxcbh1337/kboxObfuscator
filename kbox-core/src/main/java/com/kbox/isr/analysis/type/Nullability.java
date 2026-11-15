package com.kbox.isr.analysis.type;

/**
 * Local nullability evidence of one reference-producing instruction.
 *
 * <p>This is a deliberately weak lattice: only facts that are unconditionally
 * true at the producing instruction are reported. Everything else is
 * {@link #UNKNOWN}; no flow-sensitive propagation is claimed in P2.</p>
 */
public enum Nullability {
    /** The produced reference can never be {@code null} at that point. */
    NON_NULL,
    /** The produced reference is the {@code null} constant. */
    NULL,
    /** Nothing can be proven from this instruction alone. */
    UNKNOWN;

    /** Conservative join: different facts degrade to {@link #UNKNOWN}. */
    public Nullability join(Nullability other) {
        if (other == null) {
            return this;
        }
        return this == other ? this : UNKNOWN;
    }
}
