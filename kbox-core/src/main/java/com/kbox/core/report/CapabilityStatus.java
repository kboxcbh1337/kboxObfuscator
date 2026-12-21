package com.kbox.core.report;

/**
 * NextGen1219 capability vocabulary. A capability may only move up after the
 * evidence it names has actually been produced; see {@link CapabilityRegistry}.
 */
public enum CapabilityStatus {
    PLANNED,
    INTERFACE_ONLY,
    IMPLEMENTED,
    UNIT_TESTED,
    INTEGRATION_TESTED,
    VERIFIED,
    UNSUPPORTED,
    BLOCKED;

    /** True when this status has at least the rank of {@code other}. */
    public boolean atLeast(CapabilityStatus other) {
        return ordinal() >= other.ordinal();
    }
}
