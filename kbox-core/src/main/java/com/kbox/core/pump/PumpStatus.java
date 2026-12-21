package com.kbox.core.pump;

/**
 * NextGen20261220 pump-technology vocabulary. Status values are the shared
 * capability vocabulary; no component may advance a status without evidence.
 */
public enum PumpStatus {
    PLANNED, INTERFACE_ONLY, IMPLEMENTED, UNIT_TESTED,
    INTEGRATION_TESTED, VERIFIED, UNSUPPORTED, BLOCKED
}