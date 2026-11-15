package com.kbox.isr.frontend;

/**
 * Policy for class-file attributes the frontend does not know about.
 *
 * <p>The JVM specification requires unknown attributes to be ignored by the
 * runtime, but a protection tool must not silently drop them: they can carry
 * tool-specific metadata that a later pipeline stage needs to keep. The
 * frontend therefore always scans and records the raw bytes; this policy only
 * decides what happens after that.</p>
 */
public enum IsrAttributePolicy {

    /** Keep the raw bytes and report a warning during validation (default). */
    PRESERVE,

    /** Treat an unknown attribute as a hard parse failure. */
    REJECT
}
