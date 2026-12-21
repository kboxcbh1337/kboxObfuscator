package com.kbox.core.report;

/** One capability claim: status plus the evidence that justifies it. */
public final class Capability {
    public final String id;
    public final String name;
    public final CapabilityStatus status;
    /** Where the evidence lives (test class, doc section, command). */
    public final String evidence;
    /** Known limitation stated up front, never hidden in prose. */
    public final String boundary;

    public Capability(String id, String name, CapabilityStatus status,
                      String evidence, String boundary) {
        this.id = id;
        this.name = name;
        this.status = status;
        this.evidence = evidence;
        this.boundary = boundary;
    }

    @Override public String toString() {
        return id + " [" + status + "] " + name;
    }
}
