package com.kbox.isr.analysis;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Recorded information transfer between two IRs.
 *
 * <p>Every projection between Type / Effect / Identity IR produces one of
 * these records. Nothing may be dropped silently: whatever could not be
 * carried over must appear in {@link #getLostInformation()}, and the
 * {@link Status} states whether the projection is complete, partially lossy or
 * invalid for the analysed scope.</p>
 */
public final class IrPreservation {

    /** Validation outcome of one IR-to-IR projection. */
    public enum Status {
        /** Everything the target IR needs was preserved. */
        PRESERVED,
        /** Information was dropped but the projection is still usable. */
        PARTIAL,
        /** The projection is inconsistent and must not be consumed. */
        FAILED
    }

    private final IrKind inputIr;
    private final IrKind outputIr;
    private final String scope;
    private final List<String> preservedInformation;
    private final List<String> lostInformation;
    private final List<String> additionalMetadata;
    private final Status validationResult;

    public IrPreservation(IrKind inputIr, IrKind outputIr, String scope,
                          List<String> preservedInformation,
                          List<String> lostInformation,
                          List<String> additionalMetadata,
                          Status validationResult) {
        if (inputIr == null || outputIr == null || validationResult == null) {
            throw new IllegalArgumentException("input/output/status must not be null");
        }
        this.inputIr = inputIr;
        this.outputIr = outputIr;
        this.scope = scope;
        this.preservedInformation = Collections.unmodifiableList(
                new ArrayList<String>(preservedInformation));
        this.lostInformation = Collections.unmodifiableList(
                new ArrayList<String>(lostInformation));
        this.additionalMetadata = Collections.unmodifiableList(
                new ArrayList<String>(additionalMetadata));
        this.validationResult = validationResult;
    }

    public IrKind getInputIr() {
        return inputIr;
    }

    public IrKind getOutputIr() {
        return outputIr;
    }

    /** Method key ({@code name + descriptor}) or class name. */
    public String getScope() {
        return scope;
    }

    public List<String> getPreservedInformation() {
        return preservedInformation;
    }

    public List<String> getLostInformation() {
        return lostInformation;
    }

    public List<String> getAdditionalMetadata() {
        return additionalMetadata;
    }

    public Status getValidationResult() {
        return validationResult;
    }

    public boolean isUsable() {
        return validationResult != Status.FAILED;
    }

    public String format() {
        StringBuilder sb = new StringBuilder();
        sb.append(inputIr).append(" -> ").append(outputIr)
                .append(" [").append(scope).append("] ").append(validationResult);
        appendList(sb, "preserved", preservedInformation);
        appendList(sb, "lost", lostInformation);
        appendList(sb, "metadata", additionalMetadata);
        return sb.toString();
    }

    private static void appendList(StringBuilder sb, String label, List<String> values) {
        if (values.isEmpty()) {
            return;
        }
        sb.append("\n    ").append(label).append(':');
        for (int i = 0; i < values.size(); i++) {
            sb.append("\n      - ").append(values.get(i));
        }
    }

    @Override
    public String toString() {
        return inputIr + "->" + outputIr + "[" + scope + "]=" + validationResult;
    }
}
