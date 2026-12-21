package com.kbox.core.report;

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * NextGen1219: the aggregated protection report must be deterministic,
 * complete and internally consistent; the capability registry must never
 * carry a claim without evidence.
 */
public class ProtectionReportTest {

    @Test public void stagesAndMetricsAppearInDeterministicOrder() {
        ProtectionReport r = new ProtectionReport()
                .stage("analyze", ProtectionReport.StageStatus.RAN, "10 classes", 12)
                .stage("vmp", ProtectionReport.StageStatus.ROLLED_BACK, "UNKNOWN", 40)
                .metric("vmp.injected", 3)
                .metric("jnic.translated", "1/2");

        String text = r.renderText();
        int analyze = text.indexOf("analyze");
        int vmp = text.indexOf("vmp ");
        assertTrue(analyze > 0);
        assertTrue(vmp > analyze);
        assertTrue(text.contains("ROLLED_BACK"));
        assertTrue(text.contains("vmp.injected = 3"));
        assertTrue(text.contains("jnic.translated = 1/2"));
    }

    @Test public void jsonEscapesQuotesBackslashesAndNewlines() {
        ProtectionReport r = new ProtectionReport()
                .stage("a\"b\\c", ProtectionReport.StageStatus.RAN, "line1\nline2\ttab", 0);
        String json = r.renderJson();
        assertTrue(json.contains("a\\\"b\\\\c"));
        assertTrue(json.contains("line1\\nline2\\ttab"));
        assertFalse(json.contains("line1\nline2"));
    }

    @Test public void countsReflectRecordedStatuses() {
        ProtectionReport r = new ProtectionReport()
                .stage("s1", ProtectionReport.StageStatus.RAN, "", 1)
                .stage("s2", ProtectionReport.StageStatus.RAN, "", 1)
                .stage("s3", ProtectionReport.StageStatus.FAILED, "x", 1)
                .stage("s4", ProtectionReport.StageStatus.SKIPPED, "", 0);
        assertEquals(2, r.count(ProtectionReport.StageStatus.RAN));
        assertEquals(1, r.count(ProtectionReport.StageStatus.FAILED));
        assertEquals(1, r.count(ProtectionReport.StageStatus.SKIPPED));
        assertEquals(0, r.count(ProtectionReport.StageStatus.ROLLED_BACK));
    }

    @Test public void registryIsConsistentAndCoversImplementedClaims() {
        CapabilityRegistry.validate();
        assertFalse(CapabilityRegistry.all().isEmpty());
        assertNotNull(CapabilityRegistry.get("vmp.switch"));
        assertNotNull(CapabilityRegistry.get("jnic.coverageReport"));
        assertEquals(CapabilityStatus.UNIT_TESTED,
                CapabilityRegistry.get("vmp.heterogeneous").status);
        assertTrue(CapabilityRegistry.get("vmp.heterogeneous").evidence.contains("VmpTranslatorV2Test"));
        assertEquals(CapabilityStatus.UNIT_TESTED,
                CapabilityRegistry.get("vmp.switch").status);
        assertTrue(CapabilityRegistry.renderText().contains("evidence:"));
    }

    @Test public void heavierStatusesOutrankLighterOnes() {
        assertTrue(CapabilityStatus.VERIFIED.atLeast(CapabilityStatus.UNIT_TESTED));
        assertTrue(CapabilityStatus.UNIT_TESTED.atLeast(CapabilityStatus.IMPLEMENTED));
        assertFalse(CapabilityStatus.PLANNED.atLeast(CapabilityStatus.IMPLEMENTED));
        assertFalse(CapabilityStatus.IMPLEMENTED.atLeast(CapabilityStatus.VERIFIED));
    }
}