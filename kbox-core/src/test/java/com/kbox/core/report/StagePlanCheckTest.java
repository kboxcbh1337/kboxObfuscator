package com.kbox.core.report;

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * NextGen1219: the declared stage denominator must match the stages actually
 * announced; drift is reported, never hidden.
 */
public class StagePlanCheckTest {

    @Test public void matchingCountsPass() {
        StagePlanCheck.Result r = StagePlanCheck.compare(24, 24);
        assertTrue(r.ok);
        assertEquals(24, r.declared);
        assertEquals(24, r.announced);
    }

    @Test public void tooSmallDenominatorIsDetected() {
        StagePlanCheck.Result r = StagePlanCheck.compare(23, 25);
        assertFalse(r.ok);
        assertTrue(r.detail.contains("too small"));
    }

    @Test public void tooLargeDenominatorIsDetected() {
        StagePlanCheck.Result r = StagePlanCheck.compare(26, 24);
        assertFalse(r.ok);
        assertTrue(r.detail.contains("too large"));
    }

    @Test public void driftIsRecordedAsMetricsAndWarning() {
        ProtectionReport report = new ProtectionReport();
        StagePlanCheck.Result r = StagePlanCheck.record(report, 22, 24);
        assertFalse(r.ok);
        assertEquals("22", report.metrics().get("stages.declared"));
        assertEquals("24", report.metrics().get("stages.announced"));
        assertTrue(report.renderText().contains("stage count drift"));
    }

    @Test public void matchingBuildRecordsNoWarning() {
        ProtectionReport report = new ProtectionReport();
        StagePlanCheck.record(report, 24, 24);
        assertFalse(report.renderText().contains("stage count drift"));
        assertEquals("24", report.metrics().get("stages.declared"));
    }

    @Test public void recorderCountsAnnouncements() {
        ProtectionReport report = new ProtectionReport();
        try (StageRecorder rec = new StageRecorder(report).install()) {
            rec.onStage(1, 3, "a");
            rec.onStage(2, 3, "b");
            assertEquals(2, rec.announcedCount());
        }
    }
}