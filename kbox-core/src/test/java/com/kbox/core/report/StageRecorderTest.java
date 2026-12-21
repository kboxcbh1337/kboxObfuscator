package com.kbox.core.report;

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * NextGen1219: the stage recorder must turn log announcements into a complete,
 * time-stamped report, and must never mask or lose a failure.
 */
public class StageRecorderTest {

    @Test public void everyAnnouncedStageIsRecordedWithDuration() {
        ProtectionReport report = new ProtectionReport();
        try (StageRecorder rec = new StageRecorder(report).install()) {
            rec.onStage(1, 5, "Class & resource analysis");
            rec.onStage(2, 5, "Control-flow obfuscation");
            rec.onStage(3, 5, "VMP (Virtual Machine Protection)");
        }
        assertEquals(3, report.stages().size());
        assertNotNull(report.stages().get("classResourceAnalysis"));
        assertNotNull(report.stages().get("controlFlowObfuscation"));
        assertNotNull(report.stages().get("vmpVirtualMachineProtection"));
        for (ProtectionReport.Stage s : report.stages().values()) {
            assertEquals(ProtectionReport.StageStatus.RAN, s.status);
            assertTrue("elapsed must be non-negative", s.elapsedMs >= 0);
        }
    }

    @Test public void failureMarksTheRunningStageAndKeepsPriorStages() {
        ProtectionReport report = new ProtectionReport();
        StageRecorder rec = new StageRecorder(report).install();
        rec.onStage(1, 3, "First stage");
        rec.onStage(2, 3, "Second stage");
        rec.stageFailed(new IllegalStateException("boom"));
        rec.close();

        ProtectionReport.Stage first = report.stages().get("firstStage");
        ProtectionReport.Stage second = report.stages().get("secondStage");
        assertEquals(ProtectionReport.StageStatus.RAN, first.status);
        assertEquals(ProtectionReport.StageStatus.FAILED, second.status);
        assertTrue(second.detail.contains("IllegalStateException"));
        assertTrue(second.detail.contains("boom"));
    }

    @Test public void closeFlushesTheOpenStage() {
        ProtectionReport report = new ProtectionReport();
        StageRecorder rec = new StageRecorder(report).install();
        rec.onStage(1, 1, "Only stage");
        rec.close();
        assertEquals(ProtectionReport.StageStatus.RAN, report.stages().get("onlyStage").status);
    }

    @Test public void annotateMergesDetailButNeverDowngradesFailure() {
        ProtectionReport report = new ProtectionReport();
        report.stage("vmp", ProtectionReport.StageStatus.RAN, "", 8);
        report.annotate("vmp", "2/3 injected");
        assertEquals("2/3 injected", report.stages().get("vmp").detail);
        assertEquals(8, report.stages().get("vmp").elapsedMs);

        report.stage("broken", ProtectionReport.StageStatus.FAILED, "reason", 3);
        report.annotate("broken", "should be ignored");
        assertEquals(ProtectionReport.StageStatus.FAILED, report.stages().get("broken").status);
        assertEquals("reason", report.stages().get("broken").detail);
    }

    @Test public void normalizationIsStableAscii() {
        assertEquals("classResourceAnalysis", StageRecorder.normalize("Class & resource analysis"));
        assertEquals("stage", StageRecorder.normalize(""));
        assertEquals("stage", StageRecorder.normalize(null));
        String longName = StageRecorder.normalize("A very long stage name that exceeds the bound");
        assertTrue(longName.length() <= 40);
    }
}