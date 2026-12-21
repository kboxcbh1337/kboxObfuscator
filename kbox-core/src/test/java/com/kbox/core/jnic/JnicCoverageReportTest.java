package com.kbox.core.jnic;

import org.junit.Test;

import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * NextGen1219: the JNIC run result must expose an accurate, reproducible
 * coverage report (configured vs translated vs failed, with reasons).
 */
public class JnicCoverageReportTest {

    @Test public void reportStatesCountsAndEveryFailureReason() {
        Map<String, String> failed = new LinkedHashMap<>();
        failed.put("app/A#work#(I)I", "contains unsupported instruction: INVOKEDYNAMIC");
        failed.put("app/B#run#()V", "frame too large: maxLocals=300 maxStack=9");
        JnicOrchestrator.Result result = new JnicOrchestrator.Result(
                Paths.get("build/kbox_native.dll"), new byte[128], true, failed, 3, 5);

        String report = JnicOrchestrator.coverageReport(result);

        assertTrue(report.contains("configured         : 5"));
        assertTrue(report.contains("translated         : 3"));
        assertTrue(report.contains("failed             : 2"));
        assertTrue(report.contains("coverage           : 3/5 (60%)"));
        assertTrue(report.contains("app/A#work#(I)I -> contains unsupported instruction: INVOKEDYNAMIC"));
        assertTrue(report.contains("app/B#run#()V -> frame too large: maxLocals=300 maxStack=9"));
    }

    @Test public void disabledRunReportsZeroRatherThanMisleadingNumbers() {
        JnicOrchestrator.Result result = new JnicOrchestrator.Result(
                null, null, false, new LinkedHashMap<>(), 0, 0);
        String report = JnicOrchestrator.coverageReport(result);
        assertTrue(report.contains("coverage           : 0/0 (0%)"));
        assertTrue(report.contains("native blob        : none"));
    }

    @Test public void legacyConstructorStillCompilesWithZeroCounts() {
        JnicOrchestrator.Result result = new JnicOrchestrator.Result(
                null, null, true, new LinkedHashMap<>());
        assertEquals(0, result.translatedCount);
        assertEquals(0, result.configuredCount);
    }
}