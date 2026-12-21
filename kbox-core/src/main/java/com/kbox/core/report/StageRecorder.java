package com.kbox.core.report;

import com.kbox.core.log.KBoxLog;

/**
 * NextGen1219: turns the pipeline's stage announcements into report entries.
 *
 * <p>The recorder watches KBoxLog.addStageObserver and writes each stage with
 * its wall-clock duration when the NEXT stage starts (or when the run closes).
 * It does not depend on any individual pass: every announced stage is covered,
 * including stages added later.
 *
 * <p>Failure handling: stageFailed(Throwable) marks the running stage FAILED and
 * preserves the message. One recorder serves exactly one build and is removed
 * in close().
 */
public final class StageRecorder implements KBoxLog.StageObserver, AutoCloseable {

    private final ProtectionReport report;
    private String openStage;
    private long openStartNs;
    private boolean closed;
    private int announced;

    public StageRecorder(ProtectionReport report) {
        this.report = report;
    }

    /** Installs the recorder as a log stage observer. */
    public StageRecorder install() {
        KBoxLog.addStageObserver(this);
        return this;
    }

    @Override public synchronized void onStage(int stage, int total, String name) {
        finishOpen(null);
        announced++;
        openStage = normalize(name);
        openStartNs = System.nanoTime();
    }
    /** Number of stage announcements observed in this build (Complete included). */
    public synchronized int announcedCount() { return announced; }

    /** Marks the currently running stage FAILED so aborted builds stay diagnosable. */
    public synchronized void stageFailed(Throwable cause) {
        if (openStage == null) return;
        long elapsed = elapsedMs();
        String detail = cause == null ? "failed"
                : (cause.getClass().getSimpleName()
                   + (cause.getMessage() == null ? "" : ": " + cause.getMessage()));
        report.stage(openStage, ProtectionReport.StageStatus.FAILED, detail, elapsed);
        openStage = null;
    }

    /** Records a conditional pass that did not run. */
    public synchronized void skipped(String name, String reason) {
        finishOpen(null);
        report.stage(normalize(name), ProtectionReport.StageStatus.SKIPPED, reason, 0L);
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        finishOpen(null);
        KBoxLog.removeStageObserver(this);
    }
    private void finishOpen(String detail) {
        if (openStage == null) return;
        report.stage(openStage, ProtectionReport.StageStatus.RAN, detail, elapsedMs());
        openStage = null;
    }

    private long elapsedMs() {
        if (openStartNs == 0L) return 0L;
        return Math.max(0L, (System.nanoTime() - openStartNs) / 1_000_000L);
    }

    /** Stable ASCII report key: letters/digits, lower camel, bounded length. */
    static String normalize(String name) {
        if (name == null) return "stage";
        StringBuilder sb = new StringBuilder();
        boolean upperNext = false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isLetterOrDigit(c) && c < 0x80) {
                sb.append(upperNext ? Character.toUpperCase(c) : Character.toLowerCase(c));
                upperNext = false;
            } else {
                upperNext = true;
            }
        }
        if (sb.length() == 0) return "stage";
        String s = sb.toString();
        return s.length() > 40 ? s.substring(0, 40) : s;
    }
}
