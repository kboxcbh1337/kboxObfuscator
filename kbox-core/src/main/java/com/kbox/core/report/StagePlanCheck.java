package com.kbox.core.report;

/**
 * NextGen1219: detects drift between the pipeline's declared stage count
 * (the progress denominator computed by countStages) and the number of stages
 * actually announced during a build.
 *
 * <p>Why this exists: the denominator is maintained by hand and must mirror
 * every conditional stage site. When a stage is added or a condition changes,
 * the two silently diverge and the progress bar lies (e.g. reaches 24/26).
 * This check turns that silent drift into a report warning.
 */
public final class StagePlanCheck {

    /** Outcome of comparing declared vs announced stage counts. */
    public static final class Result {
        public final int declared;
        public final int announced;
        public final boolean ok;
        public final String detail;

        Result(int declared, int announced, boolean ok, String detail) {
            this.declared = declared;
            this.announced = announced;
            this.ok = ok;
            this.detail = detail == null ? "" : detail;
        }
    }

    private StagePlanCheck() {}
    /**
     * Compares the declared denominator with the observed announcements.
     *
     * @param declared  value returned by the pipeline's countStages
     * @param announced number of onStage callbacks observed in this build
     * @return a result that never claims success on a mismatch
     */
    public static Result compare(int declared, int announced) {
        if (declared == announced) {
            return new Result(declared, announced, true,
                    announced + " stages announced as declared");
        }
        String detail = "declared " + declared + " but announced " + announced
                + (announced > declared ? " (denominator is too small)" : " (denominator is too large)");
        return new Result(declared, announced, false, detail);
    }

    /** Records the comparison into a build report as a metric plus a warning on drift. */
    public static Result record(ProtectionReport report, int declared, int announced) {
        Result r = compare(declared, announced);
        report.metric("stages.declared", declared);
        report.metric("stages.announced", announced);
        if (!r.ok) {
            report.warn("stage count drift: " + r.detail);
        }
        return r;
    }
}