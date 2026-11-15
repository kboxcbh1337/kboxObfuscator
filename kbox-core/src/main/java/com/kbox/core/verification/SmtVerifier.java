package com.kbox.core.verification;

import com.kbox.core.log.KBoxLog;

/**
 * Compatibility facade for the bounded VMP equivalence checker.
 * No SMT solver is used. UNKNOWN never means equivalent; callers must keep
 * the original program unless positive evidence is available.
 */
public final class SmtVerifier {
    private SmtVerifier() {}

    public enum Status { PROVED, DISPROVED, UNKNOWN }

    public static final class VerificationResult {
        public final Status status;
        /** Compatibility field: true exclusively for PROVED. */
        public final boolean equivalent;
        public final String detail;
        public final int checksRun;

        VerificationResult(Status status, String detail, int checksRun) {
            this.status = status;
            this.equivalent = status == Status.PROVED;
            this.detail = detail;
            this.checksRun = checksRun;
        }
    }

    /** Compares code and constant pools, assuming unchanged exception metadata. */
    public static VerificationResult verifyVmpBytecode(byte[] before, Object[] beforeCp,
                                                       byte[] after, Object[] afterCp) {
        return VmpEquivalenceVerifier.verify(before, beforeCp, null, after, afterCp, null);
    }

    /** Used at the post-pass commit boundary; exception ranges are part of semantics. */
    public static VerificationResult verifyTransformation(byte[] before, int[][] beforeExceptions,
                                                           byte[] after, int[][] afterExceptions) {
        return VmpEquivalenceVerifier.verify(before, null, beforeExceptions,
                after, null, afterExceptions);
    }

    /** UNKNOWN and malformed programs return false. */
    public static boolean quickEquivalenceCheck(byte[] before, byte[] after) {
        return verifyVmpBytecode(before, null, after, null).equivalent;
    }

    public static VerificationResult verify(String stage, byte[] before, byte[] after) {
        VerificationResult result = verifyVmpBytecode(before, null, after, null);
        String message = "Stage '" + stage + "': " + result.status + ": " + result.detail;
        if (result.equivalent) KBoxLog.info("vmp-verify", message);
        else KBoxLog.warn("vmp-verify", message);
        return result;
    }
}