package com.kbox.core.shield;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * ReverseDifficulty &mdash; automated, reproducible heuristic assessment of
 * reverse-engineering cost for one kboXShield build.
 *
 * <p>This is an engineering score, not a cryptographic guarantee.  It combines
 * measurable build facts (architecture diversity, per-VM Meta layers, coupling,
 * camouflage, semantic transforms, encryption layers, integrity checks and
 * virtualization coverage) into a bounded 0..100 score and grade.  The exact
 * weights are intentionally visible in the generated report so independent
 * experiments can falsify or recalibrate them.</p>
 */
public final class ReverseDifficulty {

    private ReverseDifficulty() {
    }

    public static final class Assessment {
        public int score;
        public String grade = "D";
        public final List<String> components = new ArrayList<String>();

        public String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append(String.format(Locale.ROOT,
                    "heuristic_score: %d/100  grade: %s\n", score, grade));
            sb.append("note: heuristic proxy only; run blind benchmarks before claiming strength\n");
            for (String c : components) sb.append("- ").append(c).append('\n');
            return sb.toString().trim();
        }
    }

    public static Assessment assess(ShieldOptions opts, int[] archCounts,
                                    int vmCount, int functionsSeen, int skipped,
                                    int metaImages, boolean runtimeIntegrity) {
        if (opts == null) opts = new ShieldOptions();
        int distinct = 0;
        if (archCounts != null) {
            for (int c : archCounts) if (c > 0) ++distinct;
        }

        double diversity = 22.0 * distinct / (double) HeteroVm.ARCH_COUNT;
        double nested = vmCount > 0
                ? (metaImages >= vmCount ? 14.0 : (metaImages > 0 ? 7.0 : 0.0))
                : 0.0;
        double coupling = 10.0 * Math.max(0, Math.min(2, opts.vmStateCoupling)) / 2.0;
        double camouflage = 8.0 * Math.max(0, Math.min(2, opts.vmCamouflage)) / 2.0;
        double mutation = opts.dynamicVm ? Math.min(8.0, distinct * 2.0) : 0.0;
        int level = Math.max(0, Math.min(3, opts.sroxLevel));
        double semantic = opts.srox && level > 0 ? 8.0 + 6.0 * level / 3.0 : 2.0;
        double crypto = 6.0 + (opts.dynamicVm ? 2.0 : 0.0)
                + (metaImages > 0 ? 2.0 : 0.0);
        boolean integ = runtimeIntegrity
                || (opts.effectiveDefFlags() & KboxFormat.KBOX_DEF_INTEGRITY) != 0;
        double integrity = (integ ? 8.0 : 0.0) + (vmCount > 0 ? 4.0 : 0.0);
        double poly = 8.0 * Math.min(vmCount, 8) / 8.0;

        double raw = diversity + nested + coupling + camouflage + mutation
                + semantic + crypto + integrity + poly;
        double coverage = functionsSeen > 0
                ? (double) vmCount / (double) functionsSeen : 0.0;
        coverage = Math.max(0.0, Math.min(1.0, coverage));
        double factor = 0.75 + 0.25 * coverage;
        int score = (int) Math.round(Math.max(0.0, Math.min(100.0, raw * factor)));

        Assessment a = new Assessment();
        a.score = score;
        a.grade = grade(score);
        a.components.add(String.format(Locale.ROOT,
                "architecture diversity : %d/%d (%.1f/22)", distinct,
                HeteroVm.ARCH_COUNT, diversity));
        a.components.add(String.format(Locale.ROOT,
                "per-VM Meta layers     : %d/%d images (%.1f/14)", metaImages,
                vmCount, nested));
        a.components.add(String.format(Locale.ROOT,
                "cross-layer coupling   : level %d (%.1f/10)",
                opts.vmStateCoupling, coupling));
        a.components.add(String.format(Locale.ROOT,
                "dynamic camouflage     : level %d (%.1f/8)",
                opts.vmCamouflage, camouflage));
        a.components.add(String.format(Locale.ROOT,
                "build mutation         : %s, %d distinct (%.1f/8)",
                opts.dynamicVm ? "on" : "off", distinct, mutation));
        a.components.add(String.format(Locale.ROOT,
                "semantic transforms    : SROX=%s level=%d (%.1f/14)",
                opts.srox ? "on" : "off", level, semantic));
        a.components.add(String.format(Locale.ROOT,
                "multi-layer encryption : section+payload+VM stream+Meta stream (%.1f/10)",
                crypto));
        a.components.add(String.format(Locale.ROOT,
                "runtime integrity      : %s, VM self-check=%s (%.1f/12)",
                integ ? "on" : "off", vmCount > 0 ? "on" : "off", integrity));
        a.components.add(String.format(Locale.ROOT,
                "per-build polymorphism : %d VM images (%.1f/8)", vmCount, poly));
        a.components.add(String.format(Locale.ROOT,
                "virtualization coverage: %d/%d translated, %d skipped, factor %.3f",
                vmCount, functionsSeen, skipped, factor));
        return a;
    }

    private static String grade(int score) {
        if (score >= 85) return "A+";
        if (score >= 75) return "A";
        if (score >= 65) return "B+";
        if (score >= 55) return "B";
        if (score >= 40) return "C";
        return "D";
    }
}
