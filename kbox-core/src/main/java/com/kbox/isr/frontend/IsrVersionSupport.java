package com.kbox.isr.frontend;

/**
 * Class-file version gate.
 *
 * <p>ASM 9.10.1 (the only bytecode dependency of this project) accepts class
 * files up to Java 25 (major 69). ISR-X never parses a version it cannot
 * reason about, and it distinguishes "tested" from "accepted but untested":
 * only the versions actually exercised by {@code IsrSelfTest} are reported as
 * {@link Level#TESTED}.</p>
 */
public final class IsrVersionSupport {

    /** Java 1.1. */
    public static final int MIN_MAJOR = 45;
    /** Java 25 — upper bound of ASM 9.10.1. */
    public static final int MAX_MAJOR = 69;

    /** Majors exercised by IsrSelfTest#version (evidence, not aspiration). */
    private static final int[] TESTED = {52, 61, 65, 69};

    public enum Level {
        /** Outside the supported range. */
        UNSUPPORTED,
        /** Inside the range but not covered by the current test evidence. */
        CONDITIONAL,
        /** Parsed by the current test suite. */
        TESTED
    }

    private IsrVersionSupport() {
    }

    public static Level levelFor(int major) {
        if (major < MIN_MAJOR || major > MAX_MAJOR) {
            return Level.UNSUPPORTED;
        }
        for (int tested : TESTED) {
            if (tested == major) {
                return Level.TESTED;
            }
        }
        return Level.CONDITIONAL;
    }

    /** Java release name for a major version, e.g. 52 -> "Java 8". */
    public static String describe(int major) {
        if (major >= 45 && major <= 48) {
            return "Java 1." + (major - 44);
        }
        return "Java " + (major - 44);
    }

    public static void requireSupported(int major) throws IsrClassFormatException {
        if (levelFor(major) == Level.UNSUPPORTED) {
            throw new IsrClassFormatException("Unsupported class-file major version "
                    + major + " (" + describe(major) + "); supported range is "
                    + MIN_MAJOR + ".." + MAX_MAJOR);
        }
    }

    /** Majors currently covered by real tests. */
    public static int[] testedMajors() {
        int[] copy = new int[TESTED.length];
        System.arraycopy(TESTED, 0, copy, 0, TESTED.length);
        return copy;
    }
}
