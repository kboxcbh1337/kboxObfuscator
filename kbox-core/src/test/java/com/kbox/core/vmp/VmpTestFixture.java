package com.kbox.core.vmp;

/** Small, deterministic method used by the restricted VMP lifting proof. */
public final class VmpTestFixture {
    private VmpTestFixture() { }

    public static int checksum(int count) {
        int accumulator = 1;
        for (int i = 0; i < count; i++) {
            accumulator = (accumulator * 31) ^ (i + (i >>> 2));
        }
        return accumulator;
    }

    public static int checksumMirror(int count) {
        int accumulator = 1;
        for (int i = 0; i < count; i++) {
            accumulator = (accumulator * 31) ^ (i + (i >>> 2));
        }
        return accumulator;
    }
}
