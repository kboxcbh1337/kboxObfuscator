package com.kbox.core;

import com.kbox.core.nativeshell.NativeShellGuard;
import com.kbox.core.util.DetRandom;
import com.kbox.runtime.HardwareKeyRing;

/**
 * Transitional ownership boundary for legacy build globals. Used under the
 * pipeline lock; restores the caller's state even if analysis/compilation fails.
 * This does not enable parallel builds: remaining consumers still use globals.
 */
public final class BuildStateScope implements AutoCloseable {
    private final byte[] hardwareSeed = HardwareKeyRing.currentBuildSeed();
    private final byte[] randomSeed = DetRandom.currentBuildSeed();
    private final int nativeLevel = NativeShellGuard.level();
    private final String[] names = { "kbox.srox", "kbox.sroxLevel", "kbox.sroxReport" };
    private final String[] values = new String[names.length];
    private boolean closed;

    public BuildStateScope() {
        for (int i = 0; i < names.length; i++) values[i] = System.getProperty(names[i]);
    }

    @Override public void close() {
        if (closed) return;
        closed = true;
        HardwareKeyRing.restoreBuildSeed(hardwareSeed);
        DetRandom.installBuildSeed(randomSeed);
        NativeShellGuard.setLevel(nativeLevel);
        for (int i = 0; i < names.length; i++) {
            if (values[i] == null) System.clearProperty(names[i]);
            else System.setProperty(names[i], values[i]);
        }
    }
}
