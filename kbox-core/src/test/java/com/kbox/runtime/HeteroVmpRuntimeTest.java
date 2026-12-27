package com.kbox.runtime;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class HeteroVmpRuntimeTest {

    private static byte[] canonical(int n, long seed) {
        byte[] b = new byte[n];
        long z = seed;
        for (int i = 0; i < n; i++) {
            z = z * 6364136223846793005L + 1442695040888963407L;
            b[i] = (byte) (z >>> 33);
        }
        return b;
    }

    @Test
    public void allSevenArchitecturesRoundTripAndMutateState() throws Throwable {
        byte[] base = canonical(513, 0x1234ABCDL);
        for (int arch = 1; arch <= 7; arch++) {
            int[] schedule = new int[] { arch, 1 + (arch % 6), 1 + ((arch + 2) % 7) };
            HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepare(
                    base, arch, (arch - 1) % 7, 3, 0x5566 + arch * 97,
                    true, 2, schedule);
            HeteroVmpRuntime.HeteroMethod m =
                    new HeteroVmpRuntime.HeteroMethod(prep.envelope, prep.plan);
            assertArrayEquals("canonical mismatch for arch " + arch,
                    base, HeteroVmpRuntime.materialize(m));
            byte[] before = m.envelope.clone();
            int oldEpoch = m.epoch;
            try {
                HeteroVmpRuntime.executeBusiness(m, null, new Object[0]);
                fail("invalid canonical backend should fail after state migration");
            } catch (IllegalStateException expected) {
                // The representation/state migration happens before backend parsing.
            }
            assertTrue("epoch not advanced for arch " + arch, m.epoch == oldEpoch + 1);
            assertFalse("envelope did not mutate for arch " + arch,
                    Arrays.equals(before, m.envelope));
            assertArrayEquals("migrated canonical mismatch for arch " + arch,
                    base, HeteroVmpRuntime.materialize(m));
        }
    }

    @Test
    public void tamperedCrossLayerStateIsRejected() {
        byte[] base = canonical(257, 0x99AABBCCL);
        HeteroVmpRuntime.Prepared prep = HeteroVmpRuntime.prepare(
                base, 5, 4, 2, 0x7777, true, 2, new int[] { 5, 3, 1, 4 });
        HeteroVmpRuntime.HeteroMethod m =
                new HeteroVmpRuntime.HeteroMethod(prep.envelope, prep.plan);
        assertArrayEquals(base, HeteroVmpRuntime.materialize(m));
        m.tokens[0] ^= 0x01020304;
        try {
            HeteroVmpRuntime.materialize(m);
            fail("tampered state should be rejected");
        } catch (IllegalStateException expected) {
            assertTrue(expected.getMessage().contains("state coupling"));
        }
    }

    @Test
    public void staticAndDynamicSchedulesAreDeterministic() {
        byte[] base = canonical(333, 0xCAFEBABEL);
        HeteroVmpRuntime.Prepared a = HeteroVmpRuntime.prepare(
                base, 6, 5, 2, 0x8888, false, 1, new int[] { 6 });
        HeteroVmpRuntime.Prepared b = HeteroVmpRuntime.prepare(
                base, 6, 5, 2, 0x8888, false, 1, new int[] { 6 });
        assertArrayEquals(a.envelope, b.envelope);
        assertTrue(a.plan.equals(b.plan));

        HeteroVmpRuntime.Prepared c = HeteroVmpRuntime.prepare(
                base, 4, 3, 2, 0x9999, true, 2, new int[] { 4, 5, 1 });
        HeteroVmpRuntime.HeteroMethod m =
                new HeteroVmpRuntime.HeteroMethod(c.envelope, c.plan);
        try {
            HeteroVmpRuntime.executeScheduler(m, null, new Object[0]);
        } catch (Throwable expected) {
            // canonical is intentionally not a valid backend bundle
        }
        assertArrayEquals(base, HeteroVmpRuntime.materialize(m));
    }
}
