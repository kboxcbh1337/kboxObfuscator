package com.kbox.core.verification;

import com.kbox.core.BuildStateScope;
import com.kbox.core.nativeshell.NativeShellGuard;
import com.kbox.core.util.DetRandom;
import com.kbox.core.vmp.*;
import com.kbox.runtime.HardwareKeyRing;
import org.junit.Test;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.util.Arrays;
import static org.junit.Assert.*;
import static com.kbox.core.verification.SmtVerifier.Status.*;

public class CorrectnessRegressionTest {
    private static byte[] constant(int n) throws Exception {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(b);
        d.writeByte(VmpOp.ICONST); d.writeInt(n); d.writeByte(VmpOp.IRETURN);
        d.writeByte(VmpOp.END);
        return b.toByteArray();
    }
    private static byte[] plus(int n) throws Exception {
        byte[] tail = constant(n);
        byte[] b = new byte[tail.length + 4];
        b[0] = VmpOp.ILOAD;
        System.arraycopy(tail, 0, b, 3, 5);
        b[8] = VmpOp.IADD; b[9] = VmpOp.IRETURN; b[10] = VmpOp.END;
        return b;
    }
    @Test public void symbolicCounterexampleIsUnknown() throws Exception {
        assertEquals(UNKNOWN, SmtVerifier.verifyVmpBytecode(plus(1), null, plus(2), null).status);
        assertFalse(SmtVerifier.quickEquivalenceCheck(plus(1), plus(2)));
    }
    @Test public void pureConstantsCanBeProvedAndDisproved() throws Exception {
        byte[] sum = {2,0,0,0,1, 2,0,0,0,2, 0x20,(byte)0x90,(byte)0xFF};
        assertEquals(PROVED, SmtVerifier.verifyVmpBytecode(sum, null, constant(3), null).status);
        assertEquals(DISPROVED, SmtVerifier.verifyVmpBytecode(sum, null, constant(4), null).status);
    }
    @Test public void javaOverflowIsPreservedInConstantProof() throws Exception {
        byte[] overflow = {2,0x7F,(byte)0xFF,(byte)0xFF,(byte)0xFF,
                2,0,0,0,1,0x20,(byte)0x90};
        assertEquals(PROVED, SmtVerifier.verifyVmpBytecode(overflow, null,
                Arrays.copyOf(constant(Integer.MIN_VALUE), 6), null).status);
    }
    @Test public void malformedAndEmptyStreamsNeverPass() {
        for (byte[] b : new byte[][]{null, {}, {2,0}, {(byte)0xEE},
                {0x3E,0,0,0,2,(byte)0x95}}) {
            assertEquals(UNKNOWN, SmtVerifier.verifyVmpBytecode(b, null, b, null).status);
        }
    }
    @Test public void constantPoolsArePartOfIdentity() throws Exception {
        byte[] code = constant(1);
        assertEquals(UNKNOWN, SmtVerifier.verifyVmpBytecode(code, new Object[]{"a"},
                code, new Object[]{"b"}).status);
    }
    @Test public void sideEffectsAndDivideByZeroAreNotConstantProofs() throws Exception {
        byte[] effect = {2,0,0,0,1, 0x51,0,0,0,0, 2,0,0,0,3,(byte)0x90};
        byte[] div0 = {2,0,0,0,3,2,0,0,0,0,0x23,(byte)0x90};
        assertEquals(UNKNOWN, SmtVerifier.verifyVmpBytecode(effect, null, constant(3), null).status);
        assertEquals(UNKNOWN, SmtVerifier.verifyVmpBytecode(div0, null, constant(3), null).status);
    }
    @Test public void rejectedPassKeepsOriginalCodeAndHandlers() throws Exception {
        byte[] code = constant(1);
        int[][] ex = {{0,5,5,-1}};
        VmpPassPipeline.Result result = VmpPassPipeline.verifyOrOriginal(code, ex,
                new VmpPassPipeline.Result(constant(2), ex));
        assertTrue(result.rolledBack);
        assertSame(code, result.code); assertSame(ex, result.exceptions);
    }
    @Test public void safeBogusPassIsCommitted() throws Exception {
        byte[] code = plus(1);
        VmpPassPipeline.Result candidate = VmpPassPipeline.apply(code, null, true);
        assertTrue(candidate.code.length > code.length);
        VmpPassPipeline.Result result = VmpPassPipeline.verifyOrOriginal(code, null, candidate);
        assertEquals(PROVED, result.verification.status);
        assertFalse(result.rolledBack);
    }
    @Test public void corruptNeutralPrefixIsRejected() throws Exception {
        byte[] code = plus(1);
        VmpPassPipeline.Result candidate = VmpPassPipeline.apply(code, null, true);
        candidate.code[4] = 1; // predicate is no longer always taken
        assertTrue(VmpPassPipeline.verifyOrOriginal(code, null, candidate).rolledBack);
    }
    @Test public void branchesAndExceptionBoundariesMustBeRemapped() {
        byte[] code = {2,0,0,0,0,0x30,0,0,0,16,
                2,0,0,0,1,(byte)0x90,2,0,0,0,2,(byte)0x90,(byte)0xFF};
        int[][] ex = {{0,16,16,-1}};
        VmpPassPipeline.Result candidate = VmpPassPipeline.apply(code, ex, true);
        assertEquals(PROVED, VmpPassPipeline.verifyOrOriginal(code, ex, candidate).verification.status);
        candidate.exceptions[0][1] = 16;
        assertTrue(VmpPassPipeline.verifyOrOriginal(code, ex, candidate).rolledBack);
    }
    @Test public void allDeclaredOpcodesHaveOneSharedLength() throws Exception {
        for (java.lang.reflect.Field f : VmpOp.class.getFields()) {
            if (f.getType() == byte.class) assertTrue(f.getName(), VmpOp.operandBytes(f.getByte(null) & 255) >= 0);
        }
        assertEquals(0, VmpOp.operandBytes(VmpOp.NOP));
        assertEquals(-1, VmpOp.operandBytes(0xEE));
    }
    @Test public void failedBuildScopeRestoresCallerState() {
        synchronized (com.kbox.core.ProtectionPipeline.class) {
            try (BuildStateScope outer = new BuildStateScope()) {
                HardwareKeyRing.restoreBuildSeed(null); DetRandom.installBuildSeed(null);
                NativeShellGuard.setLevel(1); System.setProperty("kbox.srox", "original");
                System.clearProperty("kbox.sroxReport");
                try {
                    try (BuildStateScope inner = new BuildStateScope()) {
                        HardwareKeyRing.attachBuildSeed(new byte[]{1});
                        DetRandom.installBuildSeed(new byte[]{2});
                        NativeShellGuard.setLevel(3); System.setProperty("kbox.srox", "modified");
                        System.setProperty("kbox.sroxReport", "temporary");
                        throw new IllegalStateException("simulated failure");
                    }
                } catch (IllegalStateException expected) { /* verify cleanup */ }
                assertNull(HardwareKeyRing.currentBuildSeed()); assertNull(DetRandom.currentBuildSeed());
                assertEquals(1, NativeShellGuard.level());
                assertEquals("original", System.getProperty("kbox.srox"));
                assertNull(System.getProperty("kbox.sroxReport"));
            }
        }
    }
}
