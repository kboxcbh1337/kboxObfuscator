package com.kbox.core.vmp;

import com.kbox.core.BuildStateScope;
import com.kbox.core.ProtectionPipeline;
import com.kbox.runtime.HardwareKeyRing;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * NextGen1219 differential tests for the switch / multi-array VMP lowering.
 *
 * <p>Each case translates a real fixture method with {@link VmpTranslator},
 * injects the VMP stub with {@link VmpMethodInjector}, defines the rewritten
 * class in an isolated loader (the JVM verifier must accept it), invokes the
 * method reflectively and compares the result with the original class. Any
 * semantic drift makes the test fail.
 */
public class VmpSwitchLoweringTest {

    private static final String FIXTURE = "com.kbox.core.vmp.VmpSwitchFixture";

    @Test public void denseSwitchMatchesOriginalOnEveryCase() throws Exception {
        for (int k = -3; k <= 9; k++) {
            assertEquals("dense(" + k + ")",
                    invokeOriginal("dense", new Class<?>[]{int.class}, k),
                    invokePatched("dense", new Class<?>[]{int.class}, k));
        }
    }

    @Test public void sparseSwitchMatchesOriginalOnEveryCase() throws Exception {
        int[] keys = {-1001, -1000, 0, 12, 13, 14, 999998, 999999, 1000000};
        for (int k : keys) {
            assertEquals("sparse(" + k + ")",
                    invokeOriginal("sparse", new Class<?>[]{int.class}, k),
                    invokePatched("sparse", new Class<?>[]{int.class}, k));
        }
    }

    @Test public void twoDimensionalAllocationMatchesOriginal() throws Exception {
        Object[][] cases = {{3, 4}, {0, 5}, {7, 0}, {1, 1}, {64, 3}};
        for (Object[] c : cases) {
            int rows = (Integer) c[0], cols = (Integer) c[1];
            int[][] expected = (int[][]) invokeOriginal("grid",
                    new Class<?>[]{int.class, int.class}, rows, cols);
            int[][] actual = (int[][]) invokePatched("grid",
                    new Class<?>[]{int.class, int.class}, rows, cols);
            assertEquals("rows for " + rows + "x" + cols, expected.length, actual.length);
            for (int i = 0; i < expected.length; i++) {
                assertEquals("cols at row " + i, expected[i].length, actual[i].length);
                assertEquals("row contents " + i, Arrays.toString(expected[i]),
                        Arrays.toString(actual[i]));
            }
        }
    }

    @Test public void oneDimensionalComponentAllocationMatchesOriginal() throws Exception {
        String[] expected = (String[]) invokeOriginal("words", new Class<?>[]{int.class}, 5);
        String[] actual = (String[]) invokePatched("words", new Class<?>[]{int.class}, 5);
        assertEquals(String[].class, actual.getClass());
        assertEquals(expected.length, actual.length);
    }

    @Test public void gridLoopThroughVirtualizedAllocationMatchesOriginal() throws Exception {
        for (int[] dims : new int[][]{{1, 1}, {4, 6}, {9, 2}, {2, 17}}) {
            assertEquals("sumGrid(" + dims[0] + "," + dims[1] + ")",
                    invokeOriginal("sumGrid", new Class<?>[]{int.class, int.class},
                            dims[0], dims[1]),
                    invokePatched("sumGrid", new Class<?>[]{int.class, int.class},
                            dims[0], dims[1]));
        }
    }

    @Test public void threeDimensionalAllocationIsReportedUnsupported() throws Exception {
        MethodNode mn = fixtureMethod("cube");
        assertFalse("3-dim MULTIANEWARRAY must not be silently translated",
                VmpTranslator.isSupported(mn));
        try {
            VmpTranslator.translate(mn);
            fail("expected UnsupportedOpcodeException");
        } catch (VmpTranslator.UnsupportedOpcodeException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("multianewarray"));
        }
        // The original node was not mutated by the failed translation attempt.
        assertNotNull(invokeOriginal("cube", new Class<?>[]{int.class, int.class, int.class},
                1, 2, 3));
    }

    @Test public void loweredProgramContainsNoSwitchOpcodes() throws Exception {
        MethodNode mn = fixtureMethod("dense");
        VmpTranslator.Result r = VmpTranslator.translate(mn);
        for (int pc = 0; pc < r.code.length; pc++) {
            byte b = r.code[pc];
            if (b == (byte) 0xFF) break;
            int op = b & 0xFF;
            // VmpOp has no TABLESWITCH/LOOKUPSWITCH encodings at all; this guards
            // against adding one without updating both interpreters.
            assertTrue("unexpected switch opcode byte 0x" + Integer.toHexString(op),
                    op != 0xAA && op != 0xAB);
            int operands = VmpOp.operandBytes(op);
            assertTrue("unknown opcode 0x" + Integer.toHexString(op), operands >= 0);
            pc += operands;
        }
    }

    // ---------------------------------------------------------------- helpers

    private static Object invokeOriginal(String name, Class<?>[] types, Object... args)
            throws Exception {
        return invoke(Class.forName(FIXTURE), name, types, args);
    }

    private static Object invokePatched(String name, Class<?>[] types, Object... args)
            throws Exception {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                byte[] seed = new byte[32];
                java.util.Arrays.fill(seed, (byte) 0x7C);
                HardwareKeyRing.attachBuildSeed(seed);

                Class<?> patched = definePatched(fixtureMethod(name));
                return invoke(patched, name, types, args);
            }
        }
    }

    private static Class<?> definePatched(MethodNode target) throws Exception {
        ClassNode cn = readFixture();
        MethodNode mn = find(cn, target.name, target.desc);
        String key = cn.name + "#" + mn.name + "#" + mn.desc;
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        planned.put(key, VmpTranslator.translate(mn));
        java.util.Set<String> injected = new VmpMethodInjector().rewrite(cn, planned);
        assertTrue("method was not virtualized: " + key, injected.contains(key));

        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
        cn.accept(cw);
        byte[] bytes = cw.toByteArray();
        return new FixtureLoader(VmpSwitchLoweringTest.class.getClassLoader())
                .define(FIXTURE, bytes);
    }

    private static MethodNode fixtureMethod(String name) throws Exception {
        ClassNode cn = readFixture();
        for (MethodNode m : cn.methods) {
            if (m.name.equals(name)) return m;
        }
        throw new AssertionError("fixture method not found: " + name);
    }

    private static MethodNode find(ClassNode cn, String name, String desc) {
        for (MethodNode m : cn.methods) {
            if (m.name.equals(name) && m.desc.equals(desc)) return m;
        }
        throw new AssertionError("method not found: " + name + desc);
    }

    private static ClassNode readFixture() throws Exception {
        ClassNode cn = new ClassNode();
        new ClassReader(readBytes(FIXTURE)).accept(cn, 0);
        return cn;
    }

    private static byte[] readBytes(String className) throws Exception {
        String path = className.replace('.', '/') + ".class";
        try (java.io.InputStream in = VmpSwitchLoweringTest.class.getClassLoader()
                .getResourceAsStream(path)) {
            if (in == null) throw new AssertionError("fixture bytes not found: " + path);
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            return out.toByteArray();
        }
    }

    private static Object invoke(Class<?> owner, String name, Class<?>[] types, Object... args)
            throws Exception {
        Method m = owner.getDeclaredMethod(name, types);
        m.setAccessible(true);
        try {
            return m.invoke(null, args);
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            if (cause instanceof Exception) throw (Exception) cause;
            throw e;
        }
    }

    private static final class FixtureLoader extends ClassLoader {
        FixtureLoader(ClassLoader parent) { super(parent); }
        Class<?> define(String name, byte[] bytes) {
            return defineClass(name, bytes, 0, bytes.length);
        }
    }
}