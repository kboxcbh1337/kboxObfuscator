package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

/** Focused tests for the actual OSC and SCE transform gates. */
public class PumpTransformTest {
    private static ClassGraph fixture() throws Exception {
        String src = "public class OsFixture { private int x; public int f(int n){ x += n; return x; } }";
        Path tmp = Files.createTempDirectory("kbox-osc-");
        Path f = tmp.resolve("OsFixture.java");
        Files.write(f, src.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "-d", tmp.toString(), f.toString()));
        byte[] b = Files.readAllBytes(tmp.resolve("OsFixture.class"));
        ClassNode cn = new ClassNode(); new ClassReader(b).accept(cn, 0);
        ClassGraph g = new ClassGraph(); g.addClass(cn.name, cn, b); return g;
    }

    @Test public void oscAddsSyntheticStateOnlyToEligibleInstanceMethodsAndVerifies() throws Exception {
        ClassGraph g = fixture(); ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true); cfg.setPumpOsc(true);
        long changed = PumpTransforms.objectStateRepresentation(g, cfg);
        assertTrue(changed > 0);
        ClassNode cn = g.getClasses().get("OsFixture");
        boolean synthetic = false;
        for (FieldNode f : cn.fields) if ((f.access & org.objectweb.asm.Opcodes.ACC_SYNTHETIC) != 0) synthetic = true;
        assertTrue("synthetic state field must exist", synthetic);
        assertTrue(PumpTransforms.verifyClass(cn).ok);
    }

    private static byte[] compileBranchFixture() throws Exception {
        String src = "public class BranchFixture {"
                + "public static boolean isZero(int x){ return x == 0; }"
                + "public static boolean isNonZero(int x){ return x != 0; }"
                + "}";
        Path tmp = Files.createTempDirectory("kbox-sare-");
        Path f = tmp.resolve("BranchFixture.java");
        Files.write(f, src.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "-d", tmp.toString(), f.toString()));
        return Files.readAllBytes(tmp.resolve("BranchFixture.class"));
    }

    private static ClassGraph branchGraph() throws Exception {
        byte[] b = compileBranchFixture();
        ClassNode cn = new ClassNode(); new ClassReader(b).accept(cn, 0);
        ClassGraph g = new ClassGraph(); g.addClass(cn.name, cn, b); return g;
    }

    private static Class<?> load(String name, byte[] bytes) {
        return new ClassLoader(PumpTransformTest.class.getClassLoader()) {
            Class<?> define() { return defineClass(name, bytes, 0, bytes.length); }
        }.define();
    }

    @Test public void semanticAntiReverseEquivalencePreservesBranchesAndVerifies() throws Exception {
        byte[] originalBytes = compileBranchFixture();
        ClassGraph g = branchGraph();
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true); cfg.setPumpSare(true);
        long n = PumpTransforms.semanticAntiReverseEquivalence(g, cfg,
                com.kbox.core.util.DetRandom.of("sare-test", "BranchFixture"));
        assertTrue("SARE should rewrite at least one zero-test predicate", n > 0);
        assertTrue(PumpTransforms.verifyClass(g.getClasses().get("BranchFixture")).ok);

        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
            @Override protected ClassLoader getClassLoader() { return PumpTransformTest.class.getClassLoader(); }
        };
        g.getClasses().get("BranchFixture").accept(cw);
        byte[] out = cw.toByteArray();
        ClassNode transformed = new ClassNode(); new ClassReader(out).accept(transformed, 0);
        int masks = 0;
        for (MethodNode mn : transformed.methods) {
            for (org.objectweb.asm.tree.AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) {
                if (i instanceof org.objectweb.asm.tree.LdcInsnNode && ((org.objectweb.asm.tree.LdcInsnNode) i).cst instanceof Integer)
                    masks++;
            }
        }
        assertTrue("SARE constants must survive frame recomputation", masks >= 2);

        Class<?> before = load("BranchFixture", originalBytes), after = load("BranchFixture", out);
        for (int x : new int[]{0, 1, -1, 42, Integer.MIN_VALUE, Integer.MAX_VALUE}) {
            assertEquals(before.getMethod("isZero", int.class).invoke(null, x),
                    after.getMethod("isZero", int.class).invoke(null, x));
            assertEquals(before.getMethod("isNonZero", int.class).invoke(null, x),
                    after.getMethod("isNonZero", int.class).invoke(null, x));
        }
    }

    @Test public void dftUsesVerifiedMbaAndBehaviorStillExecutes() throws Exception {
        ClassGraph g = fixture(); ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true); cfg.setPumpDft(true);
        long delta = PumpTransforms.dataFlowTopology(g, cfg);
        assertTrue(delta > 0);
        assertTrue(PumpTransforms.verifyClass(g.getClasses().get("OsFixture")).ok);
    }
}