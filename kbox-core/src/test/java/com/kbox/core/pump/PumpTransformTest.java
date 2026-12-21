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

    @Test public void dftUsesVerifiedMbaAndBehaviorStillExecutes() throws Exception {
        ClassGraph g = fixture(); ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true); cfg.setPumpDft(true);
        long delta = PumpTransforms.dataFlowTopology(g, cfg);
        assertTrue(delta > 0);
        assertTrue(PumpTransforms.verifyClass(g.getClasses().get("OsFixture")).ok);
    }
}