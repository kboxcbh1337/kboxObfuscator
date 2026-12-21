package com.kbox.core.pump;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.Assert.*;

/**
 * Real pump analysis/transform smoke tests: compiles a small class, parses the
 * actual bytecode graph, executes the selected analysis transforms, and
 * checks the emitted evidence + transformed topology.
 */
public class PumpTechnologyIntegrationTest {
    private static int calcExpected(int x) {
        int s = 0;
        for (int i = 0; i < x; i++) if ((i & 1) == 0) s += i * 7 + 3; else s -= i;
        return s;
    }

    private static byte[] write(ClassGraph g) {
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
            @Override protected ClassLoader getClassLoader() { return PumpTechnologyIntegrationTest.class.getClassLoader(); }
        };
        g.getClasses().get("PumpFixture").accept(cw);
        return cw.toByteArray();
    }

    private static ClassGraph graph() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-pump-it-");
        Path src = tmp.resolve("PumpFixture.java");
        String text = ""
                + "public class PumpFixture {\n"
                + "  private int state;\n"
                + "  public int calc(int x) {\n"
                + "    int s = 0;\n"
                + "    for (int i = 0; i < x; i++) { if ((i & 1) == 0) s += i * 7 + 3; else s -= i; }\n"
                + "    return s;\n"
                + "  }\n"
                + "  public long combine(long a, long b) { return (a * 31L) ^ b; }\n"
                + "  public int readState() { return state; }\n"
                + "}\n";
        Files.write(src, text.getBytes("UTF-8"));
        javax.tools.JavaCompiler jc = javax.tools.ToolProvider.getSystemJavaCompiler();
        assertEquals(0, jc.run(null, null, null, "-d", tmp.toString(), src.toString()));
        byte[] bytes = Files.readAllBytes(tmp.resolve("PumpFixture.class"));
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, 0);
        ClassGraph g = new ClassGraph();
        g.addClass(cn.name, cn, bytes);
        return g;
    }

    @Test public void analysisMeasuresRealBytecodeAndWritesEvidence() throws Exception {
        ClassGraph g = graph();
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true);
        Path work = Files.createTempDirectory("kbox-pump-report-");
        PumpAnalysis.Report r = PumpAnalysis.run(g, cfg, work);
        assertEquals(1, r.classes);
        assertTrue("methods must be measured", r.methods >= 3);
        assertTrue("branches must be measured", r.branchMethods > 0);
        assertTrue("declared fields must be measured", r.declaredFields > 0); assertTrue("field accesses must be measured", r.fieldAccesses > 0);
        assertTrue(Files.exists(work.resolve("pump-analysis-report.txt")));
        String report = new String(Files.readAllBytes(work.resolve("pump-analysis-report.txt")), "UTF-8");
        assertTrue(report.contains("structureFingerprint="));
        assertTrue(report.contains("SPT.candidates="));
    }

    @Test public void configAliasesAndStrictModeRemainBackwardCompatible() throws Exception {
        Path conf = Files.createTempFile("pump-alias-", ".conf");
        Files.write(conf, ("pumpTechnology.cfg.graphDispatcher = false\n"
                + "pumpTechnology.metadata.msc = true\n"
                + "pumpTechnology.verification.differentialTesting = true\n").getBytes("UTF-8"));
        ProtectionConfig cfg = com.kbox.core.config.ConfigLoader.load(conf);
        assertFalse(cfg.isCfgGraphDispatcher());
        assertTrue(cfg.isPumpMsc());
        assertTrue(cfg.isPumpSce());
        assertTrue(cfg.isPumpStrictMode());
    }

    @Test public void selectedPumpTransformsProduceChangesAndKeepFramesValid() throws Exception {
        ClassGraph g = graph();
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setPumpEnabled(true);
        cfg.setPumpSpt(true);
        cfg.setPumpDft(true);
        cfg.setPumpCrc(true);
        cfg.setPumpMsc(true);
        cfg.setPumpSce(true);
        cfg.setPumpPgm(true);
        cfg.setPumpSra(true);
        cfg.setPumpAcf(true);
        cfg.setPumpBdi(true);
        cfg.setPumpSare(true);
        cfg.setPumpGraphOptimize(true);
        Path work = Files.createTempDirectory("kbox-pump-run-");
        PumpTechnologyEngine.Result r = PumpTechnologyEngine.run(g, cfg, work);
        assertEquals(15, r.entries.size());
        assertTrue("at least one real transform must record changes", r.hasChanges());
        assertTrue(Files.exists(work.resolve("pump-technology-report.txt")));
        assertTrue(Files.exists(work.resolve("pump-analysis-report.txt")));
        // Every method must still be serializable with COMPUTE_FRAMES.
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
            @Override protected ClassLoader getClassLoader() { return PumpTechnologyIntegrationTest.class.getClassLoader(); }
        };
        g.getClasses().get("PumpFixture").accept(cw);
        assertTrue(cw.toByteArray().length > 0);

        // Execute the transformed class and compare observable behavior.
        byte[] out = write(g);
        Class<?> c = new ClassLoader(PumpTechnologyIntegrationTest.class.getClassLoader()) {
            Class<?> define() {
                try {
                    // CallGraphHider creates a synthetic decoy class in the graph;
                    // define it too so the transformed fixture is loadable.
                    for (java.util.Map.Entry<String, org.objectweb.asm.tree.ClassNode> e
                            : g.getClasses().entrySet()) {
                        if (e.getKey().startsWith("com/kbox/runtime/_")) {
                            org.objectweb.asm.ClassWriter dw = new org.objectweb.asm.ClassWriter(
                                    org.objectweb.asm.ClassWriter.COMPUTE_FRAMES);
                            e.getValue().accept(dw);
                            defineClass(e.getKey().replace('/', '.'), dw.toByteArray(), 0, dw.toByteArray().length);
                        }
                    }
                    return defineClass("PumpFixture", out, 0, out.length);
                } catch (Exception ex) { throw new RuntimeException(ex); }
            }
        }.define();
        Object instance = c.getDeclaredConstructor().newInstance();
        java.lang.reflect.Method calc = c.getDeclaredMethod("calc", int.class);
        calc.setAccessible(true);
        for (int x : new int[]{0, 1, 2, 7, 19, -3}) {
            assertEquals(calcExpected(x), ((Integer) calc.invoke(instance, x)).intValue());
        }
        java.lang.reflect.Method combine = c.getDeclaredMethod("combine", long.class, long.class);
        combine.setAccessible(true);
        assertEquals((12L * 31L) ^ 5L, ((Long) combine.invoke(instance, 12L, 5L)).longValue());
    }
}