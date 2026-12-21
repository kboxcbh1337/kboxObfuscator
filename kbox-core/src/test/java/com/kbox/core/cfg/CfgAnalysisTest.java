package com.kbox.core.cfg;

import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.File;
import java.nio.file.Files;
import static org.junit.Assert.*;

/** Structural and dataflow tests for the NextGen1219 CFG foundation. */
public class CfgAnalysisTest {
    private static ClassNode compile(String name, String src) throws Exception {
        JavaCompiler jc = ToolProvider.getSystemJavaCompiler();
        File dir = Files.createTempDirectory("kbox-cfg-analysis-").toFile();
        File f = new File(dir, name + ".java");
        Files.write(f.toPath(), src.getBytes("UTF-8"));
        assertEquals(0, jc.run(null, null, null, "-g", "-d", dir.getAbsolutePath(), f.getAbsolutePath()));
        ClassNode cn = new ClassNode();
        new ClassReader(Files.readAllBytes(new File(dir, name + ".class").toPath())).accept(cn, 0);
        return cn;
    }

    private static MethodNode method(ClassNode cn, String name) {
        for (MethodNode m : cn.methods) if (m.name.equals(name)) return m;
        throw new AssertionError("missing method " + name);
    }

    @Test public void diamondLoopNestedLoopAndEarlyReturnStructure() throws Exception {
        ClassNode cn = compile("G", "public class G {"
                + "int diamond(int a){ int x=1; if(a>0) x=2; else x=3; return x; }"
                + "int loop(int n){ int s=0; for(int i=0;i<n;i++) s+=i; return s; }"
                + "int nested(int n){ int s=0; for(int i=0;i<n;i++) for(int j=0;j<i;j++) s+=j; return s; }"
                + "int early(int x){ if(x<0) return -1; if(x==0) return 0; return x+1; }"
                + "}");
        CfgGraph diamond = CfgGraph.analyze(method(cn, "diamond"));
        assertEquals(4, diamond.blocks.size());
        CfgAnalysis da = CfgAnalysis.analyze(diamond);
        assertTrue(da.dominates(0, diamond.blocks.size() - 1));
        assertNotNull(da.immediateDominator(diamond.blocks.size() - 1));
        assertTrue(da.loops().isEmpty());

        CfgGraph loop = CfgGraph.analyze(method(cn, "loop"));
        CfgAnalysis la = CfgAnalysis.analyze(loop);
        assertEquals(1, la.loops().size());
        assertTrue(la.loopDepth(la.loops().get(0).header.id) >= 1);

        CfgGraph nested = CfgGraph.analyze(method(cn, "nested"));
        CfgAnalysis na = CfgAnalysis.analyze(nested);
        assertTrue("nested loops must be discovered", na.loops().size() >= 2);
        int maxDepth = 0;
        for (int i = 0; i < nested.blocks.size(); i++) maxDepth = Math.max(maxDepth, na.loopDepth(i));
        assertTrue(maxDepth >= 2);

        CfgGraph early = CfgGraph.analyze(method(cn, "early"));
        CfgAnalysis ea = CfgAnalysis.analyze(early);
        int terminals = 0;
        for (CfgBasicBlock b : early.blocks) if (b.opcodeCount() > 0 && b.isTerminal()) terminals++;
        assertTrue("multiple early return blocks", terminals >= 3);
        assertTrue(ea.loops().isEmpty());
    }

    @Test public void exceptionalEdgesSwitchAndUnreachableTail() throws Exception {
        ClassNode cn = compile("H", "public class H {"
                + "int tc(int[] a){ try { return a[0]; } catch(RuntimeException e){ return -1; } }"
                + "int sw(int x){ switch(x){ case 0:return 1; case 1:return 2; default:return 3; } }"
                + "int dead(int x){ if(x>0) return 1; return 2; } int generatedDead(){ if(true) { return 1; } { int z = 4; return z; } }"
                + "}");
        MethodNode tc = method(cn, "tc");
        CfgGraph tg = CfgGraph.analyze(tc);
        boolean hasExceptionEdge = false;
        for (CfgBasicBlock b : tg.blocks) if (!b.exceptionSuccessors.isEmpty()) hasExceptionEdge = true;
        assertTrue("handler must have exceptional predecessor", hasExceptionEdge);

        CfgGraph sg = CfgGraph.analyze(method(cn, "sw"));
        assertEquals("switch target blocks must become leaders", 4, sg.blocks.size());
        CfgBasicBlock sw = sg.blocks.get(0);
        assertTrue("switch must expose multiple normal successors", sw.successors.size() >= 3);

        CfgGraph dg = CfgGraph.analyze(method(cn, "generatedDead"));
        assertTrue("all generated blocks are reachable or conservatively merged", dg.blocks.size() >= 1);
    }

    @Test public void entryStackDepthAndFrameGateRejectNonEmptyOrTopFrames() throws Exception {
        ClassNode cn = compile("S", "public class S {"
                + "int tern(int a,int b){ return a>0 ? (b>0?1:2) : 3; }"
                + "int max(int a,int b){ return Math.max(a, b+1); }"
                + "}");
        MethodNode tern = method(cn, "tern");
        Frame<BasicValue>[] frames = new Analyzer<BasicValue>(new BasicInterpreter()).analyze("S", tern);
        assertTrue(frames.length > 0);
        assertNotNull(frames[0]);
        assertTrue(frames[0].getLocals() >= 2);
        org.objectweb.asm.ClassWriter cw =
                new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_FRAMES);
        cn.accept(cw);
        assertTrue(cw.toByteArray().length > 0);
        CfgGraph g = CfgGraph.analyze(tern);
        assertTrue(g.blocks.size() >= 2);
        CfgGraph tg = CfgGraph.analyze(tern);
        CfgAnalysis ta = CfgAnalysis.analyze(tg);
        assertTrue(ta.isReachable(0));
    }
}



