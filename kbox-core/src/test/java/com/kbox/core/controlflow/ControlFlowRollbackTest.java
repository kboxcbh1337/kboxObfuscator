package com.kbox.core.controlflow;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import org.junit.After;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.File;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class ControlFlowRollbackTest {
    private static final class Loader extends ClassLoader {
        private final byte[] bytes;
        Loader(byte[] bytes) { super(ControlFlowRollbackTest.class.getClassLoader()); this.bytes = bytes; }
        Class<?> define() { return defineClass("RollbackFixture", bytes, 0, bytes.length); }
    }

    @After public void resetFailureHook() { ControlFlowObfuscator.forceValidationFailureForTest(false); }

    private static byte[] compile() throws Exception {
        String src = "import java.lang.annotation.*;\n"
                + "public class RollbackFixture {\n"
                + " @Retention(RetentionPolicy.RUNTIME) @Target({ElementType.LOCAL_VARIABLE,ElementType.TYPE_USE}) @interface Mark { int value(); }\n"
                + " public static int run(int n) { int s=0; for(int i=0;i<n;i++){ if(i%3==0) s+=i*2; else s-=i; } return s; }\n"
                + " public static int guarded(int x) { try { if (x == 1) throw new IllegalArgumentException(\"x\"); return x * 7; } catch (IllegalArgumentException e) { return -x; } finally { if (x < 0) x = 0; } }\n"
                + " public static int annotated(int x) { @Mark(7) int y = x + 1; return y * 2; }\n"
                + " public static void untouched() { }\n"
                + "}\n";
        File dir = Files.createTempDirectory("kbox-cf-rollback-").toFile();
        File f = new File(dir, "RollbackFixture.java");
        Files.write(f.toPath(), src.getBytes(StandardCharsets.UTF_8));
        javax.tools.JavaCompiler jc = javax.tools.ToolProvider.getSystemJavaCompiler();
        assertEquals(0, jc.run(null, null, null, "-g", "-d", dir.getAbsolutePath(), f.getAbsolutePath()));
        return Files.readAllBytes(new File(dir, "RollbackFixture.class").toPath());
    }

    private static ClassNode parse(byte[] bytes) {
        ClassNode cn = new ClassNode();
        new ClassReader(bytes).accept(cn, 0);
        return cn;
    }

    private static byte[] writeWithComputedFrames(ClassNode cn) {
        ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
            @Override protected String getCommonSuperClass(String a, String b) { return "java/lang/Object"; }
        };
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static byte[] writeWithoutFrames(ClassNode cn) {
        ClassWriter cw = new ClassWriter(0);
        cn.accept(cw);
        return cw.toByteArray();
    }

    private static List<String> shapes(ClassNode cn) {
        List<String> out = new ArrayList<>();
        for (MethodNode mn : cn.methods) {
            out.add(mn.name + mn.desc + "|locals=" + (mn.localVariables == null ? -1 : mn.localVariables.size())
                    + "|try=" + (mn.tryCatchBlocks == null ? -1 : mn.tryCatchBlocks.size())
                    + "|visLocalAnn=" + (mn.visibleLocalVariableAnnotations == null ? -1 : mn.visibleLocalVariableAnnotations.size())
                    + "|visTypeAnn=" + (mn.visibleTypeAnnotations == null ? -1 : mn.visibleTypeAnnotations.size())
                    + "|frames=" + countFrames(mn));
        }
        return out;
    }

    private static int countFrames(MethodNode mn) {
        int n = 0;
        for (AbstractInsnNode i = mn.instructions.getFirst(); i != null; i = i.getNext()) if (i instanceof FrameNode) n++;
        return n;
    }

    @Test public void validationNeverMutatesLiveClassTree() throws Exception {
        byte[] original = compile();
        ClassNode cn = parse(original);
        ClassGraph graph = new ClassGraph();
        graph.addClass(cn.name, cn, original);
        List<String> before = shapes(cn);
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setObfuscateControlFlow(true);
        cfg.setControlFlowStrength(2);
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        ControlFlowObfuscator cf = new ControlFlowObfuscator(graph, cfg);
        java.lang.reflect.Method m = ControlFlowObfuscator.class.getDeclaredMethod("validateClassForComputeFrames", ClassNode.class);
        m.setAccessible(true);
        assertEquals(Boolean.TRUE, m.invoke(cf, cn));
        assertEquals(before, shapes(cn));
    }

    @Test public void forcedValidationFailureRestoresCompleteMethodMetadata() throws Exception {
        byte[] original = compile();
        ClassNode cn = parse(original);
        ClassGraph graph = new ClassGraph();
        graph.addClass(cn.name, cn, original);
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setObfuscateControlFlow(true);
        cfg.setControlFlowStrength(3);
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        ControlFlowObfuscator.forceValidationFailureForTest(true);
        new ControlFlowObfuscator(graph, cfg).obfuscate();
        ControlFlowObfuscator.forceValidationFailureForTest(false);

        List<String> after = shapes(cn);
        assertTrue(after.toString(), after.stream().anyMatch(s -> s.startsWith("run(I)I")));
        assertTrue("annotated method metadata must remain", after.stream().anyMatch(s -> s.contains("visLocalAnn=1") || s.contains("visTypeAnn=1")));
        // The class backed by the live tree must remain executable and behave like the original.
        byte[] rolled = writeWithoutFrames(cn);
        Class<?> a = new Loader(original).define();
        Class<?> b = new Loader(rolled).define();
        Method ar = a.getDeclaredMethod("run", int.class), br = b.getDeclaredMethod("run", int.class);
        for (int x : new int[]{-2, 0, 1, 7, 19}) assertEquals(ar.invoke(null, x), br.invoke(null, x));
        Method ag = a.getDeclaredMethod("guarded", int.class), bg = b.getDeclaredMethod("guarded", int.class);
        for (int x : new int[]{-4, 0, 1, 9}) {
            Object expected; Object actual;
            try { expected = ag.invoke(null, x); } catch (InvocationTargetException e) { expected = e.getCause(); }
            try { actual = bg.invoke(null, x); } catch (InvocationTargetException e) { actual = e.getCause(); }
            assertEquals(String.valueOf(expected), String.valueOf(actual));
        }
        Method aa = a.getDeclaredMethod("annotated", int.class), ba = b.getDeclaredMethod("annotated", int.class);
        assertEquals(aa.invoke(null, 6), ba.invoke(null, 6));
        assertNotNull(b.getDeclaredMethod("untouched"));
    }
}
