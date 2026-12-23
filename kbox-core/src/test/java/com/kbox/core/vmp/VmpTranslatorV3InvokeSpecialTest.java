package com.kbox.core.vmp;

import com.kbox.core.BuildStateScope;
import com.kbox.core.ProtectionPipeline;
import com.kbox.core.analysis.ClassGraph;
import com.kbox.runtime.HardwareKeyRing;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.*;

/** NextGen20261220: VMP V3 must execute non-constructor INVOKESPECIAL semantics. */
public class VmpTranslatorV3InvokeSpecialTest {
    private static final String CLASS_NAME = "V3SpecialFixture";

    @Test public void v3InvokeSpecialHandlesSuperAndInterfaceDefaultMethods() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-v3-special-");
        Path src = tmp.resolve("V3SpecialFixture.java");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        String code = ""
                + "public class V3SpecialFixture {\n"
                + "  static class Base { int base(int x) { return x + 10; } }\n"
                + "  static class Child extends Base {\n"
                + "    int base(int x) { return x * 2; }\n"
                + "    int call(int x) { return super.base(x) + base(x); }\n"
                + "  }\n"
                + "  interface Def { default int d(int x) { return x + 20; } }\n"
                + "  static class DefImpl implements Def {\n"
                + "    public int d(int x) { return x * 3; }\n"
                + "    int callDefault(int x) { return Def.super.d(x) + d(x); }\n"
                + "  }\n"
                + "  public static int run(int x) { return new Child().call(x) + new DefImpl().callDefault(x); }\n"
                + "}\n";
        Files.write(src, code.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-nowarn", "-d", classes.toString(), src.toString()));
        byte[] raw = Files.readAllBytes(classes.resolve(CLASS_NAME + ".class"));
        ClassGraph graph = new ClassGraph();
        for (Path p : Files.newDirectoryStream(classes, "*.class")) {
            String fileName = p.getFileName().toString();
            String className = CLASS_NAME + "$" + fileName.substring(0, fileName.length() - 6);
            byte[] bytes = Files.readAllBytes(p);
            ClassNode node = new ClassNode();
            new ClassReader(bytes).accept(node, 0);
            graph.addClass(node.name, node, bytes);
        }

        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        for (ClassNode node : graph.getClasses().values()) {
            for (MethodNode mn : node.methods) {
                if (mn.name.equals("call") || mn.name.equals("callDefault")) {
                    String key = node.name + "#" + mn.name + "#" + mn.desc;
                    planned.put(key, VmpTranslatorV3.translate(node.name, mn, 0));
                }
            }
        }
        assertEquals(2, planned.size());
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x53);
                HardwareKeyRing.attachBuildSeed(seed);
                VmpMethodInjector injector = new VmpMethodInjector();
                Map<String, byte[]> transformed = new HashMap<>();
                for (ClassNode node : graph.getClasses().values()) {
                    injector.rewrite(node, planned);
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                        @Override protected ClassLoader getClassLoader() { return getClass().getClassLoader(); }
                    };
                    node.accept(cw);
                    transformed.put(node.name.replace('/', '.'), cw.toByteArray());
                }
                ClassLoader loader = new ClassLoader(V3SpecialFixtureHolder.class.getClassLoader()) {
                    @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                        byte[] bytes = transformed.get(name);
                        if (bytes == null) return super.findClass(name);
                        return defineClass(name, bytes, 0, bytes.length);
                    }
                };
                Class<?> loaded = loader.loadClass(CLASS_NAME);
                java.lang.reflect.Method run = loaded.getDeclaredMethod("run", int.class);
                run.setAccessible(true);
                for (int x : new int[]{0, 1, 3, 7, 19}) {
                    int expected = (x + 10 + x * 2) + (x + 20 + x * 3);
                    assertEquals("x=" + x, expected, ((Integer) run.invoke(null, x)).intValue());
                }
            }
        }
    }

    /** Only used as an isolated classloader parent. */
    private static final class V3SpecialFixtureHolder { }
    @Test public void v3NewAndConstructorPreserveAllocationAndInitializerSemantics() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-v3-new-");
        Path src = tmp.resolve("V3NewFixture.java");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        String code = ""
                + "public class V3NewFixture {\n"
                + "  static class Box { final int value; Box(int v) { value = v * 3 + 1; } int get() { return value; } }\n"
                + "  static class Box2 { final int a; final int b; Box2(int x) { this(x + 1, x + 2); } Box2(int a, int b) { this.a = a; this.b = b; } int sum() { return a + b; } }\n"
                + "  public static int run(int x) {\n"
                + "    Box a = new Box(x);\n"
                + "    Box b = new Box(x + 2);\n"
                + "    Box2 c = new Box2(x);\n"
                + "    return a.get() + b.get() + c.sum();\n"
                + "  }\n"
                + "}\n";
        Files.write(src, code.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-nowarn", "-d", classes.toString(), src.toString()));
        ClassGraph graph = new ClassGraph();
        for (Path p : Files.newDirectoryStream(classes, "*.class")) {
            byte[] bytes = Files.readAllBytes(p);
            ClassNode node = new ClassNode();
            new ClassReader(bytes).accept(node, 0);
            graph.addClass(node.name, node, bytes);
        }
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        for (ClassNode node : graph.getClasses().values()) {
            for (MethodNode mn : node.methods) {
                if (mn.name.equals("run") || mn.name.equals("get") || mn.name.equals("sum")) {
                    String key = node.name + "#" + mn.name + "#" + mn.desc;
                    planned.put(key, VmpTranslatorV3.translate(node.name, mn, 0));
                }
            }
        }
        assertTrue("expected run/get/sum V3 plans", planned.size() >= 3);
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x37);
                HardwareKeyRing.attachBuildSeed(seed);
                VmpMethodInjector injector = new VmpMethodInjector();
                Map<String, byte[]> transformed = new HashMap<>();
                for (ClassNode node : graph.getClasses().values()) {
                    injector.rewrite(node, planned);
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                        @Override protected ClassLoader getClassLoader() { return getClass().getClassLoader(); }
                    };
                    node.accept(cw);
                    transformed.put(node.name.replace('/', '.'), cw.toByteArray());
                }
                ClassLoader loader = new ClassLoader(V3NewFixtureHolder.class.getClassLoader()) {
                    @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                        byte[] bytes = transformed.get(name);
                        if (bytes == null) return super.findClass(name);
                        return defineClass(name, bytes, 0, bytes.length);
                    }
                };
                Class<?> loaded = loader.loadClass("V3NewFixture");
                java.lang.reflect.Method run = loaded.getDeclaredMethod("run", int.class);
                run.setAccessible(true);
                for (int x : new int[]{-5, 0, 1, 4, 17, 1000}) {
                    int expected = ((x * 3 + 1) + ((x + 2) * 3 + 1) + ((x + 1) + (x + 2)));
                    assertEquals("x=" + x, expected, ((Integer) run.invoke(null, x)).intValue());
                }
            }
        }
    }

    private static final class V3NewFixtureHolder { }

    @Test public void v3ConstructorAndClinitShellsPreserveBehavior() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-v3-shell-");
        Path src = tmp.resolve("V3ShellFixture.java");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        String code = ""
                + "public class V3ShellFixture {\n"
                + "  static class Base { int value; Base(int x) { value = x + 5; } }\n"
                + "  static class Child extends Base {\n"
                + "    int extra;\n"
                + "    Child(int x) { super(x); extra = x * 2; }\n"
                + "    int sum() { return value + extra; }\n"
                + "  }\n"
                + "  static int staticValue;\n"
                + "  static { staticValue = 11; }\n"
                + "  public static int run(int x) { return new Child(x).sum() + staticValue; }\n"
                + "}\n";
        Files.write(src, code.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-nowarn", "-d", classes.toString(), src.toString()));
        ClassGraph graph = new ClassGraph();
        for (Path p : Files.newDirectoryStream(classes, "*.class")) {
            byte[] bytes = Files.readAllBytes(p);
            ClassNode node = new ClassNode();
            new ClassReader(bytes).accept(node, 0);
            graph.addClass(node.name, node, bytes);
        }
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        for (ClassNode node : graph.getClasses().values()) {
            for (MethodNode mn : node.methods) {
                if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
                    if ("<clinit>".equals(mn.name) && VmpTranslatorV3.hasStaticFinalWrite(node, mn)) continue;
                    String key = node.name + "#" + mn.name + "#" + mn.desc;
                    if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) {
                        String r = VmpTranslatorV3.shellIneligibilityReason(node.name, node.superName, mn);
                        if (r != null) continue;
                        planned.put(key, VmpTranslatorV3.translateShell(node.name, node.superName, mn, 0));
                    }
                }
            }
        }
        assertTrue("expected constructor/clinit shell plans", planned.size() >= 2);
        // The constructor shell must locate the direct super/this boundary,
        // not an inner allocation argument constructor.
        for (ClassNode node : graph.getClasses().values()) {
            for (MethodNode mn : node.methods) {
                if (!"<init>".equals(mn.name)) continue;
                int boundary = VmpTranslatorV3.findConstructorInitCall(mn, node.name, node.superName);
                assertTrue("constructor boundary missing for " + node.name,
                        boundary >= 0);
            }
        }
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x66);
                HardwareKeyRing.attachBuildSeed(seed);
                VmpMethodInjector injector = new VmpMethodInjector();
                Map<String, byte[]> transformed = new HashMap<>();
                for (ClassNode node : graph.getClasses().values()) {
                    injector.rewrite(node, planned);
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                        @Override protected ClassLoader getClassLoader() { return getClass().getClassLoader(); }
                    };
                    node.accept(cw);
                    transformed.put(node.name.replace('/', '.'), cw.toByteArray());
                }
                ClassLoader loader = new ClassLoader(V3ShellFixtureHolder.class.getClassLoader()) {
                    @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                        byte[] bytes = transformed.get(name);
                        if (bytes == null) return super.findClass(name);
                        return defineClass(name, bytes, 0, bytes.length);
                    }
                };
                Class<?> loaded = loader.loadClass("V3ShellFixture");
                java.lang.reflect.Method run = loaded.getDeclaredMethod("run", int.class);
                run.setAccessible(true);
                for (int x : new int[]{-5, 0, 1, 4, 17}) {
                    int expected = (x + 5) + (x * 2) + 11;
                    assertEquals("x=" + x, expected, ((Integer) run.invoke(null, x)).intValue());
                }
            }
        }
    }

    private static final class V3ShellFixtureHolder { }

    /**
     * NextGen20261220: the constructor boundary must be proven from the
     * uninitialized-this token, not from an owner string. In
     * {@code super(new Base(x))} the first INVOKESPECIAL <init> has owner
     * Base (== superName) but initializes a fresh NEW; only the second call
     * consumes local 0 and is the verifier boundary.
     */
    @Test public void v3ConstructorBoundarySkipsNestedAllocationWithMatchingOwner() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-v3-ctor-boundary-");
        Path src = tmp.resolve("V3CtorBoundaryFixture.java");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        String code = ""
                + "public class V3CtorBoundaryFixture {\n"
                + "  static class Base {\n"
                + "    int v;\n"
                + "    Base(int x) { v = x + 100; }\n"
                + "    Base(Base o) { v = o.v * 2; }\n"
                + "  }\n"
                + "  static class Child extends Base {\n"
                + "    int extra;\n"
                + "    Child() { super(new Base(3)); extra = 7; }\n"
                + "    Child(int x) { super(new Base(x)); extra = 9; }\n"
                + "    Child(long a, double b, int c) { super(new Base((int) a + (int) b + c)); extra = 5; }\n"
                + "    int sum() { return v + extra; }\n"
                + "  }\n"
                + "  public static int run(int x) { return new Child(x).sum(); }\n"
                + "  public static int runDefault() { return new Child().sum(); }\n"
                + "  public static int runWide(long a, double b, int c) { return new Child(a, b, c).sum(); }\n"
                + "}\n";
        Files.write(src, code.getBytes("UTF-8"));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-nowarn", "-d", classes.toString(), src.toString()));
        ClassGraph graph = new ClassGraph();
        for (Path p : Files.newDirectoryStream(classes, "*.class")) {
            byte[] bytes = Files.readAllBytes(p);
            ClassNode node = new ClassNode();
            new ClassReader(bytes).accept(node, 0);
            graph.addClass(node.name, node, bytes);
        }
        ClassNode child = graph.getClasses().get("V3CtorBoundaryFixture$Child");
        assertNotNull(child);
        int ctorCount = 0;
        for (MethodNode mn : child.methods) {
            if (!"<init>".equals(mn.name)) continue;
            ctorCount++;
            int boundary = VmpTranslatorV3.findConstructorInitCall(mn, child.name, child.superName);
            assertTrue("boundary missing for " + mn.desc, boundary >= 0);
            // the chosen boundary must be the outer Base(Base) call, i.e. the
            // last INVOKESPECIAL <init> in the straight-line prefix.
            int lastInit = -1;
            for (int i = 0; i < mn.instructions.size(); i++) {
                org.objectweb.asm.tree.AbstractInsnNode n = mn.instructions.get(i);
                if (n instanceof org.objectweb.asm.tree.MethodInsnNode
                        && n.getOpcode() == org.objectweb.asm.Opcodes.INVOKESPECIAL
                        && "<init>".equals(((org.objectweb.asm.tree.MethodInsnNode) n).name)) {
                    lastInit = i;
                }
            }
            assertEquals("boundary must be the outer this/super call for " + mn.desc,
                    lastInit, boundary);
        }
        assertEquals(3, ctorCount);

        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        for (MethodNode mn : child.methods) {
            if (!"<init>".equals(mn.name)) continue;
            String reason = VmpTranslatorV3.shellIneligibilityReason(
                    child.name, child.superName, mn);
            assertNull("unexpected shell rejection for " + mn.desc + ": " + reason, reason);
            planned.put(child.name + "#" + mn.name + "#" + mn.desc,
                    VmpTranslatorV3.translateShell(child.name, child.superName, mn, 0));
        }
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x42);
                HardwareKeyRing.attachBuildSeed(seed);
                VmpMethodInjector injector = new VmpMethodInjector();
                Map<String, byte[]> transformed = new HashMap<>();
                for (ClassNode node : graph.getClasses().values()) {
                    injector.rewrite(node, planned);
                    ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_FRAMES) {
                        @Override protected ClassLoader getClassLoader() { return getClass().getClassLoader(); }
                    };
                    node.accept(cw);
                    transformed.put(node.name.replace('/', '.'), cw.toByteArray());
                }
                ClassLoader loader = new ClassLoader(V3CtorBoundaryHolder.class.getClassLoader()) {
                    @Override protected Class<?> findClass(String name) throws ClassNotFoundException {
                        byte[] bytes = transformed.get(name);
                        if (bytes == null) return super.findClass(name);
                        return defineClass(name, bytes, 0, bytes.length);
                    }
                };
                Class<?> loaded = loader.loadClass("V3CtorBoundaryFixture");
                java.lang.reflect.Method run = loaded.getDeclaredMethod("run", int.class);
                java.lang.reflect.Method runDefault = loaded.getDeclaredMethod("runDefault");
                java.lang.reflect.Method runWide = loaded.getDeclaredMethod("runWide", long.class, double.class, int.class);
                run.setAccessible(true); runDefault.setAccessible(true); runWide.setAccessible(true);
                for (int x : new int[]{-3, 0, 5, 17}) {
                    assertEquals("x=" + x, (x + 100) * 2 + 9,
                            ((Integer) run.invoke(null, x)).intValue());
                }
                assertEquals(103 * 2 + 7, ((Integer) runDefault.invoke(null)).intValue());
                assertEquals((((int) 7L + (int) 1.5d + 4) + 100) * 2 + 5,
                        ((Integer) runWide.invoke(null, 7L, 1.5d, 4)).intValue());
            }
        }
    }

    private static final class V3CtorBoundaryHolder { }

}
