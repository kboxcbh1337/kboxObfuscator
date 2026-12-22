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
                        String r = VmpTranslatorV3.shellIneligibilityReason(node.name, mn);
                        if (r != null) continue;
                        planned.put(key, VmpTranslatorV3.translateShell(node.name, mn, 0));
                    }
                }
            }
        }
        assertTrue("expected constructor/clinit shell plans", planned.size() >= 2);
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

}
