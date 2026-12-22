package com.kbox.core.jnic;

import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;

/**
 * NextGen20261220: ISA-4 typed ABI, strict selection and real native execution.
 */
public class JnicV4TypedAbiTest {

    private static MethodNode method(String name, String desc, int access,
                                     int maxLocals, int maxStack, AbstractInsnNode... body) {
        MethodNode mn = new MethodNode(access, name, desc, null, null);
        mn.maxLocals = maxLocals;
        mn.maxStack = maxStack;
        for (AbstractInsnNode i : body) mn.instructions.add(i);
        return mn;
    }

    private static void compileJava(Path src, Path classes) throws Exception {
        javax.tools.JavaCompiler javac = javax.tools.ToolProvider.getSystemJavaCompiler();
        assertNotNull("a JDK is required", javac);
        int rc = javac.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), src.toString());
        assertEquals(0, rc);
    }

    private static String runProcess(String... cmd) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[4096]; int n;
        while ((n = p.getInputStream().read(b)) > 0) buf.write(b, 0, n);
        int rc = p.waitFor();
        String out = new String(buf.toByteArray(), StandardCharsets.UTF_8).trim().replace("\r\n", "\n");
        assertEquals("process failed:\n" + out, 0, rc);
        return out;
    }

    @Test public void asciiStagingPreservesSiblingQuoteIncludeForNativeCompile() throws Exception {
        if (!System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("win")) return;
        Path nonAscii = Files.createTempDirectory("kbox-stage-zh-").resolve("工作目录");
        Files.createDirectories(nonAscii);
        Path main = nonAscii.resolve("main.c");
        Path sibling = nonAscii.resolve("helper.h");
        Path output = nonAscii.resolve("out");
        Files.createDirectories(output);
        Files.write(sibling, ("static int kbox_stage_helper_value(void) { return 42; }\n").getBytes(StandardCharsets.UTF_8));
        Files.write(main, ("#include \"jni.h\"\n#include \"helper.h\"\n"
                + "JNIEXPORT jint JNICALL Java_stage_Test_value(JNIEnv* e, jclass c) { return kbox_stage_helper_value(); }\n")
                .getBytes(StandardCharsets.UTF_8));
        NativeCompiler compiler = new NativeCompiler("gcc");
        NativeCompiler.Result r = compiler.compile(main, output, "stage_test");
        assertTrue("compile failed: " + r.log, r.success);
        assertNotNull(r.library);
    }

    @Test public void validatesTypedMetadataAndRejectsUnsafeFrames() {
        MethodNode valid = method("typed", "(ZJFD Ljava/lang/Object;)V".replace(" ", ""),
                Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, 7, 8,
                new VarInsnNode(Opcodes.ILOAD, 0),
                new InsnNode(Opcodes.POP),
                new InsnNode(Opcodes.RETURN));
        JniBytecodeInterp.InterpFn fn = JniBytecodeInterp.translate("pkg/Typed", valid, 1, 4);
        assertTrue(fn.cBody, fn.cBody.contains("KBOX_META isa=4"));
        assertTrue(fn.cBody, fn.cBody.contains("args=ZJFDL"));
        assertTrue(fn.cBody, fn.cBody.contains("_typed_args"));

        MethodNode bad = method("bad", "(I)V", Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC,
                900, 1, new InsnNode(Opcodes.RETURN));
        try {
            JniBytecodeInterp.translate("pkg/Bad", bad, 2, 4);
            fail("ISA-4 must reject frames over 256 slots");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("frame exceeds"));
        }
        MethodNode ctor = method("<init>", "()V", Opcodes.ACC_PUBLIC, 1, 1,
                new InsnNode(Opcodes.RETURN));
        try {
            JniBytecodeInterp.translate("pkg/Ctor", ctor, 3, 4);
            fail("JNIC must reject constructors");
        } catch (IllegalArgumentException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("constructor"));
        }
    }

    @Test public void compilesAndExecutesTypedV4StaticAndInstanceMethods() throws Exception {
        Path work = Files.createTempDirectory("kbox-jnic-v4-");
        Path srcDir = work.resolve("src");
        Path classes = work.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        String srcText = ""
                + "public class V4Typed {\n"
                + "  public static long mix(byte b, short s, char c, int i, long j, float f, double d) {\n"
                + "    return (long)b + s + c + i + j + (long)f + (long)d;\n"
                + "  }\n"
                + "  public String echo(String s) { return s; }\n"
                + "  public long add(long a, double b) { return a + (long)b; }\n"
                + "  public static int boom(int x) {\n"
                + "    if (x == 0) throw new IllegalArgumentException(\"bad\");\n"
                + "    return 100 / x;\n"
                + "  }\n"
                + "  public static long category2AfterWide(long a, double b, int c) {\n"
                + "    return a + c;\n"
                + "  }\n"
                + "}\n";
        Path java = srcDir.resolve("V4Typed.java");
        Files.write(java, srcText.getBytes(StandardCharsets.UTF_8));
        compileJava(java, classes);

        ClassNode original = new ClassNode();
        new ClassReader(Files.readAllBytes(classes.resolve("V4Typed.class"))).accept(original, 0);
        Map<String, MethodNode> methods = new LinkedHashMap<>();
        for (MethodNode m : original.methods) methods.put(m.name, m);

        String[] selected = {"mix", "echo", "add", "boom", "category2AfterWide"};
        List<JniBytecodeInterp.InterpFn> fns = new ArrayList<>();
        int index = 0;
        for (String name : selected) {
            fns.add(JniBytecodeInterp.translate(original.name, methods.get(name), index++, 4));
        }

        // Rewrite only the target methods to ACC_NATIVE. The generated JNI-named
        // exports are found by the JVM's standard dynamic lookup after System.load.
        for (String name : selected) {
            MethodNode m = methods.get(name);
            m.access |= Opcodes.ACC_NATIVE;
            m.instructions.clear();
            m.tryCatchBlocks.clear();
            m.localVariables = null;
        }
        ClassWriter cw = new ClassWriter(0);
        original.accept(cw);
        byte[] nativeClass = cw.toByteArray();

        Map<String, Map<String, Integer>> counts = new HashMap<>();
        Map<String, Integer> nameCounts = new HashMap<>();
        for (MethodNode m : original.methods) nameCounts.merge(m.name, 1, Integer::sum);
        counts.put(original.name, nameCounts);

        Path cDir = work.resolve("c");
        Files.createDirectories(cDir);
        Path interp = NativeCompiler.writeInterpreterSource(cDir, 4);
        String source = NativeCompiler.assembleInterpSource(fns, counts, 0L, 4);
        Path stub = cDir.resolve("stubs.c");
        Files.write(stub, source.getBytes(StandardCharsets.UTF_8));
        NativeCompiler compiler = new NativeCompiler("gcc");
        NativeCompiler.Result cres = compiler.compileSharded(Arrays.asList(stub, interp), cDir, "v4test");
        assertTrue("native compile failed:\n" + cres.log, cres.success);

        String bridgeText = ""
                + "public final class Bridge {\n"
                + "  public static void main(String[] a) throws Throwable {\n"
                + "    System.load(\"" + cres.library.toAbsolutePath().toString().replace("\\", "\\\\") + "\");\n"
                + "    Class<?> c = Class.forName(\"V4Typed\");\n"
                + "    java.lang.reflect.Method mix = c.getDeclaredMethod(\"mix\", byte.class, short.class, char.class, int.class, long.class, float.class, double.class);\n"
                + "    System.out.println(\"mix=\" + mix.invoke(null, (byte)1, (short)2, (char)3, 4, 5L, 6.5f, 7.25d));\n"
                + "    Object obj = c.getDeclaredConstructor().newInstance();\n"
                + "    java.lang.reflect.Method echo = c.getDeclaredMethod(\"echo\", String.class);\n"
                + "    System.out.println(\"echo=\" + echo.invoke(obj, \"hello\"));\n"
                + "    System.out.println(\"null=\" + echo.invoke(obj, new Object[]{null}));\n"
                + "    java.lang.reflect.Method add = c.getDeclaredMethod(\"add\", long.class, double.class);\n"
                + "    System.out.println(\"add=\" + add.invoke(obj, 40L, 2.9d));\n"
                + "    java.lang.reflect.Method boom = c.getDeclaredMethod(\"boom\", int.class);\n"
                + "    System.out.println(\"boom=\" + boom.invoke(null, 4));\n"
                + "    try { boom.invoke(null, 0); System.out.println(\"exception=missing\"); }\n"
                + "    catch (java.lang.reflect.InvocationTargetException e) { System.out.println(\"exception=\" + e.getCause().getClass().getSimpleName() + \":\" + e.getCause().getMessage()); }\n"
                + "    java.lang.reflect.Method cat = c.getDeclaredMethod(\"category2AfterWide\", long.class, double.class, int.class);\n"
                + "    System.out.println(\"category2=\" + cat.invoke(null, 38L, 1.0d, 4));\n"
                + "  }\n"
                + "}\n";
        Path bridgeSrc = work.resolve("Bridge.java");
        Files.write(bridgeSrc, bridgeText.getBytes(StandardCharsets.UTF_8));
        Path bridgeDir = work.resolve("bridge-classes");
        Files.createDirectories(bridgeDir);
        compileJava(bridgeSrc, bridgeDir);

        Path jar = work.resolve("v4.jar");
        try (java.util.jar.JarOutputStream jos = new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
            jos.putNextEntry(new java.util.jar.JarEntry("V4Typed.class"));
            jos.write(nativeClass);
            jos.closeEntry();
        }
        String javaExe = Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString();
        String out = runProcess(javaExe, "-cp", bridgeDir + File.pathSeparator + jar, "Bridge");
        String expected = ""
                + "mix=28\n"
                + "echo=hello\n"
                + "null=null\n"
                + "add=42\n"
                + "boom=25\n"
                + "exception=IllegalArgumentException:bad\n"
                + "category2=42";
        assertEquals(expected, out);
    }
}