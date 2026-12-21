package com.kbox.core.integration;

import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.Assert.*;

/**
 * NextGen1219 end-to-end integration test: compile a real application, protect
 * it through the production pipeline, then load the protected jar in an
 * isolated class loader and invoke the virtualized methods. This is the layer
 * between "unit test passes" and "shipping jar runs".
 */
public class VmpPipelineIntegrationTest {

    /** Deterministic per-build seed; also the seed embedded in the output jar. */
    private static final byte[] BUILD_SEED = new byte[32];
    static {
        for (int i = 0; i < BUILD_SEED.length; i++) BUILD_SEED[i] = (byte) (0x40 + i);
    }

    private static final String SRC = ""
            + "public final class E2e {\n"
            + "  static int dense(int k) {\n"
            + "    switch (k) { case 0: return 10; case 1: return 11; case 2: return 12; default: return -1; }\n"
            + "  }\n"
            + "  static int grid(int r, int c) {\n"
            + "    int[][] g = new int[r][c];\n"
            + "    int s = 0;\n"
            + "    for (int i = 0; i < r; i++) for (int j = 0; j < c; j++) { g[i][j] = i + j; s += g[i][j]; }\n"
            + "    return s;\n"
            + "  }\n"
            + "  public static void main(String[] a) { System.out.println(payload()); }\n"
            + "  static String payload() { return \"dense=\" + dense(0) + \",\" + dense(9) + \";grid=\" + grid(3, 4); }\n"
            + "}\n";

    @Test public void protectedJarRunsAndMatchesOriginalBehavior() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-e2e-");
        Path srcDir = tmp.resolve("src");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        Path javaFile = srcDir.resolve("E2e.java");
        Files.write(javaFile, SRC.getBytes(StandardCharsets.UTF_8));

        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull("running on a JDK, not a JRE", javac);
        int rc = javac.run(null, null, null,
                "--release", "8", "-nowarn",
                "-d", classes.toString(), javaFile.toString());
        assertEquals(0, rc);

        Path inJar = tmp.resolve("e2e.jar");
        writeJar(inJar, classes, "E2e");

        Path outJar = tmp.resolve("e2e-protected.jar");
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(true);
        cfg.setControlFlowStrength(1);
        cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true);
        cfg.setVmpInterleave(0);
        cfg.setBrainfuckShield(false);
        cfg.setEnableJnic(false);
        cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false);
        cfg.setShrink(false);
        cfg.setOptimize(false);
        cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false);
        cfg.setIntegrityCheck(false);
        cfg.setSilentShield(false);
        cfg.setMainClass("E2e");
        cfg.getVmpMethods().add("E2e#dense#(I)I");
        cfg.getVmpMethods().add("E2e#grid#(II)I");

        Path work = tmp.resolve("work");
        // The CLI installs a 32-byte build seed before running the pipeline; the
        // packager embeds it as META-INF/kbox/seed.bin and the runtime VMP key
        // unwrap depends on it. Pin a deterministic seed here so the test is
        // reproducible and exercises the same wiring as a real build.
        new ProtectionPipeline(inJar, outJar, cfg, work).run();
        assertTrue("protected jar exists", Files.exists(outJar));

        // The pipeline draws its own per-build seed; the packager embeds exactly
        // that seed so a real launch can re-derive the VMP method keys. Read it
        // back from the artifact (it is public container data, not a secret).
        byte[] packagedSeed = readEntry(outJar, "META-INF/kbox/seed.bin");
        assertEquals("protected jar must carry a 32-byte build seed", 32, packagedSeed.length);

        String original = invokePayload(inJar);
        String protectedOut = invokePayload(outJar);
        assertEquals(original, protectedOut);
        assertEquals("dense=10,-1;grid=30", protectedOut);

        Path report = work.resolve("protection-report.txt");
        assertTrue("protection report written", Files.exists(report));
        String text = new String(Files.readAllBytes(report), StandardCharsets.UTF_8);
        assertTrue(text.contains("vmp"));
        assertTrue(text.contains("controlFlow"));

        Path vmpCoverage = work.resolve("vmp-coverage.txt");
        assertTrue(Files.exists(vmpCoverage));
        String cov = new String(Files.readAllBytes(vmpCoverage), StandardCharsets.UTF_8);
        assertTrue(cov, cov.contains("coverage           : 2/2 (100%)"));
    }


    @Test public void v2ProtectedJarRunsDifferentialMatrixAndShipsRuntimeClasses() throws Exception {
        String src = ""
                + "public final class V2E2e {\n"
                + "  static int fields;\n"
                + "  static int staticHelper(int x) { return x * 3 + 1; }\n"
                + "  int instanceHelper(int x) { return x + fields; }\n"
                + "  static int add(int a, int b) { return a + b; }\n"
                + "  static long calcLong(long a, long b) { return (a * b) - (a >> 2); }\n"
                + "  static double calcDouble(double a, double b) { return (a + b) * 0.5d; }\n"
                + "  static float calcFloat(float a, int n) { float s = 0; for (int i = 0; i < n; i++) s += a; return s; }\n"
                + "  static int branch(int x) { if (x < 0) return -x; else if (x == 0) return 100; else return x * 2; }\n"
                + "  static int dense(int k) { switch (k) { case 0: return 10; case 1: return 11; case 2: return 12; default: return -1; } }\n"
                + "  static int sparse(int k) { switch (k) { case -1000: return 3; case 7: return 9; case 90000: return 4; default: return 2; } }\n"
                + "  static int array1(int n) { int[] a = new int[n]; for (int i = 0; i < n; i++) a[i] = i * i - i; int s = 0; for (int i = 0; i < n; i++) s += a[i]; return s; }\n"
                + "  static int array2(int r, int c) { int[][] g = new int[r][c]; int s = 0; for (int i = 0; i < r; i++) for (int j = 0; j < c; j++) { g[i][j] = i + j; s += g[i][j]; } return s; }\n"
                + "  static int arrayClone(int n) { int[] a = new int[n]; for (int i = 0; i < n; i++) a[i] = i + 1; int[] b = a.clone(); b[0] = 99; return a[0] * 10 + b[0] + b.length; }\n"
                + "  static int recursion(int n) { return n <= 1 ? 1 : n * recursion(n - 1); }\n"
                + "  static int callStatics(int x) { return staticHelper(x) + add(x, 2); }\n"
                + "  static int readField(V2E2e self, int x) { return self.instanceHelper(x) + fields; }\n"
                + "  static int checkCast(Object o) { String s = (String) o; return s.length() + (o instanceof CharSequence ? 1 : 0); }\n"
                + "  static int largeInt() { return 0x12345678 ^ -987654321 ^ Integer.MIN_VALUE; }\n"
                + "  static int loop(int n) { int s = 0; for (int i = 0; i < n; i++) { if ((i & 1) == 0) s += i; else s -= i; } return s; }\n"
                + "  static int finallyException(int x) { int y = x; try { try { y = 100 / x; } finally { y += 7; } } catch (ArithmeticException e) { return y * 10; } return y; }\n"
                + "  static int unsupportedNew(Object o) { return o.hashCode() + new AddOp().apply(1); }\n"
                + "  interface Op { int apply(int x); }\n"
                + "  static final class AddOp implements Op { public int apply(int x) { return x + 7; } }\n"
                + "  public static void main(String[] a) { System.out.println(payload()); }\n"
                + "  static String payload() {\n"
                + "    StringBuilder b = new StringBuilder();\n"
                + "    b.append(calcLong(7L, 9L)).append('|').append(calcDouble(2.5d, 3.5d)).append('|').append(calcFloat(1.25f, 5));\n"
                + "    b.append('|').append(branch(-3)).append('|').append(dense(2)).append('|').append(sparse(90000));\n"
                + "    b.append('|').append(array1(5)).append('|').append(array2(3,4)).append('|').append(arrayClone(4));\n"
                + "    b.append('|').append(recursion(6)).append('|').append(callStatics(10));\n"
                + "    fields = 5; b.append('|').append(readField(new V2E2e(), 4));\n"
                + "    b.append('|').append(checkCast(\"abcd\")).append('|').append(largeInt()).append('|').append(loop(9));\n"
                + "    b.append('|').append(unsupportedNew(\"x\"));\n"
                + "    return b.toString();\n"
                + "  }\n"
                + "}\n";

        Path tmp = Files.createTempDirectory("kbox-v2-e2e-");
        Path srcDir = tmp.resolve("src");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        Path javaFile = srcDir.resolve("V2E2e.java");
        Files.write(javaFile, src.getBytes(StandardCharsets.UTF_8));
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull(javac);
        assertEquals(0, javac.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), javaFile.toString()));
        Path inJar = tmp.resolve("v2.jar");
        writeJar(inJar, classes, "V2E2e");

        String[] methods = {"add#(II)I", "calcLong#(JJ)J", "calcDouble#(DD)D", "calcFloat#(FI)F",
                "branch#(I)I", "dense#(I)I", "sparse#(I)I", "array1#(I)I", "array2#(II)I",
                "arrayClone#(I)I", "recursion#(I)I", "callStatics#(I)I", "readField#(LV2E2e;I)I",
                "checkCast#(Ljava/lang/Object;)I", "largeInt#()I", "loop#(I)I",
                "unsupportedNew#(Ljava/lang/Object;)I"};
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false);
        cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true);
        cfg.setVmpIsa(2);
        cfg.setVmpInterleave(0);
        cfg.setBrainfuckShield(false);
        cfg.setEnableJnic(false);
        cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false);
        cfg.setShrink(false);
        cfg.setOptimize(false);
        cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false);
        cfg.setIntegrityCheck(false);
        cfg.setSilentShield(false);
        cfg.setMainClass("V2E2e");
        for (String m : methods) cfg.getVmpMethods().add("V2E2e#" + m);

        Path outJar = tmp.resolve("v2-protected.jar");
        Path work = tmp.resolve("work");
        new ProtectionPipeline(inJar, outJar, cfg, work).run();
        assertTrue(Files.exists(outJar));

        String original = invokeMainPayload(inJar, "V2E2e");
        String protectedOut = invokeMainPayload(outJar, "V2E2e");
        assertEquals(original, protectedOut);

        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(outJar.toFile())) {
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmpInterpreterV2.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmpInterpreterV2$V2Method.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/ChaCha20Poly1305.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/ChaCha20Poly1305$PolyState.class"));
        }
        String cov = new String(Files.readAllBytes(work.resolve("vmp-coverage.txt")), StandardCharsets.UTF_8);
        assertTrue(cov, cov.contains("ISA v2"));
        assertTrue(cov, cov.contains("ISA v2 injected    : 16"));
        assertTrue(cov, cov.contains("unsupported        : 1"));
        assertTrue(cov, cov.contains("V2E2e#unsupportedNew#(Ljava/lang/Object;)I"));
        assertTrue(cov, cov.contains("coverage           : 16/17"));
    }
    @Test public void v3ProtectedJarRunsDifferentialMatrixAndShipsRuntimeClasses() throws Exception {
        String src = ""
                + "public final class V3E2e {\n"
                + "  static int fields;\n"
                + "  static int staticHelper(int x) { return x * 3 + 1; }\n"
                + "  int instanceHelper(int x) { return x + fields; }\n"
                + "  static int add(int a, int b) { return a + b; }\n"
                + "  static long calcLong(long a, long b) { return (a * b) - (a >> 2); }\n"
                + "  static double calcDouble(double a, double b) { return (a + b) * 0.5d; }\n"
                + "  static float calcFloat(float a, int n) { float s = 0; for (int i = 0; i < n; i++) s += a; return s; }\n"
                + "  static int branch(int x) { if (x < 0) return -x; else if (x == 0) return 100; else return x * 2; }\n"
                + "  static int dense(int k) { switch (k) { case 0: return 10; case 1: return 11; case 2: return 12; default: return -1; } }\n"
                + "  static int sparse(int k) { switch (k) { case -1000: return 3; case 7: return 9; case 90000: return 4; default: return 2; } }\n"
                + "  static int array1(int[] a) { int s = 0; for (int i = 0; i < a.length; i++) { a[i] = i * i - i; s += a[i]; } return s; }\n"
                + "  static int array2(int[][] g) { int s = 0; for (int i = 0; i < g.length; i++) for (int j = 0; j < g[i].length; j++) { g[i][j] = i + j; s += g[i][j]; } return s; }\n"
                + "  static int arrayClone(int[] a) { int[] b = a.clone(); b[0] = 99; return a[0] * 10 + b[0] + b.length; }\n"
                + "  static int recursion(int n) { return n <= 1 ? 1 : n * recursion(n - 1); }\n"
                + "  static int callStatics(int x) { return staticHelper(x) + add(x, 2); }\n"
                + "  static int readField(V3E2e self, int x) { return self.instanceHelper(x) + fields; }\n"
                + "  static int checkCast(Object o) { String s = (String) o; return s.length() + (o instanceof CharSequence ? 1 : 0); }\n"
                + "  static int largeInt() { return 0x12345678 ^ -987654321 ^ Integer.MIN_VALUE; }\n"
                + "  static int loop(int n) { int s = 0; for (int i = 0; i < n; i++) { if ((i & 1) == 0) s += i; else s -= i; } return s; }\n"
                + "  static int tryCatch(int x) { try { return 100 / x; } catch (ArithmeticException e) { return -7; } }\n"
                + "  static int nestedTry(int x) { try { try { if (x < 0) throw (IllegalStateException) null; return x + 1; } finally { x += 2; } } catch (NullPointerException e) { return x - 9; } }\n"
                + "  static int throwAndCatch(int x, RuntimeException marker) { try { if (x < 0) throw marker; return x + 4; } catch (NullPointerException e) { return x - 20; } }\n"
                + "  static int finallyNormal(int x) { int y = x; try { y += 1; } finally { y *= 2; } return y; }\n"
                + "  static int finallyException(int x) { int y = x; try { try { y = 100 / x; } finally { y += 7; } } catch (ArithmeticException e) { return y * 10; } return y; }\n"
                + "  static int catchOrdering(int x) { try { return 100 / x; } catch (ArithmeticException e) { return x == 0 ? 11 : 12; } }\n"
                + "  static int unsupportedNew(Object o) { return o.hashCode() + new AddOp().apply(1); }\n"
                + "  interface Op { int apply(int x); }\n"
                + "  static final class AddOp implements Op { public int apply(int x) { return x + 7; } }\n"
                + "  public static void main(String[] a) { System.out.println(payload()); }\n"
                + "  static String payload() {\n"
                + "    StringBuilder b = new StringBuilder();\n"
                + "    b.append(calcLong(7L, 9L)).append('|').append(calcDouble(2.5d, 3.5d)).append('|').append(calcFloat(1.25f, 5));\n"
                + "    b.append('|').append(branch(-3)).append('|').append(dense(2)).append('|').append(sparse(90000));\n"
                + "    b.append('|').append(array1(new int[5])).append('|').append(array2(new int[3][4])).append('|').append(arrayClone(new int[] {1,2,3,4}));\n"
                + "    b.append('|').append(recursion(6)).append('|').append(callStatics(10));\n"
                + "    fields = 5; b.append('|').append(readField(new V3E2e(), 4));\n"
                + "    b.append('|').append(checkCast(\"abcd\")).append('|').append(largeInt()).append('|').append(loop(9));\n"
                + "    b.append('|').append(tryCatch(0)).append('|').append(tryCatch(4)).append('|').append(nestedTry(5));\n"
                + "    b.append('|').append(throwAndCatch(7, null)).append('|').append(throwAndCatch(-2, null));\n"
                + "    b.append('|').append(finallyNormal(5)).append('|').append(finallyException(2)).append('|').append(finallyException(0)).append('|').append(catchOrdering(0));\n"
                + "    b.append('|').append(unsupportedNew(\"x\"));\n"
                + "    return b.toString();\n"
                + "  }\n"
                + "}\n";

        Path tmp = Files.createTempDirectory("kbox-v3-e2e-");
        Path srcDir = tmp.resolve("src");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        Path javaFile = srcDir.resolve("V3E2e.java");
        Files.write(javaFile, src.getBytes(StandardCharsets.UTF_8));
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull(javac);
        assertEquals(0, javac.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), javaFile.toString()));
        Path inJar = tmp.resolve("v3.jar");
        writeJar(inJar, classes, "V3E2e");

        String[] methods = {"add#(II)I", "calcLong#(JJ)J", "calcDouble#(DD)D", "calcFloat#(FI)F",
                "branch#(I)I", "dense#(I)I", "sparse#(I)I", "array1#([I)I", "array2#([[I)I",
                "arrayClone#([I)I", "recursion#(I)I", "callStatics#(I)I", "readField#(LV3E2e;I)I",
                "checkCast#(Ljava/lang/Object;)I", "largeInt#()I", "loop#(I)I",
                "tryCatch#(I)I", "nestedTry#(I)I", "throwAndCatch#(ILjava/lang/RuntimeException;)I", "finallyNormal#(I)I",
                "finallyException#(I)I", "catchOrdering#(I)I", "unsupportedNew#(Ljava/lang/Object;)I"};
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false);
        cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true);
        cfg.setVmpIsa(3);
        cfg.setVmpInterleave(0);
        cfg.setBrainfuckShield(false);
        cfg.setEnableJnic(false);
        cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false);
        cfg.setShrink(false);
        cfg.setOptimize(false);
        cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false);
        cfg.setIntegrityCheck(false);
        cfg.setSilentShield(false);
        cfg.setMainClass("V3E2e");
        for (String m : methods) cfg.getVmpMethods().add("V3E2e#" + m);

        Path outJar = tmp.resolve("v3-protected.jar");
        Path work = tmp.resolve("work");
        new ProtectionPipeline(inJar, outJar, cfg, work).run();
        assertTrue(Files.exists(outJar));

        String original = invokeMainPayload(inJar, "V3E2e");
        String protectedOut = invokeMainPayload(outJar, "V3E2e");
        assertEquals(original, protectedOut);

        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(outJar.toFile())) {
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmpInterpreterV3.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmpInterpreterV3$V3Method.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/ChaCha20Poly1305.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/ChaCha20Poly1305$PolyState.class"));
        }
        String cov = new String(Files.readAllBytes(work.resolve("vmp-coverage.txt")), StandardCharsets.UTF_8);
        assertTrue(cov, cov.contains("ISA v3 injected    : 22"));
        assertTrue(cov, cov.contains("unsupported        : 1"));
        assertTrue(cov, cov.contains("V3E2e#unsupportedNew#(Ljava/lang/Object;)I"));
        assertTrue("precise V3 skip reason must include opcode and index; got:\n" + cov,
                cov.contains("NEW (187) at instruction index 3"));
        assertFalse(cov, cov.contains("instruction outside V3 ISA support matrix"));
        assertTrue(cov, cov.contains("coverage           : 22/23 (95%)"));
    }

    private static byte[] readEntry(Path jar, String name) throws Exception {
        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(jar.toFile())) {
            java.util.jar.JarEntry e = jf.getJarEntry(name);
            assertNotNull("missing jar entry " + name, e);
            try (java.io.InputStream in = jf.getInputStream(e)) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                return out.toByteArray();
            }
        }
    }
    private static String invokePayload(Path jar) throws Exception {
        byte[] seed;
        try {
            seed = readEntry(jar, "META-INF/kbox/seed.bin");
        } catch (AssertionError noSeed) {
            seed = null;   // unprotected baseline jar carries no seed
        }
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, VmpPipelineIntegrationTest.class.getClassLoader())) {
            if (seed != null) {
                // A real launch (java -jar) reads this per-build seed from the
                // protected jar itself. Runtime classes resolve through the
                // parent loader here, so install the artifact's own seed.
                Class<?> keyRing = Class.forName("com.kbox.runtime.HardwareKeyRing", true, loader);
                java.lang.reflect.Method attach = keyRing.getDeclaredMethod("attachBuildSeed", byte[].class);
                attach.setAccessible(true);
                attach.invoke(null, (Object) seed);
            }
            Class<?> c = Class.forName("E2e", true, loader);
            java.lang.reflect.Method m = c.getDeclaredMethod("payload");
            m.setAccessible(true);
            return (String) m.invoke(null);
        }
    }


    private static String invokeMainPayload(Path jar, String className) throws Exception {
        byte[] seed;
        try { seed = readEntry(jar, "META-INF/kbox/seed.bin"); } catch (AssertionError noSeed) { seed = null; }
        try (URLClassLoader loader = new URLClassLoader(
                new URL[]{jar.toUri().toURL()}, VmpPipelineIntegrationTest.class.getClassLoader())) {
            if (seed != null) {
                Class<?> keyRing = Class.forName("com.kbox.runtime.HardwareKeyRing", true, loader);
                java.lang.reflect.Method attach = keyRing.getDeclaredMethod("attachBuildSeed", byte[].class);
                attach.setAccessible(true);
                attach.invoke(null, (Object) seed);
            }
            Class<?> c = Class.forName(className, true, loader);
            java.lang.reflect.Method m = c.getDeclaredMethod("payload");
            m.setAccessible(true);
            return (String) m.invoke(null);
        }
    }

    private static void writeJar(Path jar, Path classes, String mainClass) throws Exception {
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().put(Attributes.Name.MAIN_CLASS, mainClass);
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar), mf)) {
            Files.walk(classes).filter(Files::isRegularFile).forEach(p -> {
                String name = classes.relativize(p).toString().replace(File.separatorChar, '/');
                try {
                    out.putNextEntry(new JarEntry(name));
                    out.write(Files.readAllBytes(p));
                    out.closeEntry();
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
            });
        }
    }
}

