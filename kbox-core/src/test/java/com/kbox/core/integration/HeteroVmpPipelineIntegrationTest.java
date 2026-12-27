package com.kbox.core.integration;

import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;

import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import java.io.File;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** End-to-end Java VMP heterogeneous architecture test. */
public class HeteroVmpPipelineIntegrationTest {

    private static final String SRC = ""
            + "public final class HeteroE2e {\n"
            + "  static int calc(int a, int b) { return a * 7 + b * 3 - 5; }\n"
            + "  static int branch(int x) { if (x < 0) return -x + 1; if (x == 0) return 9; return x * 2 - 3; }\n"
            + "  static int loop(int n) { int s = 0; for (int i = 0; i < n; i++) s += i * 3 - 1; return s; }\n"
            + "  static int bitmix(int x) { return ((x << 3) ^ (x >>> 2)) + (x & 15); }\n"
            + "  static int arr(int n) { int[] a = new int[n]; int s = 0; for (int i = 0; i < n; i++) { a[i] = i * i + 1; s += a[i]; } return s; }\n"
            + "  static int chain(int x) { if (x == 1) return 11; if (x == 2) return 22; if (x == 3) return 33; return x - 7; }\n"
            + "  static int folds(int a, int b) { int x = a ^ b; int y = (a + b) * 3; return x + (y >> 1); }\n"
            + "  static int chainA(int x) { return chainB(x + 1); }\n"
            + "  static int chainB(int x) { return chainC(x * 2); }\n"
            + "  static int chainC(int x) { return chainD(x + 3); }\n"
            + "  static int chainD(int x) { return chainE(x - 1); }\n"
            + "  static int chainE(int x) { return chainF(x ^ 7); }\n"
            + "  static int chainF(int x) { return chainG(x + 4); }\n"
            + "  static int chainG(int x) { return x * 3; }\n"
            + "  static String payload() {\n"
            + "    StringBuilder b = new StringBuilder();\n"
            + "    b.append(calc(5, 4)).append('|').append(branch(-3)).append('|').append(loop(9)).append('|');\n"
            + "    b.append(bitmix(13)).append('|').append(arr(6)).append('|').append(chain(2)).append('|').append(folds(11, 7));\n"
            + "    b.append('|').append(chainA(9));\n"
            + "    return b.toString();\n"
            + "  }\n"
            + "  public static void main(String[] a) { System.out.println(payload()); }\n"
            + "}\n";

    @Test
    public void heteroProtectedJarRunsAndReportsArchitectures() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-hetero-e2e-");
        Path srcDir = tmp.resolve("src");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        Path javaFile = srcDir.resolve("HeteroE2e.java");
        Files.write(javaFile, SRC.getBytes(StandardCharsets.UTF_8));

        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertNotNull("running on JDK", javac);
        assertEquals(0, javac.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), javaFile.toString()));

        Path inJar = tmp.resolve("hetero.jar");
        writeJar(inJar, classes, "HeteroE2e");

        String[] methods = {
                "calc#(II)I", "branch#(I)I", "loop#(I)I", "bitmix#(I)I",
                "arr#(I)I", "chain#(I)I", "folds#(II)I",
                "chainA#(I)I", "chainB#(I)I", "chainC#(I)I", "chainD#(I)I",
                "chainE#(I)I", "chainF#(I)I", "chainG#(I)I"
        };
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false);
        cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true);
        cfg.setVmpHetero(true);
        cfg.setVmpArchitectures("all");
        cfg.setVmpCamouflage(2);
        cfg.setVmpStateCoupling(2);
        cfg.setVmpDynamicMutation(true);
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
        cfg.setMainClass("HeteroE2e");
        for (String m : methods) cfg.getVmpMethods().add("HeteroE2e#" + m);

        Path outJar = tmp.resolve("hetero-protected.jar");
        Path work = tmp.resolve("work");
        new ProtectionPipeline(inJar, outJar, cfg, work).run();
        assertTrue(Files.exists(outJar));

        String original = invokePayload(inJar, "HeteroE2e", 1);
        for (int i = 0; i < 5; i++) {
            assertEquals("protected call " + i, original,
                    invokePayload(outJar, "HeteroE2e", 1));
        }

        try (JarFile jf = new JarFile(outJar.toFile())) {
            assertNotNull(jf.getJarEntry("com/kbox/runtime/HeteroVmpRuntime.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/HeteroVmpRuntime$HeteroMethod.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/HeteroVmpRuntime$EngineBundle.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmLinkRegistry.class"));
            assertNotNull(jf.getJarEntry("com/kbox/runtime/VmLinkBridge.class"));
            for (char c = 'A'; c <= 'G'; c++) {
                assertNotNull("standalone engine " + c,
                        jf.getJarEntry("com/kbox/runtime/VmEngine" + c + ".class"));
                assertNotNull("engine handler class " + c,
                        jf.getJarEntry("com/kbox/runtime/VmEngine" + c + "$" + c + "Regs.class"));
            }
            assertNull("legacy V1 interpreter leaked into KH2 product",
                    jf.getJarEntry("com/kbox/runtime/VmpInterpreter.class"));
            assertNull("legacy V2 interpreter leaked into KH2 product",
                    jf.getJarEntry("com/kbox/runtime/VmpInterpreterV2.class"));
            assertNull("legacy V3 interpreter leaked into KH2 product",
                    jf.getJarEntry("com/kbox/runtime/VmpInterpreterV3.class"));
        }

        Path report = work.resolve("vmp-hetero-report.txt");
        assertTrue("hetero report exists", Files.exists(report));
        String text = new String(Files.readAllBytes(report), StandardCharsets.UTF_8);
        assertTrue(text, text.contains("INJECTED "));
        assertTrue(text, text.contains("summary: injected=14/14"));
        assertTrue(text, text.contains("engine=KH2/independent handlers=7 integrity=aead+crc"));
        Set<Character> arches = new HashSet<Character>();
        for (String line : text.split("\\n")) {
            int p = line.indexOf(" arch=");
            if (p >= 0 && p + 6 < line.length()) arches.add(Character.valueOf(line.charAt(p + 6)));
        }
        assertTrue("expected multiple heterogeneous architectures, got " + arches,
                arches.size() >= 2);
    }

    @Test
    public void brainfuckShieldPlusHeteroFailsExplicitly() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-hetero-bf-");
        Path srcDir = tmp.resolve("src");
        Path classes = tmp.resolve("classes");
        Files.createDirectories(srcDir);
        Files.createDirectories(classes);
        Path javaFile = srcDir.resolve("HeteroE2e.java");
        Files.write(javaFile, SRC.getBytes(StandardCharsets.UTF_8));
        JavaCompiler javac = ToolProvider.getSystemJavaCompiler();
        assertEquals(0, javac.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), javaFile.toString()));
        Path inJar = tmp.resolve("hetero.jar");
        writeJar(inJar, classes, "HeteroE2e");

        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false);
        cfg.setEnableVmp(true);
        cfg.setVmpHetero(true);
        cfg.setVmpArchitectures("all");
        cfg.setBrainfuckShield(true);
        cfg.setBrainfuckShieldLevel(1);
        cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false);
        cfg.setShrink(false);
        cfg.setOptimize(false);
        cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false);
        cfg.setIntegrityCheck(false);
        cfg.setSilentShield(false);
        cfg.setMainClass("HeteroE2e");
        cfg.getVmpMethods().add("HeteroE2e#calc#(II)I");
        try {
            new ProtectionPipeline(inJar, tmp.resolve("out.jar"), cfg, tmp.resolve("work")).run();
            org.junit.Assert.fail("BrainfuckShield + hetero VMP must be rejected");
        } catch (com.kbox.core.KBoxException expected) {
            assertTrue(expected.getMessage(), expected.getMessage().contains("BrainfuckShield"));
        }
    }

    private static String invokePayload(Path jar, String className, int calls) throws Exception {
        byte[] seed = readEntry(jar, "META-INF/kbox/seed.bin");
        try (URLClassLoader loader = new URLClassLoader(new URL[] { jar.toUri().toURL() },
                HeteroVmpPipelineIntegrationTest.class.getClassLoader())) {
            if (seed != null) {
                Class<?> keyRing = Class.forName("com.kbox.runtime.HardwareKeyRing", true, loader);
                Method attach = keyRing.getDeclaredMethod("attachBuildSeed", byte[].class);
                attach.setAccessible(true);
                attach.invoke(null, (Object) seed);
            }
            Class<?> c = Class.forName(className, true, loader);
            Method payload = c.getDeclaredMethod("payload");
            payload.setAccessible(true);
            String value = null;
            for (int i = 0; i < calls; i++) value = (String) payload.invoke(null);
            return value;
        }
    }

    private static byte[] readEntry(Path jar, String name) throws Exception {
        try (JarFile jf = new JarFile(jar.toFile())) {
            JarEntry e = jf.getJarEntry(name);
            if (e == null) return null;
            try (java.io.InputStream in = jf.getInputStream(e)) {
                java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
                return out.toByteArray();
            }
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
