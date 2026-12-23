package com.kbox.core.integration;

import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.Assert.*;

/** NextGen20261220 production-pipeline pump differential test. */
public class PumpPipelineIntegrationTest {
    private static void writeJar(Path jar, Path classes, String main) throws Exception {
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        mf.getMainAttributes().put(Attributes.Name.MAIN_CLASS, main);
        try (JarOutputStream out = new JarOutputStream(Files.newOutputStream(jar), mf)) {
            Files.walk(classes).filter(Files::isRegularFile).forEach(p -> {
                try {
                    out.putNextEntry(new JarEntry(classes.relativize(p).toString().replace(File.separatorChar, '/')));
                    out.write(Files.readAllBytes(p)); out.closeEntry();
                } catch (Exception e) { throw new RuntimeException(e); }
            });
        }
    }

    private static int expected(int x) {
        int s = 0;
        for (int i = 0; i < x; i++) {
            if ((i & 1) == 0) s += i * 7 + 3;
            else s -= i;
        }
        return s;
    }

    @Test public void pumpAdvancedPreservesBehaviorAndWritesReports() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-pump-e2e-");
        Path src = tmp.resolve("src"), classes = tmp.resolve("classes");
        Files.createDirectories(src); Files.createDirectories(classes);
        String code = "public class PumpApp {"
                + " static int calc(int x){ int s=0; for(int i=0;i<x;i++){ if((i&1)==0) s+=i*7+3; else s-=i; } return s; }"
                + " public static void main(String[] a){ System.out.println(calc(19)); }"
                + "}";
        Path f = src.resolve("PumpApp.java");
        Files.write(f, code.getBytes(StandardCharsets.UTF_8));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-d", classes.toString(), f.toString()));
        Path in = tmp.resolve("in.jar"), out = tmp.resolve("out.jar");
        writeJar(in, classes, "PumpApp");
        Path work = tmp.resolve("work");
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false); cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(true); cfg.setControlFlowStrength(2);
        cfg.setObfuscateConstants(false); cfg.setEnableVmp(false); cfg.setEnableJnic(false);
        cfg.setEncryptClasses(false); cfg.setObfuscateResources(false);
        cfg.setShrink(false); cfg.setOptimize(false); cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false); cfg.setIntegrityCheck(false); cfg.setSilentShield(false);
        cfg.setAutoAdaptMinecraft(false); cfg.setMainClass("PumpApp");
        cfg.setPumpEnabled(true); cfg.setPumpSpt(true); cfg.setPumpDft(true);
        cfg.setPumpOsc(true); cfg.setPumpCrc(false); cfg.setPumpMsc(false);
        cfg.setPumpSce(true); cfg.setPumpPgm(true); cfg.setPumpSra(true);
        cfg.setPumpAcf(true); cfg.setPumpBdi(true); cfg.setCfgGraphDispatcher(true);
        new ProtectionPipeline(in, out, cfg, work).run();
        assertTrue(Files.exists(out));
        assertTrue(Files.exists(work.resolve("pump-technology-report.txt")));
        assertTrue(Files.exists(work.resolve("pump-analysis-report.txt")));

        String expected = run(in);
        String actual = run(out);
        assertEquals(expected, actual);
        assertEquals(String.valueOf(expected(19)), actual.trim());
        assertTrue(actual.trim().equals("579"));
    }

    @Test public void combinedPumpVmpJnicPreservesNativeAndVirtualizedBehavior() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-allpump-");
        Path src = tmp.resolve("src"), classes = tmp.resolve("classes");
        Files.createDirectories(src); Files.createDirectories(classes);
        String code = "public class AllPump {"
                + " static int dense(int k){ switch(k){case 0:return 10;case 1:return 11;case 2:return 12;default:return -1;} }"
                + " static int loop(int n){ int s=0; for(int i=0;i<n;i++) s += (i&1)==0 ? i*7+3 : -i; return s; }"
                + " static long lng(long a,long b){ return (a*31L)^b; }"
                + " public static void main(String[] a){ System.out.println(dense(2)+\":\"+loop(19)+\":\"+lng(12L,5L)); }"
                + "}";
        Path f = src.resolve("AllPump.java");
        Files.write(f, code.getBytes(StandardCharsets.UTF_8));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-d", classes.toString(), f.toString()));
        Path in = tmp.resolve("in.jar"), out = tmp.resolve("out.jar");
        writeJar(in, classes, "AllPump");
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false); cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(true); cfg.setControlFlowStrength(2);
        cfg.setObfuscateConstants(false); cfg.setEnableVmp(true); cfg.setVmpIsa(3);
        cfg.getVmpMethods().add("AllPump#dense#(I)I");
        cfg.getVmpMethods().add("AllPump#loop#(I)I");
        cfg.getVmpMethods().add("AllPump#lng#(JJ)J");
        cfg.setBrainfuckShield(false); cfg.setEnableJnic(true); cfg.setJnicIsa(4);
        cfg.getNativeMethods().add("AllPump#dense#(I)I");
        cfg.setEncryptClasses(false); cfg.setObfuscateResources(false);
        cfg.setShrink(false); cfg.setOptimize(false); cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false); cfg.setIntegrityCheck(false); cfg.setSilentShield(false);
        cfg.setAutoAdaptMinecraft(false); cfg.setMainClass("AllPump");
        cfg.setCfgGraphDispatcher(true); cfg.setPumpEnabled(true);
        cfg.setPumpSpt(true); cfg.setPumpDft(true); cfg.setPumpOsc(true);
        cfg.setPumpCrc(true); cfg.setPumpEoc(true); cfg.setPumpMsc(true);
        cfg.setPumpSce(true); cfg.setPumpPgm(true); cfg.setPumpSra(true);
        cfg.setPumpAcf(true); cfg.setPumpBdi(true);
        new ProtectionPipeline(in, out, cfg, tmp.resolve("work")).run();
        assertEquals(run(in), run(out));
        assertEquals("12:579:369", run(out));
    }


    /**
     * NextGen20261220: class-initializer shells prepend V3 metadata to the
     * real <clinit>. The injector must therefore process <clinit> first;
     * otherwise a previously injected ordinary method's metadata init is
     * erased when the clinit shell clears the method.
     */
    @Test public void v3ClinitAndOrdinaryMethodCoexistInOneClass() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-v3-clinit-order-");
        Path src = tmp.resolve("src"), classes = tmp.resolve("classes");
        Files.createDirectories(src); Files.createDirectories(classes);
        String code = "public class V3Order {"
                + " static int base;"
                + " static { base = 40; }"
                + " static int answer() { return base + 2; }"
                + " public static void main(String[] a) { System.out.println(answer() + \":\" + base); }"
                + "}";
        Path f = src.resolve("V3Order.java");
        Files.write(f, code.getBytes(StandardCharsets.UTF_8));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-d", classes.toString(), f.toString()));
        Path in = tmp.resolve("in.jar"), out = tmp.resolve("out.jar");
        writeJar(in, classes, "V3Order");
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false); cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false); cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true); cfg.setVmpIsa(3);
        cfg.getVmpMethods().add("V3Order#<clinit>#()V");
        cfg.getVmpMethods().add("V3Order#answer#()I");
        cfg.setBrainfuckShield(false); cfg.setEnableJnic(false);
        cfg.setEncryptClasses(false); cfg.setObfuscateResources(false);
        cfg.setShrink(false); cfg.setOptimize(false); cfg.setAntiDecompilerLevel(0);
        cfg.setAntiDebug(false); cfg.setIntegrityCheck(false); cfg.setSilentShield(false);
        cfg.setAutoAdaptMinecraft(false); cfg.setMainClass("V3Order");
        new ProtectionPipeline(in, out, cfg, tmp.resolve("work")).run();
        assertEquals("42:40", run(out));
        assertEquals(run(in), run(out));
        String coverage = new String(Files.readAllBytes(tmp.resolve("work").resolve("vmp-coverage.txt")),
                StandardCharsets.UTF_8);
        assertTrue(coverage, coverage.contains("injected           : 2"));
        assertTrue(coverage, coverage.contains("V3Order#<clinit>#()V"));
        assertTrue(coverage, coverage.contains("V3Order#answer#()I"));
    }

    @Test public void brainfuckLoaderKeepsNativeCryptoNestedRuntimeClassesAndIndy()
            throws Exception {
        Path tmp = Files.createTempDirectory("kbox-bf-e2e-");
        Path src = tmp.resolve("src"), classes = tmp.resolve("classes");
        Files.createDirectories(src); Files.createDirectories(classes);
        String code = "public final class BfHello {"
                + " public static void main(String[] a){"
                + "  Runnable r = () -> System.out.println(\"Hello BF\");"
                + "  r.run();"
                + " }"
                + "}";
        Path f = src.resolve("BfHello.java");
        Files.write(f, code.getBytes(StandardCharsets.UTF_8));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-d", classes.toString(), f.toString()));
        Path in = tmp.resolve("in.jar"), out = tmp.resolve("out.jar");
        writeJar(in, classes, "BfHello");
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false); cfg.setEncryptStrings(true);
        cfg.setStringEncryptionStrength(2);
        cfg.setObfuscateControlFlow(false); cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(false); cfg.setEnableJnic(false);
        cfg.setBrainfuckLoader(true); cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false); cfg.setShrink(false); cfg.setOptimize(false);
        cfg.setAntiDecompilerLevel(0); cfg.setAntiDebug(false); cfg.setIntegrityCheck(false);
        cfg.setSilentShield(false); cfg.setAutoAdaptMinecraft(false); cfg.setMainClass("BfHello");
        cfg.setCc(System.getenv("KBOX_TEST_CC") != null ? System.getenv("KBOX_TEST_CC") : "gcc");
        new ProtectionPipeline(in, out, cfg, tmp.resolve("work")).run();
        assertTrue(Files.exists(out));
        String entries = jarEntries(out);
        assertTrue(entries, entries.contains("com/kbox/runtime/KbnlCodec$Opened.class"));
        assertTrue(entries, entries.contains("com/kbox/runtime/ChaCha20Poly1305$PolyState.class"));
        // KboxIndy is moved into the BF blob, not left as a plaintext entry.
        assertFalse(entries, entries.contains("com/kbox/runtime/KboxIndy.class"));
        assertEquals(run(in), run(out));
    }

    private static String jarEntries(Path jar) throws Exception {
        StringBuilder sb = new StringBuilder();
        try (java.util.jar.JarFile jf = new java.util.jar.JarFile(jar.toFile())) {
            java.util.Enumeration<java.util.jar.JarEntry> en = jf.entries();
            while (en.hasMoreElements()) sb.append(en.nextElement().getName()).append('\n');
        }
        return sb.toString();
    }

    private static String run(Path jar) throws Exception {
        ProcessBuilder pb = new ProcessBuilder(javaExe(), "-jar", jar.toString());
        pb.redirectErrorStream(true);
        Process p = pb.start();
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096]; int n;
        while ((n = p.getInputStream().read(buf)) > 0) b.write(buf, 0, n);
        int rc = p.waitFor(); String out = new String(b.toByteArray(), StandardCharsets.UTF_8);
        assertEquals("process failed: " + out, 0, rc); return out.trim();
    }

    private static String javaExe() {
        return Paths.get(System.getProperty("java.home"), "bin", "java" + (File.separatorChar == '\\' ? ".exe" : "")).toString();
    }
}