package com.kbox.core.jnic;

import com.kbox.core.BuildStateScope;
import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.runtime.HardwareKeyRing;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.Assert.*;

/** JNIC V4: enum synthetic methods and invokedynamic survive renaming. */
public class JnicV4EnumIndyTest {
    private static String run(String exe, String... args) throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add(exe);
        cmd.addAll(Arrays.asList(args));
        pb.command(cmd);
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

    @Test public void enumSyntheticMethodsAndLambdaRunAfterV4Protection() throws Exception {
        Path tmp = Files.createTempDirectory("kbox-jnic-indy-");
        Path src = tmp.resolve("src"); Path classes = tmp.resolve("classes");
        Files.createDirectories(src); Files.createDirectories(classes);
        Path f = src.resolve("EnumIndy.java");
        String code = ""
                + "public class EnumIndy {\n"
                + "  enum Mode { A, B, C; }\n"
                + "  public static String run(int x) {\n"
                + "    Mode[] all = Mode.values();\n"
                + "    Mode v = Mode.valueOf(x % 2 == 0 ? \"A\" : \"C\");\n"
                + "    java.util.function.IntUnaryOperator op = n -> n * 3 + 1;\n"
                + "    java.util.function.Function<Mode,String> name = m -> m.name() + \":\" + m.ordinal();\n"
                + "    return all.length + \"|\" + v.name() + \"|\" + op.applyAsInt(x) + \"|\" + name.apply(v);\n"
                + "  }\n"
                + "  public static void main(String[] a) { System.out.println(run(5)); }\n"
                + "}\n";
        Files.write(f, code.getBytes(StandardCharsets.UTF_8));
        javax.tools.JavaCompiler jc = javax.tools.ToolProvider.getSystemJavaCompiler();
        assertNotNull(jc);
        assertEquals(0, jc.run(null, null, null, "--release", "8", "-nowarn",
                "-d", classes.toString(), f.toString()));
        Path inJar = tmp.resolve("in.jar");
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MAIN_CLASS, "EnumIndy");
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(inJar), mf)) {
            for (Path p : Files.newDirectoryStream(classes, "*.class")) {
                jos.putNextEntry(new JarEntry(p.getFileName().toString()));
                jos.write(Files.readAllBytes(p)); jos.closeEntry();
            }
        }
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false);
        cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false);
        cfg.setObfuscateConstants(false);
        cfg.setEnableJnic(true);
        cfg.setJnicIsa(4);
        cfg.setJnicFullCoverage(true);
        cfg.setEnableVmp(false);
        cfg.setPumpEnabled(false);
        cfg.setEncryptClasses(false);
        cfg.setObfuscateResources(false);
        cfg.setShrink(false);
        cfg.setOptimize(false);
        cfg.setAutoAdaptMinecraft(false);
        cfg.setMainClass("EnumIndy");
        cfg.setCc("gcc");
        cfg.getNativeMethods().add("EnumIndy#run#(I)Ljava/lang/String;");
        cfg.getNativeMethods().add("EnumIndy$Mode#values#()[LEnumIndy$Mode;");
        cfg.getNativeMethods().add("EnumIndy$Mode#valueOf#(Ljava/lang/String;)LEnumIndy$Mode;");
        Path outJar = tmp.resolve("out.jar");
        Path work = tmp.resolve("work");
        try (BuildStateScope scope = new BuildStateScope()) {
            byte[] seed = new byte[32]; Arrays.fill(seed, (byte) 0x42);
            HardwareKeyRing.attachBuildSeed(seed);
            new ProtectionPipeline(inJar, outJar, cfg, work).run();
        }
        String javaExe = java.nio.file.Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString();
        String original = run(javaExe, "-jar", inJar.toString());
        String protectedOut = run(javaExe, "-jar", outJar.toString());
        assertEquals(original, protectedOut);
    }
}