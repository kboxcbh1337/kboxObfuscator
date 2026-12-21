package com.kbox.core.vmp;

import com.kbox.core.ProtectionPipeline;
import com.kbox.core.config.ProtectionConfig;
import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.Assert.*;

/** VMP V3 must execute invokedynamic (lambda) bodies end-to-end. */
public class VmpTranslatorV3IndyTest {
    private static String runJava(String exe, String... args) throws Exception {
        ProcessBuilder pb = new ProcessBuilder();
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add(exe); cmd.addAll(java.util.Arrays.asList(args));
        pb.command(cmd); pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[4096]; int n;
        while ((n = p.getInputStream().read(b)) > 0) buf.write(b, 0, n);
        int rc = p.waitFor();
        String out = new String(buf.toByteArray(), StandardCharsets.UTF_8).trim().replace("\r\n", "\n");
        assertEquals("process failed:\n" + out, 0, rc);
        return out;
    }
    @Test public void v3ExecutesInvokeDynamicLambdaMethod() throws Exception {
        String cn = "V3IndyFixture";
        Path tmp = Files.createTempDirectory("kbox-v3-indy-");
        Path src = tmp.resolve(cn + ".java"); Path classes = tmp.resolve("classes");
        Files.createDirectories(classes);
        String code = ""
                + "public class V3IndyFixture {\n"
                + "  static int lambda(int x) {\n"
                + "    java.util.function.IntUnaryOperator f = y -> y * 7 + 3;\n"
                + "    java.util.function.IntUnaryOperator g = f.andThen(y -> y - 1);\n"
                + "    return g.applyAsInt(x);\n"
                + "  }\n"
                + "  public static int run(int x) { return lambda(x); }\n"
                + "  public static void main(String[] a) { System.out.println(run(5)); }\n"
                + "}\n";
        Files.write(src, code.getBytes(StandardCharsets.UTF_8));
        assertEquals(0, javax.tools.ToolProvider.getSystemJavaCompiler().run(null, null, null,
                "--release", "8", "-nowarn", "-d", classes.toString(), src.toString()));
        Path inJar = tmp.resolve("in.jar");
        Manifest mf = new Manifest();
        mf.getMainAttributes().put(Attributes.Name.MAIN_CLASS, cn);
        mf.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        try (JarOutputStream jos = new JarOutputStream(Files.newOutputStream(inJar), mf)) {
            for (Path p : Files.newDirectoryStream(classes, "*.class")) {
                jos.putNextEntry(new JarEntry(p.getFileName().toString()));
                jos.write(Files.readAllBytes(p)); jos.closeEntry();
            }
        }
        ProtectionConfig cfg = new ProtectionConfig();
        cfg.setRenameIdentifiers(false); cfg.setEncryptStrings(false);
        cfg.setObfuscateControlFlow(false); cfg.setObfuscateConstants(false);
        cfg.setEnableVmp(true); cfg.setVmpIsa(3); cfg.setBrainfuckShield(false);
        cfg.setEnableJnic(false); cfg.setEncryptClasses(false); cfg.setObfuscateResources(false);
        cfg.setShrink(false); cfg.setOptimize(false); cfg.setAutoAdaptMinecraft(false);
        cfg.setMainClass(cn);
        cfg.getVmpMethods().add(cn + "#lambda#(I)I");
        Path outJar = tmp.resolve("out.jar"); Path work = tmp.resolve("work");
        new ProtectionPipeline(inJar, outJar, cfg, work).run();
        String javaExe = java.nio.file.Paths.get(System.getProperty("java.home"), "bin", "java.exe").toString();
        String original = runJava(javaExe, "-jar", inJar.toString());
        String protectedOut = runJava(javaExe, "-jar", outJar.toString());
        assertEquals(original, protectedOut);
        assertTrue(Files.exists(work.resolve("vmp-coverage.txt")));
    }
}