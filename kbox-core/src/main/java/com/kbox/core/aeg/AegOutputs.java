package com.kbox.core.aeg;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * AEG 输出三件套的落盘工具：
 * <ol>
 *   <li>内嵌进输出 jar 的 Agent 类与容器；</li>
 *   <li>可选地附带一份 JVM（复制/精简）；</li>
 *   <li>生成 .bat / .sh 启动脚本。</li>
 * </ol>
 *
 * <p>Agent 类直接从运行中的混淆器 jar（{@code dist/kbox-obfuscator-nextgen-3.0.6.jar}）里
 * 提取 {@code com/kbox/agent/} 前缀的条目，因此不需要额外分发 agent jar。
 */
public final class AegOutputs {

    /** Agent 类在包内的固定前缀。 */
    public static final String AGENT_PREFIX = "com/kbox/agent/";

    private AegOutputs() {
    }

    // ------------------------------------------------------------------
    // Agent 类
    // ------------------------------------------------------------------

    /**
     * 收集待内嵌的 Agent 类。{@code externalJar} 非空时从该 jar 读取，
     * 否则从当前运行的混淆器 jar / classes 目录读取。
     */
    public static Map<String, byte[]> agentClasses(Path externalJar) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<String, byte[]>();
        if (externalJar != null) {
            collectFromJar(externalJar.toFile(), out);
        } else {
            File self = ownJar();
            if (self != null) {
                collectFromJar(self, out);
            } else {
                collectFromDir(ownClassesRoot(), out);
            }
        }
        if (out.isEmpty()) {
            throw new IOException("AEG agent classes not found (expected "
                    + AGENT_PREFIX + "* in the obfuscator jar)");
        }
        return out;
    }

    private static void collectFromJar(File jar, Map<String, byte[]> out) throws IOException {
        ZipFile zf = new ZipFile(jar);
        try {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (e.isDirectory() || !n.startsWith(AGENT_PREFIX) || !n.endsWith(".class")) {
                    continue;
                }
                InputStream in = zf.getInputStream(e);
                try {
                    out.put(n, AegContainer.readAll(in));
                } finally {
                    in.close();
                }
            }
        } finally {
            zf.close();
        }
    }

    private static void collectFromDir(File root, Map<String, byte[]> out) throws IOException {
        if (root == null) {
            return;
        }
        Path base = root.toPath().resolve("com").resolve("kbox").resolve("agent");
        if (!Files.isDirectory(base)) {
            return;
        }
        Files.walkFileTree(base, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                String rel = base.relativize(file).toString().replace(File.separatorChar, '/');
                if (rel.endsWith(".class")) {
                    out.put(AGENT_PREFIX + rel, Files.readAllBytes(file));
                }
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static File ownJar() {
        File f = ownLocation();
        return (f != null && f.isFile() && f.getName().toLowerCase().endsWith(".jar")) ? f : null;
    }

    private static File ownClassesRoot() {
        File f = ownLocation();
        return (f != null && f.isDirectory()) ? f : null;
    }

    private static File ownLocation() {
        try {
            URL u = AegOutputs.class.getProtectionDomain().getCodeSource().getLocation();
            if (u == null || !"file".equalsIgnoreCase(u.getProtocol())) {
                return null;
            }
            return new File(u.toURI());
        } catch (Throwable t) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // 附带 JVM
    // ------------------------------------------------------------------

    /** 复制（可选精简）一个 JRE/JDK 目录到 {@code dest}。 */
    public static void bundleJvm(Path src, Path dest, boolean trim) throws IOException {
        if (src == null || !Files.isDirectory(src)) {
            throw new IOException("AEG bundle JVM: not a directory: " + src);
        }
        if (dest.toAbsolutePath().normalize().startsWith(src.toAbsolutePath().normalize())) {
            throw new IOException("AEG bundle JVM: destination inside source: " + dest);
        }
        final Path root = src.toAbsolutePath().normalize();
        Files.createDirectories(dest);
        Files.walkFileTree(root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs)
                    throws IOException {
                Path rel = root.relativize(dir);
                if (trim && rel.getNameCount() > 0 && trimmedDir(rel)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                Files.createDirectories(dest.resolve(rel.toString()));
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs)
                    throws IOException {
                Path rel = root.relativize(file);
                if (trim && trimmedFile(rel)) {
                    return FileVisitResult.CONTINUE;
                }
                Files.copy(file, dest.resolve(rel.toString()),
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.COPY_ATTRIBUTES);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static boolean trimmedDir(Path rel) {
        String p = rel.toString().replace(File.separatorChar, '/').toLowerCase();
        return p.equals("jmods") || p.equals("include") || p.equals("demo")
                || p.equals("man") || p.equals("sample") || p.equals("samples");
    }

    private static boolean trimmedFile(Path rel) {
        String p = rel.toString().replace(File.separatorChar, '/').toLowerCase();
        return p.endsWith("/src.zip") || p.equals("src.zip");
    }

    /** 附带 JVM 的默认目录名（与输出 jar 同目录）。 */
    public static String jvmDirName(Path outJar) {
        return stem(outJar) + "-jvm";
    }

    // ------------------------------------------------------------------
    // 启动脚本
    // ------------------------------------------------------------------

    /** 启动脚本模式。 */
    public static final int SCRIPT_LAUNCHER = 0;   // Main-Class 已替换为 AegLauncher
    public static final int SCRIPT_AGENT = 1;      // 内嵌 Agent：-javaagent 自身 jar
    public static final int SCRIPT_EXTERNAL = 2;   // 无内嵌 Agent：-Dkbox.aeg.file

    /**
     * 生成与输出 jar 同名的 .bat/.sh。
     *
     * @param outJar 输出 jar
     * @param jvmDir 附带 JVM 的相对目录名；{@code null} 表示不优先使用附带 JVM
     * @param mode   见 {@link #SCRIPT_LAUNCHER} 等常量
     * @param aeg    外部容器：相对输出目录的文件名，或绝对路径（仅 SCRIPT_EXTERNAL 使用）
     */
    public static void writeScripts(Path outJar, String jvmDir, int mode, String aeg)
            throws IOException {
        Path abs = outJar.toAbsolutePath().normalize();
        Path dir = abs.getParent();
        String jarName = abs.getFileName().toString();
        String stem = stem(abs);

        StringBuilder bat = new StringBuilder();
        bat.append("@echo off\r\n");
        bat.append("setlocal\r\n");
        bat.append("set \"HERE=%~dp0\"\r\n");
        bat.append("set \"APP=%HERE%").append(jarName).append("\"\r\n");
        if (jvmDir != null) {
            bat.append("set \"JAVA=%HERE%").append(jvmDir).append("\\bin\\java.exe\"\r\n");
            bat.append("if not exist \"%JAVA%\" set \"JAVA=%JAVA_HOME%\\bin\\java.exe\"\r\n");
        } else {
            bat.append("set \"JAVA=%JAVA_HOME%\\bin\\java.exe\"\r\n");
        }
        bat.append("if not exist \"%JAVA%\" set \"JAVA=java\"\r\n");
        if (mode == SCRIPT_EXTERNAL) {
            bat.append("set \"AEG=%HERE%").append(aeg).append("\"\r\n");
            bat.append("if not exist \"%AEG%\" set \"AEG=").append(aeg).append("\"\r\n");
        }
        bat.append("\"%JAVA%\" ");
        if (mode == SCRIPT_AGENT) {
            bat.append("-javaagent:\"%APP%\" ");
        } else if (mode == SCRIPT_EXTERNAL) {
            bat.append("-Dkbox.aeg.file=\"%AEG%\" ");
        }
        bat.append("-jar \"%APP%\" %*\r\n");
        bat.append("endlocal\r\n");
        // Windows 控制台按本地代码页解析 .bat：中文路径在 GBK 机器上必须用默认
        // 字符集写出（ASCII 会把中文替换成 '?'）。
        Files.write(dir.resolve(stem + ".bat"),
                bat.toString().getBytes(java.nio.charset.Charset.defaultCharset()));

        StringBuilder sh = new StringBuilder();
        sh.append("#!/bin/sh\n");
        sh.append("DIR=$(cd \"$(dirname \"$0\")\" && pwd)\n");
        sh.append("APP=\"$DIR/").append(jarName).append("\"\n");
        if (jvmDir != null) {
            sh.append("JAVA=\"$DIR/").append(jvmDir).append("/bin/java\"\n");
            sh.append("[ -x \"$JAVA\" ] || JAVA=\"${JAVA_HOME:+$JAVA_HOME/bin/java}\"\n");
        } else {
            sh.append("JAVA=\"${JAVA_HOME:+$JAVA_HOME/bin/java}\"\n");
        }
        sh.append("[ -x \"$JAVA\" ] || JAVA=java\n");
        if (mode == SCRIPT_AGENT) {
            sh.append("exec \"$JAVA\" -javaagent:\"$APP\" -jar \"$APP\" \"$@\"\n");
        } else if (mode == SCRIPT_EXTERNAL) {
            sh.append("AEG=\"$DIR/").append(aeg).append("\"\n");
            sh.append("[ -f \"$AEG\" ] || AEG=\"").append(aeg).append("\"\n");
            sh.append("exec \"$JAVA\" -Dkbox.aeg.file=\"$AEG\" -jar \"$APP\" \"$@\"\n");
        } else {
            sh.append("exec \"$JAVA\" -jar \"$APP\" \"$@\"\n");
        }
        Files.write(dir.resolve(stem + ".sh"), sh.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String stem(Path jar) {
        String n = jar.getFileName().toString();
        return n.toLowerCase().endsWith(".jar") ? n.substring(0, n.length() - 4) : n;
    }
}
