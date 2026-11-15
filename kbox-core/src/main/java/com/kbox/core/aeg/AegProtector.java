package com.kbox.core.aeg;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.jar.Attributes;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import com.kbox.core.log.KBoxLog;
import java.util.zip.ZipOutputStream;

/**
 * AEG 保护器：把一个 JAR 里的目标方法体抽进 .aeg 容器，并输出只含存根的 JAR。
 *
 * <p>输出物：
 * <ul>
 *   <li>{@code out.jar} —— 类结构与资源不变，目标方法体替换为 {@code nop..aconst_null; athrow}，
 *       并内嵌通用 Agent（premain）、容器副本与启动脚本所需清单属性；</li>
 *   <li>{@code out.aeg} —— 加密的方法体记录 + 明文清单（供定制 JVM / 外部 -D 路径使用）；</li>
 *   <li>{@code out.bat/.sh} —— 自动带上 {@code -javaagent}（或经内嵌启动器）的启动脚本；</li>
 *   <li>可选 {@code out-jvm/} —— 随产物附带的 JVM。</li>
 * </ul>
 *
 * <p><b>不宣称：</b>本步骤本身不提供"运行时可提取性"的改善；它只是把方法体
 * 从发布包里移走。真正的保护来自运行期的按需解码（Agent 或定制 JVM）。
 */
public final class AegProtector {

    private AegProtector() {
    }

    /** 输出增强选项（全部默认开启，保持"混淆输出要有"的默认行为）。 */
    public static final class Options {
        /** 把 Agent 类与容器副本内嵌进输出 jar（默认 true）。 */
        public boolean embedAgent = true;
        /** 用内嵌 AegLauncher 替换 Main-Class（输入有 Main-Class 时，默认 true）。 */
        public boolean launcher = true;
        /** 生成 .bat/.sh 启动脚本（默认 true）。 */
        public boolean scripts = true;
        /** 附带一份 JVM 到输出目录；null 表示不附带。 */
        public Path bundleJvm;
        /** 附带 JVM 时做精简（去掉 jmods/include/demo/man/src.zip）。 */
        public boolean jvmTrim;
        /** 外部 Agent jar（默认从混淆器自身 jar 提取 com/kbox/agent/ 类）。 */
        public Path agentJar;
        /**
         * 最终产物路径：仅用于 JVM 附带目录与启动脚本的命名。
         * 先写临时 jar 再原子改名的流水线（如常规混淆后置 AEG）必须设置，
         * 否则脚本会按临时文件名生成。
         */
        public Path finalOut;
        /**
         * 仅对匹配前缀的类做存根化（空 = 全量）。用于把体量巨大的第三方依赖
         * 留在常规混淆形态，避免容器把整个 jar 撑成数百 MB 并让运行期堆翻倍。
         */
        public java.util.List<String> includePrefixes = new java.util.ArrayList<String>();
    }

    public static final class Report {
        public int classesSeen;
        public int classesShielded;
        /** 已加密（非可解析 class）而跳过的条目数。 */
        public int classesSkipped;
        public int methodsProtected;
        public boolean mcDetected;
        public String buildId = "";
        public long totalPlainBytes;
        public boolean agentEmbedded;
        public int agentClassCount;
        public boolean launcherUsed;
        public String jvmBundle = "";
        public boolean scriptsWritten;
    }

    /** 生成确定性主密钥与 buildId（同一 seed 可复现，便于构建审计）。 */
    public static byte[] masterKey(long seed, String buildId) {
        return AegCrypto.sha256(
                "KBXA-master".getBytes(StandardCharsets.UTF_8),
                longBytes(seed),
                buildId.getBytes(StandardCharsets.UTF_8));
    }

    public static String buildId(long seed) {
        byte[] h = AegCrypto.sha256("KBXA-build".getBytes(StandardCharsets.UTF_8), longBytes(seed));
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            sb.append(String.format("%02x", h[i] & 0xFF));
        }
        return sb.toString();
    }

    private static byte[] longBytes(long v) {
        return new byte[] { (byte) v, (byte) (v >>> 8), (byte) (v >>> 16), (byte) (v >>> 24),
                (byte) (v >>> 32), (byte) (v >>> 40), (byte) (v >>> 48), (byte) (v >>> 56) };
    }

    public static Report protect(Path inJar, Path outJar, Path outAeg,
                                 AegPolicy policy, long seed) throws IOException {
        return protect(inJar, outJar, outAeg, policy, seed, new Options());
    }

    public static Report protect(Path inJar, Path outJar, Path outAeg,
                                 AegPolicy policy, long seed, Options opt) throws IOException {
        if (opt == null) {
            opt = new Options();
        }
        if (opt.includePrefixes != null) {
            for (String p : opt.includePrefixes) {
                if (p != null && !p.trim().isEmpty()) {
                    policy.includePrefix(p.trim());
                }
            }
        }
        String buildId = buildId(seed);
        byte[] master = masterKey(seed, buildId);
        Report rep = new Report();
        rep.buildId = buildId;

        Map<String, byte[]> agent = new LinkedHashMap<String, byte[]>();
        if (opt.embedAgent) {
            agent = opt.agentJar != null
                    ? AegOutputs.agentClasses(opt.agentJar)
                    : AegOutputs.agentClasses(null);
        }
        rep.agentEmbedded = opt.embedAgent && !agent.isEmpty();
        // 引导类自身绝不存根化：否则内嵌 Agent 的入口会被替换成 NPE 存根。
        policy.excludePrefix(AegOutputs.AGENT_PREFIX);

        boolean hasMain = false;
        ZipFile zf = new ZipFile(inJar.toFile());
        try {
            rep.mcDetected = policy.isMcDetected();
            List<AegContainer.Record> all = new ArrayList<AegContainer.Record>();
            StringBuilder manifest = new StringBuilder();
            manifest.append("#KBXA\t").append(AegFormat.VERSION).append('\t')
                    .append(System.getProperty("java.specification.version", "?")).append('\t')
                    .append(buildId).append('\n');

            Manifest outManifest = buildManifest(readManifest(zf), opt, buildId);
            rep.launcherUsed = outManifest.getMainAttributes()
                    .getValue("Kbox-Original-Main-Class") != null;
            hasMain = rep.launcherUsed
                    || outManifest.getMainAttributes().getValue(Attributes.Name.MAIN_CLASS) != null;

            ByteArrayOutputStream containerBuf = new ByteArrayOutputStream(1 << 20);
            int id = 1;

            ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(outJar));
            try {
                // 清单必须是首个条目（JarInputStream 语义）。
                ZipEntry mfEntry = new ZipEntry("META-INF/MANIFEST.MF");
                zos.putNextEntry(mfEntry);
                outManifest.write(zos);
                zos.closeEntry();

                // 内嵌 Agent 类（扁平到包路径，-javaagent 直接可用）。
                for (Map.Entry<String, byte[]> e : agent.entrySet()) {
                    ZipEntry out = new ZipEntry(e.getKey());
                    zos.putNextEntry(out);
                    zos.write(e.getValue());
                    zos.closeEntry();
                    rep.agentClassCount++;
                }

                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    String name = e.getName();
                    if (e.isDirectory()) {
                        continue;
                    }
                    // 改了内容，原签名必然失效；保留会让 JVM 判定 jar 被篡改。
                    if (isSignatureFile(name)) {
                        continue;
                    }
                    // 清单与容器由我们重写（签名摘要也已失效）。
                    if ("META-INF/MANIFEST.MF".equalsIgnoreCase(name)
                            || "META-INF/kbox/aeg.bin".equalsIgnoreCase(name)) {
                        continue;
                    }
                    // 已内嵌的 Agent 类：不要写重复条目（同名双份会让加载结果不确定）。
                    if (agent.containsKey(name)) {
                        continue;
                    }
                    byte[] data = readEntry(zf, e);
                    byte[] original = data;
                    if (name.endsWith(".class") && !name.endsWith("module-info.class")
                            && !name.startsWith("META-INF/versions/")) {
                        rep.classesSeen++;
                        String internal = name.substring(0, name.length() - 6);
                        if (policy.classAllowed(internal, data)) {
                            AegClassShield.Result r;
                            try {
                                r = AegClassShield.shield(data, policy, id);
                            } catch (RuntimeException | Error shieldErr) {
                                // 该条目已不是可解析的 class（例如全开时被
                                // encryptClasses 预加密成密文）。这类条目本身已有
                                // 类加密层保护，AEG 无法也不应再存根化，跳过即可，
                                // 否则整次后置保护会以 IllegalArgumentException
                                // "not a class file" 失败。
                                rep.classesSkipped++;
                                KBoxLog.info("aeg", "skip " + internal
                                        + " (not a plain class file: "
                                        + shieldErr.getClass().getSimpleName() + ")");
                                r = null;
                            }
                            if (r != null && !r.records.isEmpty()) {
                                id += r.records.size();
                                all.addAll(r.records);
                                rep.classesShielded++;
                                rep.methodsProtected += r.records.size();
                                for (AegContainer.Record rec : r.records) {
                                    rep.totalPlainBytes += rec.plainLen;
                                    manifest.append(rec.id).append('\t')
                                            .append(rec.className).append('\t')
                                            .append(rec.methodName).append('\t')
                                            .append(rec.desc).append('\n');
                                }
                                // 整类原始字节：Agent/定制 JVM 在类定义前用它整体替换存根。
                                // 这条记录让运行侧不必在 ConstMethod 内原地覆盖
                                // code/异常表——那会与 verifier 的 stack map 帧约束
                                // 冲突（实测两种失败：死代码缺帧、handler 目标缺帧）。
                                AegContainer.Record cr = new AegContainer.Record();
                                cr.id = id++;
                                cr.classHash = AegFormat.classHash(internal);
                                cr.className = internal;
                                cr.methodName = "<class>";
                                cr.desc = "";
                                cr.flags = 0;
                                cr.plainLen = original.length;
                                cr.plainForWrite = original.clone();
                                all.add(cr);
                                rep.totalPlainBytes += original.length;
                                manifest.append(cr.id).append('\t')
                                        .append(cr.className).append("\t<class\t\n");
                                data = r.stub;
                            }
                        }
                    }
                    ZipEntry out = new ZipEntry(name);
                    out.setTime(e.getTime());
                    zos.putNextEntry(out);
                    zos.write(data);
                    zos.closeEntry();
                }

                // 容器：写外部 .aeg 文件，同时内嵌一份进输出 jar（无需 -D 参数）。
                AegContainer.write(containerBuf, master, manifest.toString(), all);
                byte[] containerBytes = containerBuf.toByteArray();
                writeBytes(outAeg, containerBytes);
                ZipEntry ce = new ZipEntry("META-INF/kbox/aeg.bin");
                zos.putNextEntry(ce);
                zos.write(containerBytes);
                zos.closeEntry();
            } finally {
                zos.close();
            }
        } finally {
            zf.close();
        }

        Path named = opt.finalOut != null ? opt.finalOut : outJar;
        if (opt.bundleJvm != null) {
            String dirName = AegOutputs.jvmDirName(named);
            Path dest = named.toAbsolutePath().normalize().getParent().resolve(dirName);
            AegOutputs.bundleJvm(opt.bundleJvm, dest, opt.jvmTrim);
            rep.jvmBundle = dirName;
        }
        if (opt.scripts && hasMain) {
            int mode = rep.launcherUsed ? AegOutputs.SCRIPT_LAUNCHER
                    : (rep.agentEmbedded ? AegOutputs.SCRIPT_AGENT
                    : AegOutputs.SCRIPT_EXTERNAL);
            String aegArg = "";
            if (mode == AegOutputs.SCRIPT_EXTERNAL) {
                Path aegAbs = outAeg.toAbsolutePath().normalize();
                Path outDir = named.toAbsolutePath().normalize().getParent();
                aegArg = aegAbs.getParent() != null && aegAbs.getParent().equals(outDir)
                        ? aegAbs.getFileName().toString() : aegAbs.toString();
            }
            AegOutputs.writeScripts(named, rep.jvmBundle.length() > 0 ? rep.jvmBundle : null,
                    mode, aegArg);
            rep.scriptsWritten = true;
        }
        return rep;
    }

    // ------------------------------------------------------------------
    // 清单
    // ------------------------------------------------------------------

    private static Manifest readManifest(ZipFile zf) throws IOException {
        ZipEntry e = zf.getEntry("META-INF/MANIFEST.MF");
        if (e == null) {
            return null;
        }
        InputStream in = zf.getInputStream(e);
        try {
            return new Manifest(in);
        } finally {
            in.close();
        }
    }

    /**
     * 重建主清单：保留原有主属性（去掉签名摘要），追加 Agent 与启动器属性。
     * 逐条目签名节段（per-entry digest）全部丢弃——签名文件已被移除。
     */
    private static Manifest buildManifest(Manifest src, Options opt, String buildId) {
        Manifest m = new Manifest();
        Attributes a = m.getMainAttributes();
        a.put(Attributes.Name.MANIFEST_VERSION, "1.0");
        if (src != null) {
            for (Map.Entry<Object, Object> e : src.getMainAttributes().entrySet()) {
                String key = e.getKey().toString();
                String lk = key.toLowerCase(Locale.ROOT);
                if ("manifest-version".equals(lk) || "magic".equals(lk)
                        || lk.endsWith("-digest")
                        || "premain-class".equals(lk) || "agent-class".equals(lk)) {
                    continue;
                }
                a.put(e.getKey(), e.getValue());
            }
        }
        if (opt.embedAgent) {
            a.putValue("Premain-Class", "com.kbox.agent.KboxAegAgent");
            a.putValue("Agent-Class", "com.kbox.agent.KboxAegAgent");
            a.putValue("Can-Retransform-Classes", "false");
            a.putValue("Can-Redefine-Classes", "false");
            a.putValue("Kbox-Aeg-Build", buildId);
            String main = a.getValue(Attributes.Name.MAIN_CLASS);
            if (opt.launcher && main != null && main.trim().length() > 0
                    && !main.trim().startsWith("com.kbox.agent.")) {
                a.putValue("Kbox-Original-Main-Class", main.trim());
                a.put(Attributes.Name.MAIN_CLASS, "com.kbox.agent.AegLauncher");
            }
        }
        return m;
    }

    private static boolean isSignatureFile(String name) {
        String u = name.toUpperCase(Locale.ROOT);
        if (!u.startsWith("META-INF/")) {
            return false;
        }
        return u.endsWith(".SF") || u.endsWith(".RSA") || u.endsWith(".DSA")
                || u.endsWith(".EC") || u.startsWith("META-INF/SIG-");
    }

    private static byte[] readEntry(ZipFile zf, ZipEntry e) throws IOException {
        InputStream in = zf.getInputStream(e);
        try {
            return AegContainer.readAll(in);
        } finally {
            in.close();
        }
    }

    /** 只读校验：解出每条记录并与清单对照（供 --aeg-verify 使用）。 */
    public static List<String> verify(Path aegFile) throws IOException {
        AegContainer.Container c = AegContainer.read(aegFile);
        List<String> out = new ArrayList<String>();
        for (AegContainer.Record r : c.records) {
            byte[] body = AegContainer.decryptBody(c, r);
            if ("<class>".equals(r.methodName)) {
                out.add(r.className + "#<class> bytes=" + body.length);
                java.util.Arrays.fill(body, (byte) 0);
                continue;
            }
            AegFormat.CodeBody cb = AegFormat.decodeBody(body);
            out.add(r.className + "#" + r.methodName + r.desc
                    + " code=" + cb.code.length + " exc=" + cb.exceptions.length);
            java.util.Arrays.fill(body, (byte) 0);
        }
        return out;
    }

    /** 供外部写小文件用。 */
    public static void writeBytes(Path p, byte[] b) throws IOException {
        OutputStream os = Files.newOutputStream(p);
        try {
            os.write(b);
        } finally {
            os.close();
        }
    }
}
