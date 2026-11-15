package com.kbox.kx.grain;

import com.kbox.kx.config.KxConfig;
import com.kbox.kx.crypto.KxCryptoCore;
import com.kbox.kx.crypto.KxCryptoException;
import com.kbox.kx.ir.KxIr;
import com.kbox.kx.ir.KxOp;
import com.kbox.kx.ir.KxTranslator;
import com.kbox.kx.status.KxRegistry;

import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

/**
 * KX-Grain：受保护语义执行环境的落盘容器。
 *
 * <p>做法（真实且只用 JDK）：</p>
 * <ol>
 *   <li>把转换后的 {@code ClassNode} 集合重新翻译成 KX IR，生成确定性文本快照；</li>
 *   <li>由 {@code masterSeed} 经 {@link KxCryptoCore#deriveKey} 派生
 *       {@code kx-grain} 域密钥；</li>
 *   <li>AES-256-GCM 加密快照，AAD 绑定“类数/方法数”，防止清单被篡改后仍能解密；</li>
 *   <li>写出 {@code manifest.properties} 与 {@code grain.bin}。</li>
 * </ol>
 *
 * <p>清单里<b>不写入种子</p>，只写 {@code seed.fingerprint = SHA-256(seed)}；
 * 因此 {@link #load(Path, byte[])} 必须由调用方提供同一 masterSeed。
 * 快照只是“受保护表示”的可验证副本，本类不宣称其具备运行期隔离能力。</p>
 */
public final class KxGrain {

    public static final String VERSION = "7.0";
    public static final String MANIFEST_FILE = "manifest.properties";
    public static final String GRAIN_FILE = "grain.bin";
    public static final String DOMAIN = "kx-grain";
    public static final String FORMAT = "KXG1";

    private static final Charset UTF8 = Charset.forName("UTF-8");

    private final byte[] masterSeed;
    private final byte[] grainKey;
    private final KxCryptoCore crypto;
    private final KxConfig config;
    private KxRegistry registry;

    private final StringBuilder snapshot = new StringBuilder();
    private int classCount;
    private int methodCount;

    public KxGrain(byte[] masterSeed, KxConfig config, KxCryptoCore crypto) {
        if (masterSeed == null || masterSeed.length == 0) {
            throw new IllegalArgumentException("masterSeed 不能为空");
        }
        if (config == null || crypto == null) {
            throw new IllegalArgumentException("KxConfig / KxCryptoCore 不能为空");
        }
        this.masterSeed = copy(masterSeed);
        this.grainKey = KxCryptoCore.deriveKey(this.masterSeed, DOMAIN);
        this.config = config;
        this.crypto = crypto;
    }

    /** 可选：把能力状态写进清单（架构文档第 4 节要求）。 */
    public void setRegistry(KxRegistry registry) {
        this.registry = registry;
    }

    public void addAll(Map<String, ClassNode> classes) {
        if (classes == null) {
            return;
        }
        List<String> names = new ArrayList<String>(classes.keySet());
        Collections.sort(names);
        for (String name : names) {
            addClass(classes.get(name));
        }
    }

    /** 追加一个类到快照。翻译失败的方法以 UNSUPPORTED 行记录，不影响其他方法。 */
    public void addClass(ClassNode cn) {
        if (cn == null) {
            return;
        }
        classCount++;
        snapshot.append("C ").append(cn.name)
                .append(" access=").append(cn.access)
                .append(" super=").append(cn.superName == null ? "-" : cn.superName)
                .append('\n');
        if (cn.methods == null) {
            return;
        }
        for (MethodNode mn : cn.methods) {
            methodCount++;
            snapshot.append("M ").append(mn.name).append(mn.desc)
                    .append(" access=").append(mn.access).append('\n');
            KxIr ir;
            try {
                ir = KxTranslator.translate(cn.name, mn);
            } catch (RuntimeException e) {
                snapshot.append("U ").append(e.getClass().getSimpleName())
                        .append(' ').append(e.getMessage() == null
                        ? "unsupported" : sanitize(e.getMessage())).append('\n');
                continue;
            }
            snapshot.append("  I maxStack=").append(ir.getMaxStack())
                    .append(" maxLocals=").append(ir.getMaxLocals())
                    .append(" labels=").append(ir.getLabelCount())
                    .append(" ops=").append(ir.getOps().size())
                    .append(" try=").append(ir.getTryCatchBlocks().size())
                    .append('\n');
            for (KxOp op : ir.getOps()) {
                snapshot.append("  O ").append(op.describe()).append('\n');
            }
            for (KxIr.TryCatch tc : ir.getTryCatchBlocks()) {
                snapshot.append("  T ").append(tc.getStart()).append(' ')
                        .append(tc.getEnd()).append(' ').append(tc.getHandler())
                        .append(' ').append(tc.getType() == null ? "-" : tc.getType())
                        .append('\n');
            }
            for (KxIr.LocalVariable lv : ir.getLocalVariables()) {
                snapshot.append("  V ").append(lv.getIndex()).append(' ')
                        .append(lv.getName()).append(' ').append(lv.getDesc())
                        .append('\n');
            }
        }
    }

    public byte[] snapshotBytes() {
        return snapshot.toString().getBytes(UTF8);
    }

    public int getClassCount() {
        return classCount;
    }

    public int getMethodCount() {
        return methodCount;
    }

    /** 落盘结果。 */
    public static final class EmitResult {
        private final Path directory;
        private final Path manifest;
        private final Path grain;
        private final int classes;
        private final int methods;
        private final int snapshotBytes;

        EmitResult(Path directory, Path manifest, Path grain, int classes, int methods,
                   int snapshotBytes) {
            this.directory = directory;
            this.manifest = manifest;
            this.grain = grain;
            this.classes = classes;
            this.methods = methods;
            this.snapshotBytes = snapshotBytes;
        }

        public Path getDirectory() {
            return directory;
        }

        public Path getManifest() {
            return manifest;
        }

        public Path getGrain() {
            return grain;
        }

        public int getClasses() {
            return classes;
        }

        public int getMethods() {
            return methods;
        }

        public int getSnapshotBytes() {
            return snapshotBytes;
        }
    }

    /** 写出 manifest.properties 与 grain.bin。 */
    public EmitResult emit(Path dir) throws IOException {
        if (dir == null) {
            throw new IllegalArgumentException("输出目录不能为空");
        }
        Files.createDirectories(dir);
        byte[] plain = snapshotBytes();
        byte[] aad = aad(classCount, methodCount);
        byte[] envelope = crypto.encrypt(grainKey, plain, aad);

        String manifestText = buildManifest(plain, envelope);
        Path manifestPath = dir.resolve(MANIFEST_FILE);
        Path grainPath = dir.resolve(GRAIN_FILE);
        Files.write(manifestPath, manifestText.getBytes(UTF8));
        Files.write(grainPath, envelope);
        return new EmitResult(dir, manifestPath, grainPath, classCount, methodCount,
                plain.length);
    }

    /** 载入结果。 */
    public static final class LoadResult {
        private final String snapshot;
        private final Properties manifest;
        private final int classes;
        private final int methods;

        LoadResult(String snapshot, Properties manifest, int classes, int methods) {
            this.snapshot = snapshot;
            this.manifest = manifest;
            this.classes = classes;
            this.methods = methods;
        }

        public String getSnapshot() {
            return snapshot;
        }

        public Properties getManifest() {
            return manifest;
        }

        public int getClasses() {
            return classes;
        }

        public int getMethods() {
            return methods;
        }
    }

    /** 校验并解密；种子不符/清单被改/密文被改都会抛 KxCryptoException。 */
    public static LoadResult load(Path dir, byte[] masterSeed) throws IOException {
        if (dir == null || masterSeed == null) {
            throw new IllegalArgumentException("目录/种子不能为空");
        }
        Path manifestPath = dir.resolve(MANIFEST_FILE);
        Path grainPath = dir.resolve(GRAIN_FILE);
        if (!Files.exists(manifestPath) || !Files.exists(grainPath)) {
            throw new IOException("缺少 grain 产物: " + dir);
        }
        Properties p = new Properties();
        byte[] manifestBytes = Files.readAllBytes(manifestPath);
        p.load(new java.io.ByteArrayInputStream(manifestBytes));

        String fingerprint = p.getProperty("grain.seedFingerprint", "");
        if (!fingerprint.equals(sha256Hex(masterSeed))) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "种子指纹不匹配");
        }
        String format = p.getProperty("grain.format", "");
        if (!FORMAT.equals(format)) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "未知 grain 格式: " + format);
        }
        int classes = parseInt(p.getProperty("grain.classes"), -1);
        int methods = parseInt(p.getProperty("grain.methods"), -1);
        if (classes < 0 || methods < 0) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "清单计数缺失");
        }

        byte[] envelope = Files.readAllBytes(grainPath);
        byte[] key = KxCryptoCore.deriveKey(masterSeed, DOMAIN);
        KxCryptoCore core = new KxCryptoCore();
        byte[] plain;
        try {
            plain = core.decrypt(key, envelope, aad(classes, methods));
        } catch (KxCryptoException e) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "grain 解密失败", e);
        }
        String text = new String(plain, UTF8);
        String expectedDigest = p.getProperty("grain.snapshot.digest", "");
        if (!expectedDigest.isEmpty() && !expectedDigest.equals(sha256Hex(plain))) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "快照摘要不匹配");
        }
        int actualClasses = countLines(text, "C ");
        int actualMethods = countLines(text, "M ");
        if (actualClasses != classes || actualMethods != methods) {
            throw new KxCryptoException(KxCryptoException.AUTH_FAILED,
                    "快照计数与清单不一致");
        }
        return new LoadResult(text, p, classes, methods);
    }

    // ------------------------------------------------------------------

    private String buildManifest(byte[] plain, byte[] envelope) {
        StringBuilder sb = new StringBuilder();
        sb.append("kx.version=").append(VERSION).append('\n');
        sb.append("kx.profile=").append(config.getAlgorithmProfile()).append('\n');
        sb.append("grain.format=").append(FORMAT).append('\n');
        sb.append("grain.cipher=AES-256-GCM").append('\n');
        sb.append("grain.kdf=SHA256-CTR-custom").append("\n");
        sb.append("grain.classes=").append(classCount).append('\n');
        sb.append("grain.methods=").append(methodCount).append('\n');
        sb.append("grain.snapshot.bytes=").append(plain.length).append('\n');
        sb.append("grain.snapshot.digest=").append(sha256Hex(plain)).append('\n');
        sb.append("grain.ciphertext.bytes=").append(envelope.length).append('\n');
        sb.append("grain.seedFingerprint=").append(sha256Hex(masterSeed)).append('\n');
        sb.append("grain.keyId=0").append('\n');
        sb.append("grain.strict=").append(config.isCompatibilityStrict()).append('\n');
        sb.append("grain.deserialization.allowed=false").append('\n');
        if (registry != null) {
            Map<String, KxRegistry.Entry> entries = registry.entrySnapshot();
            List<String> caps = new ArrayList<String>(entries.keySet());
            Collections.sort(caps);
            for (String cap : caps) {
                KxRegistry.Entry e = entries.get(cap);
                sb.append("capability.").append(cap).append('=')
                        .append(e.getStatus().name()).append('\n');
                sb.append("evidence.").append(cap).append('=')
                        .append(sanitize(e.getEvidence())).append('\n');
            }
        }
        return sb.toString();
    }

    private static byte[] aad(int classes, int methods) {
        return ("kx-grain|" + classes + "|" + methods).getBytes(UTF8);
    }

    private static int countLines(String text, String prefix) {
        int count = 0;
        int idx = 0;
        while (idx < text.length()) {
            int end = text.indexOf('\n', idx);
            if (end < 0) {
                end = text.length();
            }
            if (text.startsWith(prefix, idx)) {
                count++;
            }
            idx = end + 1;
        }
        return count;
    }

    private static int parseInt(String text, int dflt) {
        if (text == null) {
            return dflt;
        }
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return dflt;
        }
    }

    private static String sanitize(String text) {
        if (text == null) {
            return "-";
        }
        return text.replace('\n', ' ').replace('\r', ' ').replace('=', ':');
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return KxCryptoCore.hex(md.digest(data));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK 缺失 SHA-256", e);
        }
    }

    private static byte[] copy(byte[] src) {
        byte[] out = new byte[src.length];
        System.arraycopy(src, 0, out, 0, src.length);
        return out;
    }

    /** 供 UI/报告使用的清单键集合（不含证据文本）。 */
    public static Set<String> manifestKeys() {
        Set<String> s = new TreeSet<String>();
        s.add("kx.version");
        s.add("grain.format");
        s.add("grain.cipher");
        s.add("grain.kdf");
        s.add("grain.classes");
        s.add("grain.methods");
        s.add("grain.seedFingerprint");
        return s;
    }
}
