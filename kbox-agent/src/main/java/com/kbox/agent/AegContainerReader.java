package com.kbox.agent;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * .aeg 容器运行时只读解析器（Java 8 兼容，自包含）。
 *
 * <p>严格对齐定制 VM 侧 {@code aegisRuntime.cpp} 的布局与认证：
 * <pre>
 *   0   u32 magic 'KBXA'
 *   4   u16 version(=1)
 *   6   u16 flags
 *   8   u32 recordCount
 *   12  u32 manifestLen
 *   16  u32 keyBlobLen(=32)
 *   20  16B keySeed
 *   36  keyBlob / manifest / record* / 32B containerTag(可忽略)
 * </pre>
 *
 * <p>主密钥 = keyBlob XOR SHA-256("KBXA-key" || seed)；记录 AAD =
 * {@code "KBXA|cls|name|desc|len"}；ChaCha20 解密 + HMAC-SHA256 认证。
 *
 * <p>只把 {@code name="<class>"} 的整类记录载入索引；方法级记录留给定制 VM
 * 使用（Agent 路线用整类替换即可，无需在 ConstMethod 内原地覆盖）。
 */
public final class AegContainerReader {

    private static final int MAGIC = 0x4158424B;
    private static final int HDR_FIXED = 36;
    private static final int KEY_LEN = 32;
    private static final int KEY_SEED_LEN = 16;
    private static final int NONCE_LEN = 12;
    private static final int TAG_LEN = 32;

    /** 资源位置：输出 jar 内嵌容器。 */
    public static final String RESOURCE = "/META-INF/kbox/aeg.bin";
    /** 系统属性：外部容器路径（优先于内嵌资源）。 */
    public static final String PROP_FILE = "kbox.aeg.file";
    public static final String PROP_MAIN = "kbox.aeg.mainClass";

    private static final class Rec {
        int plainLen;
        int cipherOff;
        byte[] nonce = new byte[NONCE_LEN];
        byte[] tag = new byte[TAG_LEN];
    }

    private final byte[] all;
    private final byte[] encKey;
    private final byte[] macKey;
    private final Map<String, Rec> classRecs = new HashMap<String, Rec>();
    private final String manifest;
    private final String buildId;

    private AegContainerReader(byte[] all, byte[] encKey, byte[] macKey,
                               String manifest, String buildId) {
        this.all = all;
        this.encKey = encKey;
        this.macKey = macKey;
        this.manifest = manifest;
        this.buildId = buildId;
    }

    // ------------------------------------------------------------------
    // 载入
    // ------------------------------------------------------------------

    /**
     * 优先读系统属性 {@code kbox.aeg.file}，其次读 {@code anchor} 所在 classpath
     * 的 {@code /META-INF/kbox/aeg.bin}。两者都不存在返回 {@code null}（agent
     * 视为未启用）；存在但损坏则抛异常（fail-closed）。
     */
    public static AegContainerReader load(Class<?> anchor) {
        String prop = System.getProperty(PROP_FILE);
        if (prop != null && prop.trim().length() > 0) {
            File f = new File(prop.trim());
            if (!f.isFile()) {
                throw new IllegalStateException("AEG container not found: " + f);
            }
            try {
                return parse(readFile(f));
            } catch (IOException e) {
                throw new IllegalStateException("AEG container unreadable: " + f, e);
            }
        }
        InputStream in = anchor.getResourceAsStream(RESOURCE);
        if (in == null) {
            return null;
        }
        try {
            return parse(readAll(in));
        } catch (IOException e) {
            throw new IllegalStateException("AEG embedded container unreadable", e);
        } finally {
            try {
                in.close();
            } catch (IOException ignore) {
            }
        }
    }

    public static AegContainerReader parse(byte[] data) {
        if (data == null || data.length < HDR_FIXED + TAG_LEN) {
            throw new IllegalArgumentException("AEG container truncated");
        }
        if (getU32(data, 0) != MAGIC) {
            throw new IllegalArgumentException("AEG bad magic");
        }
        int ver = getU16(data, 4);
        if (ver != 1) {
            throw new IllegalArgumentException("AEG unsupported version " + ver);
        }
        int count = (int) getU32(data, 8);
        int manifestLen = (int) getU32(data, 12);
        int keyBlobLen = (int) getU32(data, 16);
        if (count < 0 || count > (1 << 20) || manifestLen < 0 || keyBlobLen != KEY_LEN) {
            throw new IllegalArgumentException("AEG header out of range");
        }
        byte[] seed = new byte[KEY_SEED_LEN];
        System.arraycopy(data, 20, seed, 0, KEY_SEED_LEN);

        int p = HDR_FIXED;
        if (p + keyBlobLen > data.length) {
            throw new IllegalArgumentException("AEG key blob truncated");
        }
        byte[] keyBlob = new byte[keyBlobLen];
        System.arraycopy(data, p, keyBlob, 0, keyBlobLen);
        p += keyBlobLen;
        if (p + manifestLen > data.length) {
            throw new IllegalArgumentException("AEG manifest truncated");
        }
        String manifest = new String(data, p, manifestLen, StandardCharsets.UTF_8);
        p += manifestLen;

        byte[] mask = AegCrypto.sha256(AegCrypto.utf8("KBXA-key"), seed);
        byte[] master = new byte[KEY_LEN];
        for (int i = 0; i < KEY_LEN; i++) {
            master[i] = (byte) (keyBlob[i] ^ mask[i]);
        }
        byte[] encKey = AegCrypto.sha256(master, AegCrypto.utf8("aeg-enc"));
        byte[] macKey = AegCrypto.sha256(master, AegCrypto.utf8("aeg-mac"));
        AegCrypto.wipe(master);
        AegCrypto.wipe(mask);
        AegCrypto.wipe(seed);
        AegCrypto.wipe(keyBlob);

        AegContainerReader c = new AegContainerReader(data, encKey, macKey,
                manifest, manifestBuildId(manifest));

        for (int i = 0; i < count; i++) {
            if (p + 14 > data.length) {
                throw new IllegalArgumentException("AEG record header truncated");
            }
            int plainLen = (int) getU32(data, p + 8);
            p += 14;
            String[] parts = new String[3];
            for (int k = 0; k < 3; k++) {
                if (p + 2 > data.length) {
                    throw new IllegalArgumentException("AEG record name truncated");
                }
                int n = getU16(data, p);
                p += 2;
                if (p + n > data.length) {
                    throw new IllegalArgumentException("AEG record name out of range");
                }
                parts[k] = new String(data, p, n, StandardCharsets.UTF_8);
                p += n;
            }
            if (p + NONCE_LEN + TAG_LEN > data.length) {
                throw new IllegalArgumentException("AEG record payload truncated");
            }
            Rec r = new Rec();
            r.plainLen = plainLen;
            System.arraycopy(data, p, r.nonce, 0, NONCE_LEN);
            p += NONCE_LEN;
            System.arraycopy(data, p, r.tag, 0, TAG_LEN);
            p += TAG_LEN;
            if (plainLen < 0 || p + plainLen > data.length) {
                throw new IllegalArgumentException("AEG record body out of range");
            }
            r.cipherOff = p;
            p += plainLen;
            // 整类记录：name == "<class>"，desc 为空。
            if ("<class>".equals(parts[1])) {
                c.classRecs.put(parts[0], r);
            }
        }
        return c;
    }

    private static String manifestBuildId(String manifest) {
        if (manifest == null) {
            return "";
        }
        int i = manifest.indexOf("buildId=");
        if (i < 0) {
            return "";
        }
        int start = i + 8;
        int end = start;
        while (end < manifest.length()) {
            char ch = manifest.charAt(end);
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                break;
            }
            end++;
        }
        return manifest.substring(start, end);
    }

    // ------------------------------------------------------------------
    // 查询
    // ------------------------------------------------------------------

    public boolean hasClass(String internalName) {
        return classRecs.containsKey(internalName);
    }

    public int classCount() {
        return classRecs.size();
    }

    public String buildId() {
        return buildId;
    }

    public String manifest() {
        return manifest;
    }

    /** 返回解密后的整类原始字节；无记录返回 {@code null}。 */
    public byte[] wholeClass(String internalName) {
        Rec r = classRecs.get(internalName);
        if (r == null) {
            return null;
        }
        byte[] cipher = new byte[r.plainLen];
        System.arraycopy(all, r.cipherOff, cipher, 0, r.plainLen);
        byte[] aad = AegCrypto.aad(internalName, "<class>", "", r.plainLen);
        byte[] expect = AegCrypto.hmacSha256(macKey, aad, r.nonce, cipher);
        if (!AegCrypto.ctEquals(expect, r.tag)) {
            AegCrypto.wipe(expect);
            AegCrypto.wipe(aad);
            AegCrypto.wipe(cipher);
            throw new SecurityException("AEG record authentication failed: " + internalName);
        }
        byte[] body = AegCrypto.chacha20(encKey, r.nonce, cipher);
        AegCrypto.wipe(expect);
        AegCrypto.wipe(cipher);
        return body;
    }

    // ------------------------------------------------------------------
    // IO
    // ------------------------------------------------------------------

    private static byte[] readFile(File f) throws IOException {
        InputStream in = new FileInputStream(f);
        try {
            return readAll(in);
        } finally {
            in.close();
        }
    }

    static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(8192, in.available()));
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }

    private static int getU16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static long getU32(byte[] b, int off) {
        return (b[off] & 0xFFL) | ((b[off + 1] & 0xFFL) << 8)
                | ((b[off + 2] & 0xFFL) << 16) | ((b[off + 3] & 0xFFL) << 24);
    }
}
