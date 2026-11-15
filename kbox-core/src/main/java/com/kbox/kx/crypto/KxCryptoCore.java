package com.kbox.kx.crypto;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * KX 密码学核心：只使用 JDK 自带 JCA。
 *
 * <p>包含：</p>
 * <ul>
 *   <li><b>密钥派生</b>：{@code SHA-256(seed || domainTag || counter32)} 分块拼接。
 *       这是<b>自制 KDF</b>，仅用于域分离与输出扩展，<b>不是 HKDF，也不声称
 *       具备标准 KDF 的安全证明</b>。</li>
 *   <li><b>AES-256-GCM</b>：nonce 固定 12 字节 = 4 字节随机构件 + 8 字节单调计数器，
 *       保证同实例内绝不重用；信封格式 {@code keyId(2) | nonce(12) | 密文+tag(16)}。</li>
 *   <li><b>HMAC-SHA256</b> 与常量时间比较。</li>
 *   <li><b>密钥轮换</b>：旧密钥保留用于解密历史数据，超过保留代数即丢弃。</li>
 *   <li><b>重放防护</b>：记录已见过的 nonce 与时间窗口，重复即拒。</li>
 * </ul>
 *
 * <p>UNSUPPORTED：AES-CMAC 不在 JDK 内提供，{@link #cmac(byte[], byte[])}
 * 直接抛出 UNSUPPORTED，不自行拼凑替代构造。</p>
 */
public final class KxCryptoCore {

    public static final String AUTH_FAILED = KxCryptoException.AUTH_FAILED;
    public static final String REPLAY_REJECTED = KxCryptoException.REPLAY_REJECTED;
    public static final String UNSUPPORTED = KxCryptoException.UNSUPPORTED;

    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final int HEADER_BYTES = 2 + NONCE_BYTES;
    private static final int DEFAULT_RETENTION = 8;
    private static final long DEFAULT_REPLAY_WINDOW_MILLIS = 10L * 60L * 1000L;
    private static final int MAX_NONCE_ENTRIES = 4096;

    private static final Charset UTF8 = Charset.forName("UTF-8");

    private static final class KeyEntry {
        private final int id;
        private final byte[] key;

        KeyEntry(int id, byte[] key) {
            this.id = id;
            this.key = key;
        }
    }

    private final SecureRandom random = new SecureRandom();
    private final int maxRetainedKeys;
    private final long replayWindowMillis;

    private final List<KeyEntry> keys = new ArrayList<KeyEntry>();
    private int currentKeyId = 0;

    /** 由本实例产生过的 nonce（防本地重用）。 */
    private final Map<String, Boolean> issuedNonces =
            new LinkedHashMap<String, Boolean>();

    /** 已接受的入站 nonce（重放防护）。 */
    private final Map<String, Long> acceptedNonces = new LinkedHashMap<String, Long>();

    private final byte[] noncePrefix = new byte[4];
    private long nonceCounter = 0L;

    public KxCryptoCore() {
        this(DEFAULT_RETENTION);
    }

    public KxCryptoCore(int maxRetainedKeys) {
        this(maxRetainedKeys, DEFAULT_REPLAY_WINDOW_MILLIS);
    }

    public KxCryptoCore(int maxRetainedKeys, long replayWindowMillis) {
        if (maxRetainedKeys < 1) {
            throw new IllegalArgumentException("最大保留密钥代数必须 >= 1");
        }
        if (replayWindowMillis < 0) {
            throw new IllegalArgumentException("重放时间窗口不能为负");
        }
        this.maxRetainedKeys = maxRetainedKeys;
        this.replayWindowMillis = replayWindowMillis;
        byte[] seed = generateKey();
        keys.add(new KeyEntry(currentKeyId, seed));
        random.nextBytes(noncePrefix);
    }

    // ------------------------------------------------------------------
    // 密钥派生（自制 KDF，非 HKDF）
    // ------------------------------------------------------------------

    /**
     * 分块式 SHA-256 KDF：{@code out = SHA256(seed || tag || counter32)[0..n]}。
     * 仅用于域分离；不得宣称等价于 HKDF/ANSI X9.63。
     */
    public static byte[] derive(byte[] seed, String domainTag, int length) {
        if (seed == null) {
            throw new IllegalArgumentException("seed 不能为空");
        }
        if (domainTag == null) {
            throw new IllegalArgumentException("domainTag 不能为空");
        }
        if (length <= 0) {
            throw new IllegalArgumentException("派生长度必须为正: " + length);
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] tag = domainTag.getBytes(UTF8);
            byte[] result = new byte[length];
            int produced = 0;
            int counter = 0;
            while (produced < length) {
                md.reset();
                md.update(seed);
                md.update(tag);
                md.update(new byte[]{(byte) (counter >>> 24), (byte) (counter >>> 16),
                        (byte) (counter >>> 8), (byte) counter});
                byte[] block = md.digest();
                int n = Math.min(block.length, length - produced);
                System.arraycopy(block, 0, result, produced, n);
                produced += n;
                counter++;
                if (counter < 0) {
                    throw new IllegalStateException("KDF 计数器溢出");
                }
            }
            return result;
        } catch (GeneralSecurityException e) {
            throw new KxCryptoException("KDF_FAILED", e.getMessage(), e);
        }
    }

    /** 生成 32 字节随机密钥。 */
    public byte[] generateKey() {
        byte[] k = new byte[KEY_BYTES];
        random.nextBytes(k);
        return k;
    }

    /** 按域标签派生密钥（长度固定 32 字节）。 */
    public static byte[] deriveKey(byte[] seed, String domainTag) {
        return derive(seed, domainTag, KEY_BYTES);
    }

    // ------------------------------------------------------------------
    // AES-256-GCM
    // ------------------------------------------------------------------

    /**
     * 产生下一个唯一 nonce（4 字节随机前缀 + 8 字节单调计数器）。
     * 同实例内绝不重复；若检测到重复（计数器溢出/前缀冲突）直接抛错。
     */
    public synchronized byte[] nextNonce() {
        for (int attempt = 0; attempt < 2; attempt++) {
            if (nonceCounter == Long.MAX_VALUE) {
                // 极端情况：换随机前缀并重置计数器（仍保证不重复）
                random.nextBytes(noncePrefix);
                nonceCounter = 0L;
            }
            long counter = nonceCounter++;
            byte[] nonce = new byte[NONCE_BYTES];
            System.arraycopy(noncePrefix, 0, nonce, 0, 4);
            for (int i = 0; i < 8; i++) {
                nonce[4 + i] = (byte) (counter >>> (8 * (7 - i)));
            }
            String id = hex(nonce);
            if (!issuedNonces.containsKey(id)) {
                issuedNonces.put(id, Boolean.TRUE);
                if (issuedNonces.size() > MAX_NONCE_ENTRIES) {
                    Iterator<String> it = issuedNonces.keySet().iterator();
                    it.next();
                    it.remove();
                }
                return nonce;
            }
        }
        throw new KxCryptoException(AUTH_FAILED, "nonce 生成重复");
    }

    /** 使用当前密钥加密，AAD 可为 null。 */
    public byte[] encrypt(byte[] plaintext, byte[] aad) {
        KeyEntry cur = current();
        return encryptWith(cur, plaintext, aad);
    }

    /** 使用显式密钥加密（keyId 记为 0，仅用于测试/独立调用）。 */
    public byte[] encrypt(byte[] key, byte[] plaintext, byte[] aad) {
        checkKey(key);
        return encryptWith(new KeyEntry(0, key), plaintext, aad);
    }

    private byte[] encryptWith(KeyEntry entry, byte[] plaintext, byte[] aad) {
        if (plaintext == null) {
            throw new IllegalArgumentException("明文不能为空");
        }
        byte[] nonce = nextNonce();
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(entry.key, "AES"),
                    new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            byte[] ct = cipher.doFinal(plaintext);
            byte[] env = new byte[HEADER_BYTES + ct.length];
            env[0] = (byte) (entry.id >>> 8);
            env[1] = (byte) entry.id;
            System.arraycopy(nonce, 0, env, 2, NONCE_BYTES);
            System.arraycopy(ct, 0, env, HEADER_BYTES, ct.length);
            return env;
        } catch (GeneralSecurityException e) {
            throw new KxCryptoException(AUTH_FAILED, "GCM 加密失败", e);
        }
    }

    /** 使用当前或保留的历史密钥解密（按信封 keyId 选择）。 */
    public byte[] decrypt(byte[] envelope, byte[] aad) {
        int keyId = readKeyId(envelope);
        KeyEntry entry = keyById(keyId);
        if (entry == null) {
            throw new KxCryptoException(AUTH_FAILED, "未知 keyId");
        }
        return decryptWith(entry, envelope, aad);
    }

    /** 使用显式密钥解密（信封 keyId 必须为 0）。 */
    public byte[] decrypt(byte[] key, byte[] envelope, byte[] aad) {
        checkKey(key);
        if (readKeyId(envelope) != 0) {
            throw new KxCryptoException(AUTH_FAILED, "keyId 不匹配显式密钥");
        }
        return decryptWith(new KeyEntry(0, key), envelope, aad);
    }

    private byte[] decryptWith(KeyEntry entry, byte[] envelope, byte[] aad) {
        if (envelope == null || envelope.length < HEADER_BYTES + TAG_BYTES) {
            throw new KxCryptoException(AUTH_FAILED, "信封长度非法");
        }
        byte[] nonce = new byte[NONCE_BYTES];
        System.arraycopy(envelope, 2, nonce, 0, NONCE_BYTES);
        String nonceId = hex(nonce);
        int ctLen = envelope.length - HEADER_BYTES;
        byte[] ct = new byte[ctLen];
        System.arraycopy(envelope, HEADER_BYTES, ct, 0, ctLen);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(entry.key, "AES"),
                    new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            byte[] plain = cipher.doFinal(ct);
            // 先认证再生效：认证失败一律 AUTH_FAILED；认证通过后才做重放检查，
            // 避免把「篡改过的旧 nonce」误报为 REPLAY。
            synchronized (this) {
                if (acceptedNonces.containsKey(nonceId)) {
                    throw new KxCryptoException(REPLAY_REJECTED, "nonce 重放");
                }
                acceptedNonces.put(nonceId, Long.valueOf(System.currentTimeMillis()));
                pruneAcceptedNonces();
            }
            return plain;
        } catch (GeneralSecurityException e) {
            // 认证失败统一为 AUTH_FAILED，不区分 tag/tag 长度/结构错误
            throw new KxCryptoException(AUTH_FAILED, "GCM 认证失败", e);
        }
    }

    private void pruneAcceptedNonces() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, Long>> it = acceptedNonces.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Long> e = it.next();
            if (now - e.getValue().longValue() > replayWindowMillis) {
                it.remove();
            } else if (acceptedNonces.size() > MAX_NONCE_ENTRIES) {
                it.remove();
            }
        }
    }

    // ------------------------------------------------------------------
    // HMAC-SHA256 / CMAC
    // ------------------------------------------------------------------

    public byte[] hmac(byte[] key, byte[] data) {
        if (key == null || data == null) {
            throw new IllegalArgumentException("HMAC 参数不能为空");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new KxCryptoException("HMAC_FAILED", e.getMessage(), e);
        }
    }

    public boolean hmacVerify(byte[] key, byte[] data, byte[] expected) {
        if (expected == null) {
            return false;
        }
        return constantTimeEquals(hmac(key, data), expected);
    }

    /**
     * AES-CMAC 不在 JDK 内提供，且禁止自创密码学构造，因此明确标注 UNSUPPORTED。
     */
    public byte[] cmac(byte[] key, byte[] data) {
        throw new KxCryptoException(UNSUPPORTED,
                "AES-CMAC 不在 JDK 内，且不允许自行拼凑替代构造");
    }

    // ------------------------------------------------------------------
    // 密钥轮换与查询
    // ------------------------------------------------------------------

    /** 轮换到新密钥；旧密钥保留（最多 maxRetainedKeys 代）用于解密历史数据。 */
    public synchronized void rotate() {
        byte[] old = current().key;
        int newId = currentKeyId + 1;
        byte[] next = derive(old, "kx-rotate-" + newId, KEY_BYTES);
        keys.add(new KeyEntry(newId, next));
        currentKeyId = newId;
        while (keys.size() > maxRetainedKeys) {
            keys.remove(0);
        }
    }

    public synchronized int currentKeyId() {
        return currentKeyId;
    }

    public synchronized int retainedKeyCount() {
        return keys.size();
    }

    /** 已接受 nonce 数量（供报告）。 */
    public synchronized int acceptedNonceCount() {
        return acceptedNonces.size();
    }

    private synchronized KeyEntry current() {
        return keys.get(keys.size() - 1);
    }

    private synchronized KeyEntry keyById(int id) {
        for (KeyEntry e : keys) {
            if (e.id == id) {
                return e;
            }
        }
        return null;
    }

    private int readKeyId(byte[] envelope) {
        if (envelope == null || envelope.length < HEADER_BYTES + TAG_BYTES) {
            throw new KxCryptoException(AUTH_FAILED, "信封长度非法");
        }
        return ((envelope[0] & 0xFF) << 8) | (envelope[1] & 0xFF);
    }

    private static void checkKey(byte[] key) {
        if (key == null || key.length != KEY_BYTES) {
            throw new IllegalArgumentException("AES-256 密钥必须为 32 字节");
        }
    }

    /** 常量时间比较（避免按字节短路的信息泄漏）。 */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
