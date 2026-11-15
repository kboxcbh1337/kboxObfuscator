package com.kbox.core.aeg;

import com.kbox.runtime.ChaCha20;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * AEG 的加密原语：ChaCha20（RFC 8439）+ HMAC-SHA256（先加密后认证）。
 *
 * <p>选择 ChaCha20 而不是 AES-GCM 的原因：JVM 侧必须在 HotSpot 内用纯 C++
 * 解密，ChaCha20 的逐块实现无需外部加密库、且与现有 native 组件同源（
 * {@code kbox_vmp_crypto.c}），跨 JDK 8–27 的平台差异最小。安全性上
 * "ChaCha20 + HMAC-SHA256" 属标准 Encrypt-then-MAC 构造，提供机密性与
 * 完整性；但与 AES-GCM 相比不是单遍 AEAD，需如实说明。
 */
public final class AegCrypto {

    private AegCrypto() {
    }

    private static final SecureRandom RNG = new SecureRandom();

    public static byte[] random(int n) {
        byte[] b = new byte[n];
        RNG.nextBytes(b);
        return b;
    }

    public static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (byte[] p : parts) {
                if (p != null) {
                    md.update(p);
                }
            }
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[]... parts) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            for (byte[] p : parts) {
                if (p != null) {
                    mac.update(p);
                }
            }
            return mac.doFinal();
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** ChaCha20 加解密（同一操作）。nonce 12B、counter 从 0 起。 */
    public static byte[] chacha20(byte[] key, byte[] nonce, byte[] data) {
        byte[] out = new byte[data.length];
        ChaCha20.process(key, nonce, 0L, data, 0, out, 0, data.length);
        return out;
    }

    /** 从主密钥派生用途隔离的子密钥。 */
    public static byte[] derive(byte[] master, String label) {
        return sha256(master, label.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * 遮蔽主密钥（仅提高静态分析成本，不提供保密性保证）。
     * blob = master XOR sha256("KBXA-key" || seed)
     */
    public static byte[] sealKey(byte[] master, byte[] seed) {
        byte[] mask = sha256("KBXA-key".getBytes(StandardCharsets.UTF_8), seed);
        byte[] out = new byte[master.length];
        for (int i = 0; i < master.length; i++) {
            out[i] = (byte) (master[i] ^ mask[i]);
        }
        return out;
    }

    public static byte[] unsealKey(byte[] blob, byte[] seed) {
        return sealKey(blob, seed);
    }

    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int d = 0;
        for (int i = 0; i < a.length; i++) {
            d |= (a[i] ^ b[i]);
        }
        return d == 0;
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += (p == null ? 0 : p.length);
        }
        byte[] out = new byte[n];
        int o = 0;
        for (byte[] p : parts) {
            if (p != null) {
                System.arraycopy(p, 0, out, o, p.length);
                o += p.length;
            }
        }
        return out;
    }
}
