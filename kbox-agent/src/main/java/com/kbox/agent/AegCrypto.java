package com.kbox.agent;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * 自包含加密原语（SHA-256 / HMAC-SHA256 / ChaCha20），仅依赖 JDK 8 API。
 *
 * <p>刻意不引用 kbox-core 的同类实现：agent 会被内嵌进被保护 jar，必须能在
 * 目标机器上独立运行（包括只带 JRE 的 Java 8 环境）。
 */
final class AegCrypto {

    private AegCrypto() {
    }

    private static final int[] SIGMA = {
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
    };

    static byte[] sha256(byte[]... parts) {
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

    static byte[] hmacSha256(byte[] key, byte[]... parts) {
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

    /** ChaCha20（RFC 8439，12B nonce，counter 从 0 起）。加解密同一操作。 */
    static byte[] chacha20(byte[] key, byte[] nonce, byte[] in) {
        byte[] out = new byte[in.length];
        int[] state = new int[16];
        int[] block = new int[16];
        byte[] ks = new byte[64];
        state[0] = SIGMA[0];
        state[1] = SIGMA[1];
        state[2] = SIGMA[2];
        state[3] = SIGMA[3];
        for (int i = 0; i < 8; i++) {
            state[4 + i] = leInt(key, i * 4);
        }
        state[12] = 0;
        state[13] = leInt(nonce, 0);
        state[14] = leInt(nonce, 4);
        state[15] = leInt(nonce, 8);

        int pos = 0;
        int len = in.length;
        while (len > 0) {
            System.arraycopy(state, 0, block, 0, 16);
            for (int i = 0; i < 20; i += 2) {
                qr(block, 0, 4, 8, 12);
                qr(block, 1, 5, 9, 13);
                qr(block, 2, 6, 10, 14);
                qr(block, 3, 7, 11, 15);
                qr(block, 0, 5, 10, 15);
                qr(block, 1, 6, 11, 12);
                qr(block, 2, 7, 8, 13);
                qr(block, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                block[i] += state[i];
            }
            for (int i = 0; i < 16; i++) {
                ks[i * 4] = (byte) block[i];
                ks[i * 4 + 1] = (byte) (block[i] >>> 8);
                ks[i * 4 + 2] = (byte) (block[i] >>> 16);
                ks[i * 4 + 3] = (byte) (block[i] >>> 24);
            }
            int n = Math.min(64, len);
            for (int i = 0; i < n; i++) {
                out[pos + i] = (byte) (in[pos + i] ^ ks[i]);
            }
            pos += n;
            len -= n;
            if (++state[12] == 0) {
                state[13]++;
            }
        }
        return out;
    }

    private static void qr(int[] v, int a, int b, int c, int d) {
        v[a] += v[b]; v[d] = rotl(v[d] ^ v[a], 16);
        v[c] += v[d]; v[b] = rotl(v[b] ^ v[c], 12);
        v[a] += v[b]; v[d] = rotl(v[d] ^ v[a], 8);
        v[c] += v[d]; v[b] = rotl(v[b] ^ v[c], 7);
    }

    private static int rotl(int x, int n) {
        return (x << n) | (x >>> (32 - n));
    }

    private static int leInt(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    static boolean ctEquals(byte[] a, byte[] b) {
        if (a == null || b == null || a.length != b.length) {
            return false;
        }
        int d = 0;
        for (int i = 0; i < a.length; i++) {
            d |= (a[i] ^ b[i]);
        }
        return d == 0;
    }

    static void wipe(byte[] b) {
        if (b != null) {
            java.util.Arrays.fill(b, (byte) 0);
        }
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * AAD 必须与保护器 {@code AegFormat.aad} 完全一致：
     * {@code "KBXA|cls|name|desc|len"}（UTF-8）。
     */
    static byte[] aad(String cls, String name, String desc, int plainLen) {
        return utf8("KBXA|" + cls + "|" + name + "|" + desc + "|" + plainLen);
    }
}
