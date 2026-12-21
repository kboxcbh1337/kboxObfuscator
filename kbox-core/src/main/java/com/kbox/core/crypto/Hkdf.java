package com.kbox.core.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.util.Arrays;

/**
 * NextGen1219 Crypto Engine: RFC 5869 HKDF-SHA256.
 *
 * <p>The existing runtime HardwareKeyRing.hkdfSha256 documents that its extract
 * step is a NON-RFC construction. That is fine for a private KDF domain but must
 * not be labelled RFC 5869. This class implements the standard exactly, so new
 * key material can be derived in an interoperable and testable way (the unit
 * test uses RFC 5869 Appendix A vectors).
 *
 * <p>JDK 8 compatible: only javax.crypto.Mac / HmacSHA256.
 */
public final class Hkdf {

    private static final String MAC = "HmacSHA256";
    public static final int HASH_LEN = 32;

    private Hkdf() {}
    /**
     * RFC 5869 extract-then-expand.
     *
     * @param ikm  input keying material (may be empty, not null)
     * @param salt optional salt; null or empty means a zero-filled salt
     * @param info context/application info (may be empty)
     * @param len  output length in bytes (1..255*32)
     */
    public static byte[] derive(byte[] ikm, byte[] salt, byte[] info, int len) {
        if (ikm == null) throw new IllegalArgumentException("ikm must not be null");
        if (len <= 0 || len > 255 * HASH_LEN) {
            throw new IllegalArgumentException("len out of range: " + len);
        }
        byte[] prk = extract(ikm, salt);
        try {
            return expand(prk, info, len);
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    /** RFC 5869 section 2.2: PRK = HMAC(salt, IKM); absent salt => 32 zero bytes. */
    public static byte[] extract(byte[] ikm, byte[] salt) {
        byte[] realSalt = (salt == null || salt.length == 0) ? new byte[HASH_LEN] : salt;
        try {
            Mac mac = Mac.getInstance(MAC);
            mac.init(new SecretKeySpec(realSalt, MAC));
            return mac.doFinal(ikm);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }
    /** RFC 5869 section 2.3: T(i) = HMAC(PRK, T(i-1) || info || i). */
    public static byte[] expand(byte[] prk, byte[] info, int len) {
        if (prk == null || prk.length < HASH_LEN) {
            throw new IllegalArgumentException("prk must be at least 32 bytes");
        }
        if (len <= 0 || len > 255 * HASH_LEN) {
            throw new IllegalArgumentException("len out of range: " + len);
        }
        byte[] realInfo = info == null ? new byte[0] : info;
        ByteArrayOutputStream out = new ByteArrayOutputStream(len);
        byte[] block = new byte[0];
        for (int i = 1; out.size() < len; i++) {
            try {
                Mac mac = Mac.getInstance(MAC);
                mac.init(new SecretKeySpec(prk, MAC));
                mac.update(block);
                mac.update(realInfo);
                mac.update((byte) i);
                block = mac.doFinal();
            } catch (java.security.GeneralSecurityException e) {
                throw new IllegalStateException("HmacSHA256 unavailable", e);
            }
            int take = Math.min(block.length, len - out.size());
            out.write(block, 0, take);
        }
        byte[] result = out.toByteArray();
        Arrays.fill(block, (byte) 0);
        return result;
    }
}