package com.kbox.runtime;

/**
 * ChaCha20-Poly1305 AEAD (RFC 8439) for KBox's authenticated native blob
 * containers ({@code native.bin} / {@code jnic.bin} / {@code vmp.bin} /
 * {@code native-crypto.bin} / packed user libraries).
 *
 * <p>Self-contained and JDK 8 compatible: uses the existing {@link ChaCha20}
 * keystream for encryption and an embedded Poly1305 MAC. The one-time
 * Poly1305 key is the first 32 bytes of the ChaCha20 block at counter 0, while
 * the payload is encrypted with the same key/nonce starting at counter 1 (RFC
 * 8439 §2.8). The tag authenticates the container header as AAD together with
 * the ciphertext, so header fields that drive decryption (salt, nonce, domain
 * tag, lengths) are tamper-evident as well.
 *
 * <p>The tag is verified in constant time before any decryption happens, so a
 * wrong key, modified ciphertext, modified header or truncation fails closed
 * without exposing plaintext to the inflater.
 */
public final class ChaCha20Poly1305 {

    public static final int KEY_LEN = 32;
    public static final int NONCE_LEN = 12;
    public static final int TAG_LEN = 16;

    private ChaCha20Poly1305() {}

    /**
     * Encrypts {@code plaintext[ptOff .. ptOff+ptLen)} into
     * {@code ciphertext[ctOff .. ctOff+ptLen)} and writes the 16-byte tag over
     * {@code aad[aadOff .. aadOff+aadLen) || ciphertext} to {@code tag[tagOff]}.
     */
    public static void seal(byte[] key, byte[] nonce,
                            byte[] aad, int aadOff, int aadLen,
                            byte[] plaintext, int ptOff, int ptLen,
                            byte[] ciphertext, int ctOff,
                            byte[] tag, int tagOff) {
        if (key == null || key.length != KEY_LEN) throw new IllegalArgumentException("key must be 32 bytes");
        if (nonce == null || nonce.length != NONCE_LEN) throw new IllegalArgumentException("nonce must be 12 bytes");
        if (tag == null || tag.length - tagOff < TAG_LEN) throw new IllegalArgumentException("tag buffer too small");
        if (aadLen < 0 || ptLen < 0) throw new IllegalArgumentException("negative length");
        if (aadLen > 0 && (aad == null || aadOff < 0 || aadOff + aadLen > aad.length)) throw new IllegalArgumentException("aad out of range");
        if (ptLen > 0 && (plaintext == null || ciphertext == null
                || ptOff < 0 || ptOff + ptLen > plaintext.length
                || ctOff < 0 || ctOff + ptLen > ciphertext.length)) throw new IllegalArgumentException("data out of range");

        byte[] polyKey = oneTimeKey(key, nonce);
        try {
            ChaCha20.process(key, nonce, 1L, plaintext, ptOff, ciphertext, ctOff, ptLen);
            poly1305(polyKey, aad, aadOff, aadLen, ciphertext, ctOff, ptLen, tag, tagOff);
        } finally {
            java.util.Arrays.fill(polyKey, (byte) 0);
        }
    }

    /**
     * Verifies the tag in constant time and, only on success, decrypts
     * {@code ciphertext[ctOff .. ctOff+ctLen)} into {@code plaintext[ptOff ..]}.
     *
     * @return true when the tag matches and plaintext was written; false when
     *         authentication failed (plaintext is left untouched).
     */
    public static boolean open(byte[] key, byte[] nonce,
                               byte[] aad, int aadOff, int aadLen,
                               byte[] ciphertext, int ctOff, int ctLen,
                               byte[] tag, int tagOff,
                               byte[] plaintext, int ptOff) {
        if (key == null || key.length != KEY_LEN) return false;
        if (nonce == null || nonce.length != NONCE_LEN) return false;
        if (tag == null || tagOff < 0 || tagOff + TAG_LEN > tag.length) return false;
        if (aadLen < 0 || ctLen < 0) return false;
        if (aadLen > 0 && (aad == null || aadOff < 0 || aadOff + aadLen > aad.length)) return false;
        if (ctLen > 0 && (ciphertext == null || ctOff < 0 || ctOff + ctLen > ciphertext.length
                || plaintext == null || ptOff < 0 || ptOff + ctLen > plaintext.length)) return false;

        byte[] polyKey = oneTimeKey(key, nonce);
        byte[] expected = new byte[TAG_LEN];
        boolean ok;
        try {
            poly1305(polyKey, aad, aadOff, aadLen, ciphertext, ctOff, ctLen, expected, 0);
            ok = constantTimeEquals(expected, tag, tagOff);
        } finally {
            java.util.Arrays.fill(polyKey, (byte) 0);
            java.util.Arrays.fill(expected, (byte) 0);
        }
        if (!ok) return false;
        ChaCha20.process(key, nonce, 1L, ciphertext, ctOff, plaintext, ptOff, ctLen);
        return true;
    }

    /** Poly1305 one-time key = first 32 bytes of ChaCha20 block at counter 0. */
    private static byte[] oneTimeKey(byte[] key, byte[] nonce) {
        byte[] zeros = new byte[32];
        return ChaCha20.process(key, nonce, 0L, zeros);
    }

    private static boolean constantTimeEquals(byte[] expected, byte[] actual, int actualOff) {
        int diff = 0;
        for (int i = 0; i < TAG_LEN; i++) {
            diff |= (expected[i] ^ actual[actualOff + i]);
        }
        return diff == 0;
    }

    // ------------------------------------------------------------------
    // Poly1305 (RFC 8439 §2.5), 26-bit limbs, self-contained
    // ------------------------------------------------------------------

    private static void poly1305(byte[] otk,
                                 byte[] aad, int aadOff, int aadLen,
                                 byte[] ct, int ctOff, int ctLen,
                                 byte[] tag, int tagOff) {
        PolyState st = new PolyState(otk);
        st.update(aad, aadOff, aadLen);
        st.updateZeros((16 - (aadLen & 15)) & 15);
        st.update(ct, ctOff, ctLen);
        st.updateZeros((16 - (ctLen & 15)) & 15);
        byte[] lengths = new byte[16];
        putLe64(lengths, 0, aadLen);
        putLe64(lengths, 8, ctLen);
        st.update(lengths, 0, 16);
        st.finish(tag, tagOff, otk);
    }

    private static final byte[] ZEROS = new byte[16];

    private static final class PolyState {
        private final long r0, r1, r2, r3, r4;
        private long h0, h1, h2, h3, h4;
        private final byte[] buf = new byte[16];
        private int leftover;

        PolyState(byte[] otk) {
            r0 = le32(otk, 0) & 0x3ffffffL;
            r1 = (le32(otk, 3) >>> 2) & 0x3ffff03L;
            r2 = (le32(otk, 6) >>> 4) & 0x3ffc0ffL;
            r3 = (le32(otk, 9) >>> 6) & 0x3f03fffL;
            r4 = (le32(otk, 12) >>> 8) & 0x00fffffL;
        }

        void update(byte[] m, int off, int len) {
            if (len <= 0) return;
            if (leftover > 0) {
                int want = 16 - leftover;
                int take = len < want ? len : want;
                System.arraycopy(m, off, buf, leftover, take);
                off += take;
                len -= take;
                leftover += take;
                if (leftover == 16) {
                    block(buf, 0, true);
                    leftover = 0;
                }
            }
            while (len >= 16) {
                block(m, off, true);
                off += 16;
                len -= 16;
            }
            if (len > 0) {
                System.arraycopy(m, off, buf, 0, len);
                leftover = len;
            }
        }

        void updateZeros(int n) {
            while (n > 0) {
                int take = n < 16 ? n : 16;
                update(ZEROS, 0, take);
                n -= take;
            }
        }

        private void block(byte[] m, int off, boolean full) {
            long h0 = this.h0, h1 = this.h1, h2 = this.h2, h3 = this.h3, h4 = this.h4;

            h0 += le32(m, off) & 0x3ffffffL;
            h1 += (le32(m, off + 3) >>> 2) & 0x3ffffffL;
            h2 += (le32(m, off + 6) >>> 4) & 0x3ffffffL;
            h3 += (le32(m, off + 9) >>> 6) & 0x3ffffffL;
            h4 += (le32(m, off + 12) >>> 8) | (full ? (1L << 24) : 0L);

            long s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
            long d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            long d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            long d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            long d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            long d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

            long c;
            c = d0 >>> 26; h0 = d0 & 0x3ffffffL;
            d1 += c; c = d1 >>> 26; h1 = d1 & 0x3ffffffL;
            d2 += c; c = d2 >>> 26; h2 = d2 & 0x3ffffffL;
            d3 += c; c = d3 >>> 26; h3 = d3 & 0x3ffffffL;
            d4 += c; c = d4 >>> 26; h4 = d4 & 0x3ffffffL;
            h0 += c * 5;
            c = h0 >>> 26; h0 &= 0x3ffffffL;
            h1 += c;

            this.h0 = h0; this.h1 = h1; this.h2 = h2; this.h3 = h3; this.h4 = h4;
        }

        void finish(byte[] tag, int tagOff, byte[] otk) {
            if (leftover > 0) {
                buf[leftover] = 1;
                for (int i = leftover + 1; i < 16; i++) buf[i] = 0;
                block(buf, 0, false);
                leftover = 0;
            }

            long c;
            c = h1 >>> 26; h1 &= 0x3ffffffL; h2 += c;
            c = h2 >>> 26; h2 &= 0x3ffffffL; h3 += c;
            c = h3 >>> 26; h3 &= 0x3ffffffL; h4 += c;
            c = h4 >>> 26; h4 &= 0x3ffffffL; h0 += c * 5;
            c = h0 >>> 26; h0 &= 0x3ffffffL; h1 += c;

            long g0 = h0 + 5; c = g0 >>> 26; g0 &= 0x3ffffffL;
            long g1 = h1 + c; c = g1 >>> 26; g1 &= 0x3ffffffL;
            long g2 = h2 + c; c = g2 >>> 26; g2 &= 0x3ffffffL;
            long g3 = h3 + c; c = g3 >>> 26; g3 &= 0x3ffffffL;
            long g4 = h4 + c - (1L << 26);

            long mask = (g4 < 0) ? 0L : -1L;
            h0 = (h0 & ~mask) | (g0 & mask);
            h1 = (h1 & ~mask) | (g1 & mask);
            h2 = (h2 & ~mask) | (g2 & mask);
            h3 = (h3 & ~mask) | (g3 & mask);
            h4 = (h4 & ~mask) | (g4 & mask);

            long f0 = (h0 | (h1 << 26)) & 0xffffffffL;
            long f1 = ((h1 >>> 6) | (h2 << 20)) & 0xffffffffL;
            long f2 = ((h2 >>> 12) | (h3 << 14)) & 0xffffffffL;
            long f3 = ((h3 >>> 18) | (h4 << 8)) & 0xffffffffL;

            long s0 = le32(otk, 16), s1 = le32(otk, 20), s2 = le32(otk, 24), s3 = le32(otk, 28);
            long t;
            t = f0 + s0; f0 = t & 0xffffffffL; long carry = t >>> 32;
            t = f1 + s1 + carry; f1 = t & 0xffffffffL; carry = t >>> 32;
            t = f2 + s2 + carry; f2 = t & 0xffffffffL; carry = t >>> 32;
            t = f3 + s3 + carry; f3 = t & 0xffffffffL;

            putLe32(tag, tagOff, f0);
            putLe32(tag, tagOff + 4, f1);
            putLe32(tag, tagOff + 8, f2);
            putLe32(tag, tagOff + 12, f3);
        }
    }

    private static long le32(byte[] b, int off) {
        return ((long) (b[off] & 0xFF))
                | ((long) (b[off + 1] & 0xFF) << 8)
                | ((long) (b[off + 2] & 0xFF) << 16)
                | ((long) (b[off + 3] & 0xFF) << 24);
    }

    private static void putLe32(byte[] b, int off, long v) {
        b[off]     = (byte) (v & 0xFF);
        b[off + 1] = (byte) ((v >>> 8) & 0xFF);
        b[off + 2] = (byte) ((v >>> 16) & 0xFF);
        b[off + 3] = (byte) ((v >>> 24) & 0xFF);
    }

    private static void putLe64(byte[] b, int off, long v) {
        for (int i = 0; i < 8; i++) {
            b[off + i] = (byte) ((v >>> (8 * i)) & 0xFF);
        }
    }
}
