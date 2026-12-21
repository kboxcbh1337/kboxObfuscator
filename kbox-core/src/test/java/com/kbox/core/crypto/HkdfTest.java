package com.kbox.core.crypto;

import org.junit.Test;

import static org.junit.Assert.*;

/**
 * NextGen1219 Crypto Engine: RFC 5869 HKDF-SHA256 must match the published
 * test vectors byte-for-byte, and reject invalid parameters.
 */
public class HkdfTest {

    private static byte[] hex(String s) {
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }
    /** RFC 5869 Appendix A.1 (SHA-256, basic). */
    @Test public void rfc5869Case1Vector() {
        byte[] ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = hex("000102030405060708090a0b0c");
        byte[] info = hex("f0f1f2f3f4f5f6f7f8f9");
        byte[] okm = Hkdf.derive(ikm, salt, info, 42);
        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                + "34007208d5b887185865",
                toHex(okm));
    }

    /** RFC 5869 Appendix A.2 (SHA-256, longer inputs/outputs). */
    @Test public void rfc5869Case2Vector() {
        byte[] ikm = hex("000102030405060708090a0b0c0d0e0f"
                + "101112131415161718191a1b1c1d1e1f"
                + "202122232425262728292a2b2c2d2e2f"
                + "303132333435363738393a3b3c3d3e3f"
                + "404142434445464748494a4b4c4d4e4f");
        byte[] salt = hex("606162636465666768696a6b6c6d6e6f"
                + "707172737475767778797a7b7c7d7e7f"
                + "808182838485868788898a8b8c8d8e8f"
                + "909192939495969798999a9b9c9d9e9f"
                + "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf");
        byte[] info = hex("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
                + "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
                + "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
                + "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
                + "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        byte[] okm = Hkdf.derive(ikm, salt, info, 82);
        assertEquals("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
                + "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
                + "cc30c58179ec3e87c14c01d5c1f3434f1d87",
                toHex(okm));
    }
    /** RFC 5869 Appendix A.3: zero-length salt/info. */
    @Test public void rfc5869Case3EmptySaltAndInfo() {
        byte[] ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] okm = Hkdf.derive(ikm, new byte[0], new byte[0], 42);
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                + "9d201395faa4b61a96c8",
                toHex(okm));
    }

    @Test public void nullSaltBehavesAsZeroSalt() {
        byte[] ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        assertArrayEquals(Hkdf.derive(ikm, new byte[0], null, 32),
                Hkdf.derive(ikm, null, null, 32));
    }

    @Test public void extractProducesHmacBasedPrk() {
        byte[] ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = hex("000102030405060708090a0b0c");
        byte[] prk = Hkdf.extract(ikm, salt);
        assertEquals(32, prk.length);
        assertEquals("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                toHex(prk));
    }

    @Test public void rejectsInvalidLengths() {
        byte[] ikm = new byte[16];
        try { Hkdf.derive(ikm, null, null, 0); fail("len 0"); }
        catch (IllegalArgumentException expected) { }
        try { Hkdf.derive(ikm, null, null, 255 * 32 + 1); fail("len too large"); }
        catch (IllegalArgumentException expected) { }
        try { Hkdf.derive(null, null, null, 32); fail("null ikm"); }
        catch (IllegalArgumentException expected) { }
    }

    @Test public void longOutputIsPrefixStable() {
        byte[] ikm = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = hex("000102030405060708090a0b0c");
        byte[] info = hex("f0f1f2f3f4f5f6f7f8f9");
        byte[] shortOut = Hkdf.derive(ikm, salt, info, 42);
        byte[] longOut = Hkdf.derive(ikm, salt, info, 96);
        for (int i = 0; i < shortOut.length; i++) {
            assertEquals("prefix must match at " + i, shortOut[i], longOut[i]);
        }
    }
}