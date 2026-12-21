package com.kbox.runtime;

import com.kbox.core.BuildStateScope;
import com.kbox.core.ProtectionPipeline;
import org.junit.Test;

import java.util.Arrays;
import java.util.zip.Deflater;

import static org.junit.Assert.*;

/**
 * Regression tests for the authenticated KBNL container and ChaCha20-Poly1305.
 *
 * <p>Covers the RFC 8439 §2.8.2 AEAD test vector, v2 seal/open round trips,
 * tamper detection (ciphertext, tag, header fields, truncation, wrong key) and
 * legacy v1 read compatibility.
 */
public class KbnlAeadRegressionTest {

    private static final byte[] RFC_KEY = hex(
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
    private static final byte[] RFC_NONCE = hex("070000004041424344454647");
    private static final byte[] RFC_AAD = hex("50515253c0c1c2c3c4c5c6c7");
    private static final byte[] RFC_PLAINTEXT = (
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip " +
            "for the future, sunscreen would be it.").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] RFC_CIPHERTEXT = hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
            "3ff4def08e4b7a9de576d26586cec64b6116");
    private static final byte[] RFC_TAG = hex("1ae10b594f09e26a7e902ecbd0600691");

    @Test public void rfc8439AeadVectorMatches() {
        byte[] ct = new byte[RFC_PLAINTEXT.length];
        byte[] tag = new byte[ChaCha20Poly1305.TAG_LEN];
        ChaCha20Poly1305.seal(RFC_KEY, RFC_NONCE, RFC_AAD, 0, RFC_AAD.length,
                RFC_PLAINTEXT, 0, RFC_PLAINTEXT.length, ct, 0, tag, 0);
        assertArrayEquals(RFC_CIPHERTEXT, ct);
        assertArrayEquals(RFC_TAG, tag);

        byte[] pt = new byte[RFC_PLAINTEXT.length];
        assertTrue(ChaCha20Poly1305.open(RFC_KEY, RFC_NONCE, RFC_AAD, 0, RFC_AAD.length,
                ct, 0, ct.length, tag, 0, pt, 0));
        assertArrayEquals(RFC_PLAINTEXT, pt);

        // Any single-bit change in the tag must fail and must not write plaintext.
        tag[0] ^= 1;
        byte[] untouched = new byte[RFC_PLAINTEXT.length];
        Arrays.fill(untouched, (byte) 0x5A);
        assertFalse(ChaCha20Poly1305.open(RFC_KEY, RFC_NONCE, RFC_AAD, 0, RFC_AAD.length,
                ct, 0, ct.length, tag, 0, untouched, 0));
        byte[] expectedUntouched = new byte[RFC_PLAINTEXT.length];
        Arrays.fill(expectedUntouched, (byte) 0x5A);
        assertArrayEquals(expectedUntouched, untouched);
    }

    @Test public void v2BlobRoundTripIsAuthenticatedAndBounded() {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                HardwareKeyRing.attachBuildSeed(fixedSeed());
                byte[] raw = new byte[64 * 1024];
                for (int i = 0; i < raw.length; i++) raw[i] = (byte) (i * 31 + 7);
                byte[] compressed = deflate(raw);
                byte[] salt = sequential(32, 1);
                byte[] nonce = sequential(12, 2);
                int domainTag = 0x12345678;
                byte[] key = KbnlKey.derive(domainTag, salt);

                byte[] blob = KbnlCodec.seal(key, nonce, salt, domainTag, compressed, raw.length);
                assertTrue("v2 magic must be recognised", KbnlKey.isKbnlAead(blob, 0));
                assertFalse("v2 blob must not be mistaken for legacy v1", KbnlKey.isKbnl(blob, 0));
                assertEquals(KbnlCodec.AEAD_HEADER_LEN + compressed.length + KbnlCodec.TAG_LEN, blob.length);

                KbnlCodec.Opened opened = KbnlCodec.open(blob);
                assertEquals(KbnlCodec.AEAD_VERSION, opened.version);
                assertEquals(domainTag, opened.domainTag);
                assertArrayEquals(raw, opened.payload);

                // Ciphertext tamper: every sampled byte must fail authentication.
                for (int i : new int[]{0, compressed.length / 2, compressed.length - 1}) {
                    byte[] tampered = blob.clone();
                    tampered[KbnlCodec.AEAD_HEADER_LEN + i] ^= 0x01;
                    assertOpenFails(tampered, "ciphertext byte " + i);
                }
                // Tag tamper.
                byte[] badTag = blob.clone();
                badTag[badTag.length - 1] ^= 0x80;
                assertOpenFails(badTag, "tag");
                // Header fields that drive decryption must be covered by AAD.
                for (int i : new int[]{8, 20, 40, 44, 60, 64, 68}) {
                    byte[] tampered = blob.clone();
                    tampered[i] ^= 0x01;
                    assertOpenFails(tampered, "header byte " + i);
                }
                // Truncation / appended trailing bytes.
                assertOpenFails(Arrays.copyOf(blob, blob.length - 1), "truncated");
                byte[] extended = Arrays.copyOf(blob, blob.length + 1);
                assertOpenFails(extended, "trailing byte");
                // Wrong key (different domain tag) must fail: seal with a different
                // tag, splice its domainTag into a copy of our blob (tag still from
                // our key), so open derives the wrong key.
                byte[] otherKey = KbnlKey.derive(0x0BADBEEF, salt);
                byte[] other = KbnlCodec.seal(otherKey, nonce, salt, 0x0BADBEEF, compressed, raw.length);
                byte[] swapped = blob.clone();
                System.arraycopy(other, 68, swapped, 68, 4); // splice another domainTag, keep own MAC
                assertOpenFails(swapped, "cross-domain splice");
            }
        }
    }

    @Test public void legacyV1BlobStillLoads() {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope scope = new BuildStateScope()) {
                HardwareKeyRing.attachBuildSeed(fixedSeed());
                byte[] raw = "legacy native payload".getBytes(java.nio.charset.StandardCharsets.UTF_8);
                byte[] compressed = deflate(raw);
                byte[] salt = sequential(32, 9);
                byte[] nonce = sequential(12, 10);
                int domainTag = 0x0A0B0C0D;
                byte[] key = KbnlKey.derive(domainTag, salt);
                byte[] cipher = ChaCha20.process(key, nonce, 0L, compressed);

                byte[] blob = new byte[KbnlCodec.LEGACY_HEADER_LEN + cipher.length];
                for (int i = 0; i < 4; i++) blob[i] = KbnlKey.kbnlMagicByte(i);
                System.arraycopy(salt, 0, blob, 4, 32);
                System.arraycopy(nonce, 0, blob, 36, 12);
                putIntLE(blob, 56, compressed.length);
                putIntLE(blob, 60, raw.length);
                putIntLE(blob, 64, domainTag);
                System.arraycopy(cipher, 0, blob, 68, cipher.length);

                KbnlCodec.Opened opened = KbnlCodec.open(blob);
                assertEquals(1, opened.version);
                assertEquals(domainTag, opened.domainTag);
                assertArrayEquals(raw, opened.payload);
            }
        }
    }

    private static void assertOpenFails(byte[] blob, String what) {
        try {
            KbnlCodec.open(blob);
            fail("expected container open to fail for " + what);
        } catch (RuntimeException expected) {
            // expected: authentication / length failure
        }
    }

    private static byte[] fixedSeed() {
        byte[] s = new byte[32];
        Arrays.fill(s, (byte) 0x42);
        return s;
    }

    private static byte[] sequential(int len, int start) {
        byte[] b = new byte[len];
        for (int i = 0; i < len; i++) b[i] = (byte) (start + i);
        return b;
    }

    private static byte[] deflate(byte[] data) {
        Deflater d = new Deflater(Deflater.BEST_COMPRESSION, true);
        d.setInput(data);
        d.finish();
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = d.deflate(buf)) > 0) out.write(buf, 0, n);
        d.end();
        return out.toByteArray();
    }

    private static void putIntLE(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
