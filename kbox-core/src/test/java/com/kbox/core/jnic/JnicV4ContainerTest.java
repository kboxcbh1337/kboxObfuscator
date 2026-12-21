package com.kbox.core.jnic;

import org.junit.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.Assert.*;

/**
 * NextGen20261220 - JNIC ISA-4 container tests.
 *
 * <p>Verifies the versioned KJV4 wire format, block decoding, CRC32 block
 * integrity and the documented security boundary: the container is an
 * obfuscation + integrity layer, NOT authenticated encryption. A test that
 * mutates a payload byte and then recomputes the block CRC MUST still decode,
 * proving the format does not claim AEAD properties.</p>
 */
public class JnicV4ContainerTest {

    @Test public void roundTripsPayloadOfEveryBoundaryLength() {
        for (int len : new int[]{0, 1, 2, 63, 64, 65, 127, 128, 129, 130, 1000, 4096}) {
            byte[] raw = new byte[len];
            new Random(0xC0FFEE + len).nextBytes(raw);
            JnicV4Container.Encoded enc = JnicV4Container.encode(raw, 0x1234_5678);
            assertEquals("container length for raw=" + len,
                    JnicV4Container.HEADER_SIZE + len
                            + (len == 0 ? 0 : ((len + 63) / 64) * 4),
                    enc.length());
            assertArrayEquals("decoded payload for raw=" + len, raw,
                    JnicV4Container.decode(enc.container));
        }
    }

    @Test public void headerFieldsAreBigEndianAndMatchSpec() {
        byte[] raw = new byte[]{1, 2, 3, 4, 5};
        JnicV4Container.Encoded enc = JnicV4Container.encode(raw, 0xDEAD_BEEF);
        byte[] c = enc.container;
        assertEquals('K', c[0]); assertEquals('J', c[1]);
        assertEquals('V', c[2]); assertEquals('4', c[3]);
        assertEquals(0, c[4]); assertEquals(4, c[5]);
        assertEquals(0, c[6]); assertEquals(0, c[7]);
        assertEquals(0, c[8]); assertEquals(0, c[9]);
        assertEquals(0, c[10]); assertEquals(5, c[11]);
        assertEquals(0, c[12]); assertEquals(0, c[13]);
        assertEquals(0, c[14]); assertEquals(64, c[15]);
        assertEquals(0, c[16]); assertEquals(0, c[17]);
        assertEquals(0, c[18]); assertEquals(1, c[19]);
        assertEquals(0xDE, c[20] & 0xFF); assertEquals(0xAD, c[21] & 0xFF);
        assertEquals(0xBE, c[22] & 0xFF); assertEquals(0xEF, c[23] & 0xFF);
    }

    @Test public void differentSaltYieldsDifferentContainerButSameDecodedPayload() {
        byte[] raw = new byte[200];
        new Random(7).nextBytes(raw);
        byte[] a = JnicV4Container.encode(raw, 0x1111_1111).container;
        byte[] b = JnicV4Container.encode(raw, 0x2222_2222).container;
        assertFalse("payload must differ under different salt",
                Arrays.equals(Arrays.copyOfRange(a, 24, 24 + raw.length),
                             Arrays.copyOfRange(b, 24, 24 + raw.length)));
        assertArrayEquals(raw, JnicV4Container.decode(a));
        assertArrayEquals(raw, JnicV4Container.decode(b));
    }

    @Test public void sameInputIsDeterministic() {
        byte[] raw = new byte[300];
        new Random(99).nextBytes(raw);
        byte[] a = JnicV4Container.encode(raw, 0x5A5A_5A5A).container;
        byte[] b = JnicV4Container.encode(raw, 0x5A5A_5A5A).container;
        assertArrayEquals("container encoding must be deterministic for a fixed salt", a, b);
    }

    @Test public void rejectsBadMagic() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        c[0] = 'X';
        assertIllegal(() -> JnicV4Container.decode(c), "magic");
    }

    @Test public void rejectsBadVersion() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        c[5] = 3;
        assertIllegal(() -> JnicV4Container.decode(c), "version");
    }

    @Test public void rejectsUnsupportedFlags() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        c[7] = 1;
        assertIllegal(() -> JnicV4Container.decode(c), "flags");
    }

    @Test public void rejectsUnsupportedBlockSize() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        c[15] = 32;
        assertIllegal(() -> JnicV4Container.decode(c), "block size");
    }

    @Test public void rejectsTruncatedHeader() {
        byte[] c = new byte[JnicV4Container.HEADER_SIZE - 1];
        c[0] = 'K'; c[1] = 'J'; c[2] = 'V'; c[3] = '4';
        assertIllegal(() -> JnicV4Container.decode(c), "truncated");
    }

    @Test public void rejectsHeaderLengthMismatch() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        assertTrue(c.length > JnicV4Container.HEADER_SIZE);
        byte[] shorter = Arrays.copyOf(c, c.length - 1);
        assertIllegal(() -> JnicV4Container.decode(shorter), "length mismatch");
    }

    @Test public void rejectsDeclarationHugeRawLengthRatherThanAllocating() {
        byte[] c = JnicV4Container.encode(new byte[]{1, 2, 3}, 1).container;
        c[8] = (byte) 0xFF; c[9] = (byte) 0xFF;
        c[10] = (byte) 0xFF; c[11] = (byte) 0xFF;
        assertIllegal(() -> JnicV4Container.decode(c), "length exceeds");
    }

    @Test public void rejectsBlockCountMismatch() {
        byte[] c = JnicV4Container.encode(new byte[100], 1).container;
        c[19] = 3;
        assertIllegal(() -> JnicV4Container.decode(c), "block count mismatch");
    }

    @Test public void rejectsTamperedCrcOnAnyBlock() {
        byte[] raw = new byte[130];
        new Random(11).nextBytes(raw);
        byte[] c = JnicV4Container.encode(raw, 0xABCD_1234).container;
        int crcOff = JnicV4Container.HEADER_SIZE + raw.length;
        int lastCrcPos = crcOff + 2 * 4 + 3;
        c[lastCrcPos] ^= 0x01;
        assertIllegal(() -> JnicV4Container.decode(c), "CRC mismatch");
    }

    @Test public void rejectsPayloadTamperWithoutRecomputingCrc() {
        byte[] raw = new byte[100];
        new Random(13).nextBytes(raw);
        byte[] c = JnicV4Container.encode(raw, 0x1020_3040).container;
        c[JnicV4Container.HEADER_SIZE + 37] ^= 0x40;
        assertIllegal(() -> JnicV4Container.decode(c), "CRC mismatch");
    }

    /**
     * Security boundary test: the KJV4 container is NOT authenticated
     * encryption. An attacker who flips a payload byte AND recomputes the
     * block CRC can still decode. This test documents that fact so it cannot
     * be mistaken for a cryptographic container.
     */
    @Test public void crcIsNotAuthentication_soTamperPlusRecomputedCrcDecodes() {
        byte[] raw = new byte[70];
        new Random(17).nextBytes(raw);
        JnicV4Container.Encoded enc = JnicV4Container.encode(raw, 0x7777_7777);
        byte[] c = enc.container;
        int payloadOff = JnicV4Container.HEADER_SIZE;
        c[payloadOff + 5] ^= (byte) 0xFF;

        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(c, payloadOff, 64);
        int crcOff = payloadOff + raw.length;
        int v = (int) crc.getValue();
        c[crcOff]     = (byte) (v >>> 24);
        c[crcOff + 1] = (byte) (v >>> 16);
        c[crcOff + 2] = (byte) (v >>> 8);
        c[crcOff + 3] = (byte) v;

        byte[] decoded;
        try {
            decoded = JnicV4Container.decode(c);
        } catch (IllegalArgumentException e) {
            fail("KJV4 must not be documented as AEAD: " + e.getMessage());
            return;
        }
        assertFalse("tampering must be reflected in decoded payload",
                Arrays.equals(raw, decoded));
    }

    @Test public void nullInputsRejected() {
        assertIllegalNullable(() -> JnicV4Container.encode(null, 1));
        assertIllegalNullable(() -> JnicV4Container.decode(null));
    }

    private static void assertIllegal(ThrowingAction action, String expectedFragment) {
        try {
            action.run();
            fail("expected IllegalArgumentException containing: " + expectedFragment);
        } catch (IllegalArgumentException e) {
            String msg = String.valueOf(e.getMessage());
            assertTrue("message '" + msg + "' should contain '" + expectedFragment + "'",
                    msg.toLowerCase(java.util.Locale.ROOT)
                       .contains(expectedFragment.toLowerCase(java.util.Locale.ROOT)));
        }
    }

    private static void assertIllegalNullable(ThrowingAction action) {
        try {
            action.run();
            fail("expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            // ok
        }
    }

    @FunctionalInterface private interface ThrowingAction { void run(); }
}