package com.kbox.core.jnic;

import java.util.zip.CRC32;

/**
 * Versioned JNIC ISA-4 bytecode container.
 *
 * <p>The container preserves the one-byte-per-original-byte payload length so
 * JVM branch offsets, switch payload offsets and exception-table PCs remain
 * valid. Payload bytes are partitioned into independently encoded 64-byte
 * blocks and every block carries a CRC32 checksum. The encoding is an
 * obfuscation/integrity layer, <b>not</b> authenticated encryption; it must not
 * be represented as AEAD or as a substitute for a reviewed cryptographic
 * design.</p>
 *
 * <p>Wire format (all integers big-endian):</p>
 * <pre>
 *   0  char[4]  KJV4
 *   4  u16      format version (4)
 *   6  u16      flags (0)
 *   8  u32      raw bytecode length
 *  12  u32      block size (64)
 *  16  u32      block count
 *  20  u32      salt
 *  24  u8[]     encoded payload (raw bytecode length)
 *  ..  u32[]    one CRC32 per payload block
 * </pre>
 */
final class JnicV4Container {

    static final byte[] MAGIC = new byte[]{'K', 'J', 'V', '4'};
    static final int FORMAT_VERSION = 4;
    static final int HEADER_SIZE = 24;
    static final int BLOCK_SIZE = 64;
    static final int FLAGS = 0;

    private JnicV4Container() {}

    static final class Encoded {
        final byte[] container;
        final byte[] raw;
        final int salt;
        final int blockCount;

        Encoded(byte[] container, byte[] raw, int salt, int blockCount) {
            this.container = container;
            this.raw = raw;
            this.salt = salt;
            this.blockCount = blockCount;
        }

        int length() {
            return container.length;
        }
    }

    static Encoded encode(byte[] raw, int salt) {
        if (raw == null) throw new IllegalArgumentException("raw bytecode is null");
        final int blockCount = raw.length == 0 ? 0
                : (raw.length + BLOCK_SIZE - 1) / BLOCK_SIZE;
        final long totalLong = (long) HEADER_SIZE + raw.length + (long) blockCount * 4L;
        if (totalLong > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("JNIC v4 container is too large: " + totalLong);
        }
        final int total = (int) totalLong;
        final byte[] out = new byte[total];
        out[0] = MAGIC[0];
        out[1] = MAGIC[1];
        out[2] = MAGIC[2];
        out[3] = MAGIC[3];
        putU16(out, 4, FORMAT_VERSION);
        putU16(out, 6, FLAGS);
        putU32(out, 8, raw.length);
        putU32(out, 12, BLOCK_SIZE);
        putU32(out, 16, blockCount);
        putU32(out, 20, salt);

        final int payloadOff = HEADER_SIZE;
        final int crcOff = payloadOff + raw.length;
        for (int i = 0; i < raw.length; i++) {
            int block = i / BLOCK_SIZE;
            int inBlock = i - block * BLOCK_SIZE;
            out[payloadOff + i] = (byte) ((raw[i] & 0xFF)
                    ^ streamByte(salt, block, inBlock));
        }
        for (int block = 0; block < blockCount; block++) {
            int from = block * BLOCK_SIZE;
            int len = Math.min(BLOCK_SIZE, raw.length - from);
            CRC32 crc = new CRC32();
            crc.update(out, payloadOff + from, len);
            putU32(out, crcOff + block * 4, (int) crc.getValue());
        }
        return new Encoded(out, raw.clone(), salt, blockCount);
    }

    static byte[] decode(byte[] container) {
        if (container == null) throw new IllegalArgumentException("container is null");
        if (container.length < HEADER_SIZE) {
            throw new IllegalArgumentException("truncated JNIC v4 header");
        }
        if (container[0] != MAGIC[0] || container[1] != MAGIC[1]
                || container[2] != MAGIC[2] || container[3] != MAGIC[3]) {
            throw new IllegalArgumentException("bad JNIC v4 magic");
        }
        int version = getU16(container, 4);
        int flags = getU16(container, 6);
        long rawLenLong = getU32ULong(container, 8);
        long blockSizeLong = getU32ULong(container, 12);
        long blockCountLong = getU32ULong(container, 16);
        int salt = getU32(container, 20);
        if (version != FORMAT_VERSION) {
            throw new IllegalArgumentException("unsupported JNIC v4 version: " + version);
        }
        if (flags != FLAGS) {
            throw new IllegalArgumentException("unsupported JNIC v4 flags: " + flags);
        }
        if (blockSizeLong != BLOCK_SIZE) {
            throw new IllegalArgumentException("unsupported JNIC v4 block size: " + blockSizeLong);
        }
        if (rawLenLong > Integer.MAX_VALUE || blockCountLong > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("JNIC v4 length exceeds supported range");
        }
        int rawLen = (int) rawLenLong;
        int blockCount = (int) blockCountLong;
        int expectedBlocks = rawLen == 0 ? 0 : (rawLen + BLOCK_SIZE - 1) / BLOCK_SIZE;
        if (blockCount != expectedBlocks) {
            throw new IllegalArgumentException("JNIC v4 block count mismatch: "
                    + blockCount + " != " + expectedBlocks);
        }
        long expectedLong = (long) HEADER_SIZE + rawLen + (long) blockCount * 4L;
        if (expectedLong != container.length) {
            throw new IllegalArgumentException("JNIC v4 length mismatch: "
                    + container.length + " != " + expectedLong);
        }

        int payloadOff = HEADER_SIZE;
        int crcOff = payloadOff + rawLen;
        for (int block = 0; block < blockCount; block++) {
            int from = block * BLOCK_SIZE;
            int len = Math.min(BLOCK_SIZE, rawLen - from);
            CRC32 crc = new CRC32();
            crc.update(container, payloadOff + from, len);
            int expected = getU32(container, crcOff + block * 4);
            if ((int) crc.getValue() != expected) {
                throw new IllegalArgumentException("JNIC v4 block CRC mismatch at block " + block);
            }
        }

        byte[] raw = new byte[rawLen];
        for (int i = 0; i < rawLen; i++) {
            int block = i / BLOCK_SIZE;
            int inBlock = i - block * BLOCK_SIZE;
            raw[i] = (byte) ((container[payloadOff + i] & 0xFF)
                    ^ streamByte(salt, block, inBlock));
        }
        return raw;
    }

    private static int streamByte(int salt, int block, int offset) {
        int x = salt ^ ((block + 1) * 0x9E3779B9)
                ^ (offset * 0x85EBCA6B);
        x ^= x >>> 16;
        x *= 0xC2B2AE35;
        x ^= x >>> 13;
        x ^= x >>> 16;
        return x & 0xFF;
    }

    private static void putU16(byte[] out, int off, int value) {
        out[off] = (byte) (value >>> 8);
        out[off + 1] = (byte) value;
    }

    private static void putU32(byte[] out, int off, int value) {
        out[off] = (byte) (value >>> 24);
        out[off + 1] = (byte) (value >>> 16);
        out[off + 2] = (byte) (value >>> 8);
        out[off + 3] = (byte) value;
    }

    private static int getU16(byte[] in, int off) {
        return ((in[off] & 0xFF) << 8) | (in[off + 1] & 0xFF);
    }

    /** Unsigned 32-bit read as a long, for length fields that must not sign-extend. */
    private static long getU32ULong(byte[] in, int off) {
        return getU32(in, off) & 0xFFFF_FFFFL;
    }

    private static int getU32(byte[] in, int off) {
        return ((in[off] & 0xFF) << 24)
                | ((in[off + 1] & 0xFF) << 16)
                | ((in[off + 2] & 0xFF) << 8)
                | (in[off + 3] & 0xFF);
    }
}
