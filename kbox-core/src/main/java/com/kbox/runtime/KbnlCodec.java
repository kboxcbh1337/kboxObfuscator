package com.kbox.runtime;

import java.util.Arrays;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Shared KBNL container codec used by both the build-time packer
 * ({@link com.kbox.core.jnic.NativePacker}) and the runtime loaders
 * ({@code NativeLoader} / {@code NativeCrypto}).
 *
 * <p>Two container generations are understood:
 * <ul>
 *   <li><b>v2 (authenticated, written by this build):</b> the compressed payload
 *       is sealed with ChaCha20-Poly1305. The whole header is authenticated as
 *       AAD, so salt/nonce/domainTag/lengths are tamper-evident. <pre>
 *        magic[4] | version[1]=2 | suite[1]=1 | flags[2] | blobSalt[32] |
 *        nonce[12] | counter[8] | compLen[4] | rawLen[4] | domainTag[4] |
 *        ciphertext[compLen] | tag[16]</pre>
 *       Header length is {@link #AEAD_HEADER_LEN} (72 bytes). The key is
 *       unchanged from v1: {@code KbnlKey.derive(domainTag, blobSalt)}.</li>
 *   <li><b>v1 (legacy, read-only compatibility):</b> the original 68-byte header
 *       with unauthenticated ChaCha20 (counter 0). Accepted only when no v2
 *       magic is present, so old artifacts keep loading per the compatibility
 *       policy. New artifacts are always v2.</li>
 * </ul>
 *
 * <p>Plaintext lifecycle: decryption writes directly from the blob array into
 * a single compressed buffer (no intermediate ciphertext copy); the derived key
 * and the compressed plaintext buffer are wiped in {@code finally}; inflate
 * writes straight into the final library array. The only remaining plaintext at
 * rest is the returned library byte array, which callers wipe after
 * {@code System.load}/{@code mapInMemory}.
 */
public final class KbnlCodec {

    public static final int LEGACY_HEADER_LEN = 68;
    public static final int AEAD_HEADER_LEN = 72;
    public static final int AEAD_VERSION = 2;
    public static final int SUITE_CHACHA20_POLY1305 = 1;
    public static final int MAX_RAW_LEN = 512 << 20;
    public static final int TAG_LEN = ChaCha20Poly1305.TAG_LEN;

    private KbnlCodec() {}

    /** Decoded container: decompressed payload plus the authenticated metadata. */
    public static final class Opened {
        public final byte[] payload;
        public final int domainTag;
        public final int version;
        Opened(byte[] payload, int domainTag, int version) {
            this.payload = payload;
            this.domainTag = domainTag;
            this.version = version;
        }
    }

    /**
     * Builds a v2 authenticated container over {@code compressed}.
     * {@code rawLen} is the uncompressed native-library length. The supplied
     * {@code key} must be {@code KbnlKey.derive(domainTag, blobSalt)}.
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] blobSalt,
                              int domainTag, byte[] compressed, int rawLen) {
        if (key == null || key.length != ChaCha20Poly1305.KEY_LEN) throw new IllegalArgumentException("key must be 32 bytes");
        if (nonce == null || nonce.length != ChaCha20Poly1305.NONCE_LEN) throw new IllegalArgumentException("nonce must be 12 bytes");
        if (blobSalt == null || blobSalt.length != 32) throw new IllegalArgumentException("blobSalt must be 32 bytes");
        if (compressed == null || compressed.length == 0) throw new IllegalArgumentException("empty payload");
        if (rawLen <= 0 || rawLen > MAX_RAW_LEN) throw new IllegalArgumentException("raw length out of range");

        int compLen = compressed.length;
        byte[] blob = new byte[AEAD_HEADER_LEN + compLen + TAG_LEN];
        int p = 0;
        blob[p++] = KbnlKey.kbnlAeadMagicByte(0);
        blob[p++] = KbnlKey.kbnlAeadMagicByte(1);
        blob[p++] = KbnlKey.kbnlAeadMagicByte(2);
        blob[p++] = KbnlKey.kbnlAeadMagicByte(3);
        blob[p++] = (byte) AEAD_VERSION;
        blob[p++] = (byte) SUITE_CHACHA20_POLY1305;
        blob[p++] = 0; // flags low
        blob[p++] = 0; // flags high
        System.arraycopy(blobSalt, 0, blob, p, 32); p += 32;
        System.arraycopy(nonce, 0, blob, p, 12); p += 12;
        for (int i = 0; i < 8; i++) blob[p++] = 0;   // counter field (reserved; AEAD uses counter 1)
        writeIntLE(blob, p, compLen); p += 4;
        writeIntLE(blob, p, rawLen); p += 4;
        writeIntLE(blob, p, domainTag); p += 4;
        if (p != AEAD_HEADER_LEN) throw new IllegalStateException("KBNL header layout mismatch");

        ChaCha20Poly1305.seal(key, nonce,
                blob, 0, AEAD_HEADER_LEN,
                compressed, 0, compLen,
                blob, AEAD_HEADER_LEN,
                blob, AEAD_HEADER_LEN + compLen);
        return blob;
    }

    /**
     * Opens a v2 (authenticated) or legacy v1 container and returns the
     * decompressed native library. Throws on bad magic, bad lengths, failed
     * authentication or inflate failure; the caller is responsible for
     * reporting a bad decrypt / wrapping the error.
     */
    public static Opened open(byte[] blob) {
        if (blob == null || blob.length < LEGACY_HEADER_LEN) {
            throw new IllegalArgumentException("bad magic (truncated)");
        }
        if (KbnlKey.isKbnlAead(blob, 0)) return openV2(blob);
        if (KbnlKey.isKbnl(blob, 0)) return openV1(blob);
        throw new IllegalArgumentException("bad magic");
    }

    private static Opened openV2(byte[] blob) {
        if (blob.length < AEAD_HEADER_LEN + TAG_LEN) {
            throw new IllegalArgumentException("truncated authenticated container");
        }
        int version = blob[4] & 0xFF;
        int suite = blob[5] & 0xFF;
        int flags = (blob[6] & 0xFF) | ((blob[7] & 0xFF) << 8);
        if (version != AEAD_VERSION) throw new IllegalArgumentException("unsupported container version " + version);
        if (suite != SUITE_CHACHA20_POLY1305) throw new IllegalArgumentException("unsupported cipher suite " + suite);
        if (flags != 0) throw new IllegalArgumentException("unsupported container flags " + flags);
        for (int i = 52; i < 60; i++) {
            if (blob[i] != 0) throw new IllegalArgumentException("non-zero reserved counter field");
        }
        int compLen = readIntLE(blob, 60);
        int rawLen = readIntLE(blob, 64);
        int domainTag = readIntLE(blob, 68);
        if (compLen <= 0 || compLen > blob.length - AEAD_HEADER_LEN - TAG_LEN
                || rawLen <= 0 || rawLen > MAX_RAW_LEN) {
            throw new IllegalArgumentException("corrupt length header (compLen=" + compLen
                    + " rawLen=" + rawLen + " blobLen=" + blob.length + ")");
        }
        int ctOff = AEAD_HEADER_LEN;
        int tagOff = ctOff + compLen;
        if (tagOff + TAG_LEN != blob.length) {
            throw new IllegalArgumentException("trailing bytes or truncated tag");
        }

        byte[] blobSalt = new byte[32];
        byte[] nonce = new byte[12];
        System.arraycopy(blob, 8, blobSalt, 0, 32);
        System.arraycopy(blob, 40, nonce, 0, 12);
        byte[] key = KbnlKey.derive(domainTag, blobSalt);
        byte[] compressed = new byte[compLen];
        try {
            if (!ChaCha20Poly1305.open(key, nonce, blob, 0, AEAD_HEADER_LEN,
                    blob, ctOff, compLen, blob, tagOff, compressed, 0)) {
                throw new IllegalArgumentException("authentication failed");
            }
            byte[] lib = inflate(compressed, rawLen);
            return new Opened(lib, domainTag, AEAD_VERSION);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(compressed, (byte) 0);
        }
    }

    private static Opened openV1(byte[] blob) {
        int compLen = readIntLE(blob, 56);
        int rawLen = readIntLE(blob, 60);
        int domainTag = readIntLE(blob, 64);
        if (compLen <= 0 || compLen > blob.length - LEGACY_HEADER_LEN
                || rawLen <= 0 || rawLen > MAX_RAW_LEN) {
            throw new IllegalArgumentException("corrupt length header (compLen=" + compLen
                    + " rawLen=" + rawLen + " blobLen=" + blob.length + ")");
        }
        byte[] blobSalt = new byte[32];
        byte[] nonce = new byte[12];
        System.arraycopy(blob, 4, blobSalt, 0, 32);
        System.arraycopy(blob, 36, nonce, 0, 12);
        byte[] key = KbnlKey.derive(domainTag, blobSalt);
        byte[] compressed = new byte[compLen];
        try {
            ChaCha20.process(key, nonce, 0L, blob, LEGACY_HEADER_LEN, compressed, 0, compLen);
            byte[] lib = inflate(compressed, rawLen);
            return new Opened(lib, domainTag, 1);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(compressed, (byte) 0);
        }
    }

    /**
     * Inflates {@code data} into a buffer of exactly {@code rawLen} bytes. The
     * length comes from the authenticated header for v2 (bounded by
     * {@link #MAX_RAW_LEN} either way); a short/long stream is treated as
     * corruption.
     */
    private static byte[] inflate(byte[] data, int rawLen) {
        Inflater inf = new Inflater(true);
        byte[] out = new byte[rawLen];
        try {
            inf.setInput(data);
            int off = 0;
            while (off < rawLen) {
                int n = inf.inflate(out, off, rawLen - off);
                if (n == 0) {
                    if (inf.finished()) break;
                    if (inf.needsDictionary()) throw new IllegalArgumentException("inflate needs dictionary");
                    if (inf.needsInput()) throw new IllegalArgumentException("truncated deflate stream");
                    throw new IllegalArgumentException("inflate made no progress");
                }
                off += n;
            }
            if (off != rawLen || !inf.finished()) {
                throw new IllegalArgumentException("inflated length mismatch (expected " + rawLen + ", got " + off + ")");
            }
            return out;
        } catch (DataFormatException e) {
            Arrays.fill(out, (byte) 0);
            throw new IllegalArgumentException("inflate failed: " + e.getMessage(), e);
        } catch (RuntimeException e) {
            Arrays.fill(out, (byte) 0);
            throw e;
        } finally {
            inf.end();
        }
    }

    private static int readIntLE(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16) | ((b[off + 3] & 0xFF) << 24);
    }

    private static void writeIntLE(byte[] b, int off, int v) {
        b[off]     = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }
}
