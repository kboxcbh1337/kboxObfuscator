package com.kbox.core.aeg;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * .aeg 容器读写。
 *
 * <p>每条方法记录独立认证（AAD 绑定类/方法/描述符/长度），整个容器再有一层
 * 总认证，覆盖 manifest 与全部记录。任何一条记录被替换、调换顺序或跨方法
 * 错配，都会在解密前失败。
 *
 * <p>记录头里的类名/方法名/描述符是明文元数据：存根本来就暴露这些信息，
 * 隐藏它们没有收益，反而让定制 JVM 无法在不读 manifest 的情况下定位记录。
 */
public final class AegContainer {

    private AegContainer() {
    }

    /** 一条受保护方法记录。 */
    public static final class Record {
        public int id;
        public int classHash;
        public String className = "";
        public String methodName = "";
        public String desc = "";
        public int flags;
        public int plainLen;
        public byte[] nonce = new byte[AegFormat.NONCE_LEN];
        public byte[] cipher = new byte[0];
        public byte[] tag = new byte[AegFormat.TAG_LEN];
        /** 仅写容器时使用；写完立即置空，避免明文长期驻留堆。 */
        public byte[] plainForWrite;
    }

    /** 解析后的容器。 */
    public static final class Container {
        public int version;
        public int flags;
        public byte[] keySeed = new byte[AegFormat.KEY_SEED_LEN];
        public byte[] keyBlob = new byte[0];
        public String manifestJson = "{}";
        public List<Record> records = new ArrayList<Record>();
    }

    // ------------------------------------------------------------------
    // 写
    // ------------------------------------------------------------------

    public static void write(Path out, byte[] masterKey, String manifestJson,
                             List<Record> records) throws IOException {
        OutputStream os = Files.newOutputStream(out);
        try {
            write(os, masterKey, manifestJson, records);
        } finally {
            os.close();
        }
    }

    /**
     * 写到任意输出流（供输出 jar 内嵌 {@code META-INF/kbox/aeg.bin} 复用，
     * 避免先落盘再回读）。调用返回后记录中的明文字段已被擦除。
     */
    public static void write(OutputStream out, byte[] masterKey, String manifestJson,
                             List<Record> records) throws IOException {
        byte[] encKey = AegCrypto.derive(masterKey, "aeg-enc");
        byte[] macKey = AegCrypto.derive(masterKey, "aeg-mac");
        byte[] seed = AegCrypto.random(AegFormat.KEY_SEED_LEN);
        byte[] keyBlob = AegCrypto.sealKey(masterKey, seed);
        byte[] manifest = manifestJson.getBytes(StandardCharsets.UTF_8);

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (Record r : records) {
            if (r.plainForWrite == null) {
                throw new IOException("record " + r.id + " has no plain body");
            }
            byte[] aad = AegFormat.aad(r.className, r.methodName, r.desc, r.plainLen);
            r.nonce = AegCrypto.random(AegFormat.NONCE_LEN);
            r.cipher = AegCrypto.chacha20(encKey, r.nonce, r.plainForWrite);
            r.tag = AegCrypto.hmacSha256(macKey, aad, r.nonce, r.cipher);
            java.util.Arrays.fill(r.plainForWrite, (byte) 0);
            r.plainForWrite = null;
            writeRecord(body, r);
        }

        ByteArrayOutputStream hdr = new ByteArrayOutputStream();
        writeU32(hdr, AegFormat.MAGIC);
        writeU16(hdr, AegFormat.VERSION);
        writeU16(hdr, 0);
        writeU32(hdr, records.size());
        writeU32(hdr, manifest.length);
        writeU32(hdr, keyBlob.length);
        hdr.write(seed, 0, seed.length);
        hdr.write(keyBlob, 0, keyBlob.length);
        hdr.write(manifest, 0, manifest.length);

        byte[] head = hdr.toByteArray();
        byte[] containerTag = AegCrypto.hmacSha256(macKey, head, body.toByteArray());

        out.write(head);
        out.write(body.toByteArray());
        out.write(containerTag);
        out.flush();
    }

    private static void writeRecord(ByteArrayOutputStream os, Record r) throws IOException {
        writeU32(os, r.id);
        writeU32(os, r.classHash);
        writeU32(os, r.plainLen);
        writeU16(os, r.flags);
        writeStr(os, r.className);
        writeStr(os, r.methodName);
        writeStr(os, r.desc);
        os.write(r.nonce, 0, r.nonce.length);
        os.write(r.tag, 0, r.tag.length);
        os.write(r.cipher, 0, r.cipher.length);
    }

    // ------------------------------------------------------------------
    // 读
    // ------------------------------------------------------------------

    public static Container read(Path in) throws IOException {
        byte[] all = Files.readAllBytes(in);
        if (all.length < AegFormat.HDR_FIXED + AegFormat.TAG_LEN) {
            throw new IOException("AEG container truncated");
        }
        int magic = (int) AegFormat.getU32(all, 0);
        if (magic != AegFormat.MAGIC) {
            throw new IOException("AEG bad magic: " + Integer.toHexString(magic));
        }
        Container c = new Container();
        c.version = AegFormat.getU16(all, 4);
        c.flags = AegFormat.getU16(all, 6);
        int count = (int) AegFormat.getU32(all, 8);
        int manifestLen = (int) AegFormat.getU32(all, 12);
        int keyBlobLen = (int) AegFormat.getU32(all, 16);
        if (count < 0 || manifestLen < 0 || keyBlobLen < 0 || keyBlobLen > 4096) {
            throw new IOException("AEG header out of range");
        }
        System.arraycopy(all, 20, c.keySeed, 0, AegFormat.KEY_SEED_LEN);
        int p = AegFormat.HDR_FIXED;
        c.keyBlob = new byte[keyBlobLen];
        System.arraycopy(all, p, c.keyBlob, 0, keyBlobLen);
        p += keyBlobLen;
        if (p + manifestLen > all.length) {
            throw new IOException("AEG manifest truncated");
        }
        c.manifestJson = new String(all, p, manifestLen, StandardCharsets.UTF_8);
        p += manifestLen;
        int headEnd = p;
        for (int i = 0; i < count; i++) {
            Record r = new Record();
            if (p + 14 > all.length) {
                throw new IOException("AEG record header truncated");
            }
            r.id = (int) AegFormat.getU32(all, p);
            r.classHash = (int) AegFormat.getU32(all, p + 4);
            r.plainLen = (int) AegFormat.getU32(all, p + 8);
            r.flags = AegFormat.getU16(all, p + 12);
            p += 14;
            String[] s = new String[3];
            for (int k = 0; k < 3; k++) {
                if (p + 2 > all.length) {
                    throw new IOException("AEG record name truncated");
                }
                int n = AegFormat.getU16(all, p);
                p += 2;
                if (p + n > all.length) {
                    throw new IOException("AEG record name out of range");
                }
                s[k] = new String(all, p, n, StandardCharsets.UTF_8);
                p += n;
            }
            r.className = s[0];
            r.methodName = s[1];
            r.desc = s[2];
            System.arraycopy(all, p, r.nonce, 0, r.nonce.length);
            p += r.nonce.length;
            System.arraycopy(all, p, r.tag, 0, r.tag.length);
            p += r.tag.length;
            if (r.plainLen < 0 || p + r.plainLen > all.length) {
                throw new IOException("AEG record " + r.id + " truncated");
            }
            r.cipher = new byte[r.plainLen];
            System.arraycopy(all, p, r.cipher, 0, r.plainLen);
            p += r.plainLen;
            c.records.add(r);
        }
        if (p + AegFormat.TAG_LEN > all.length) {
            throw new IOException("AEG container tag missing");
        }
        byte[] expected = AegCrypto.hmacSha256(
                AegCrypto.derive(AegCrypto.unsealKey(c.keyBlob, c.keySeed), "aeg-mac"),
                java.util.Arrays.copyOfRange(all, 0, headEnd),
                java.util.Arrays.copyOfRange(all, headEnd, p));
        byte[] actual = java.util.Arrays.copyOfRange(all, p, p + AegFormat.TAG_LEN);
        if (!AegCrypto.constantTimeEquals(expected, actual)) {
            throw new IOException("AEG container tag mismatch (tampered or wrong key)");
        }
        return c;
    }

    /** 解密单条记录并校验其绑定。 */
    public static byte[] decryptBody(Container c, Record r) throws IOException {
        byte[] master = AegCrypto.unsealKey(c.keyBlob, c.keySeed);
        byte[] encKey = AegCrypto.derive(master, "aeg-enc");
        byte[] macKey = AegCrypto.derive(master, "aeg-mac");
        byte[] aad = AegFormat.aad(r.className, r.methodName, r.desc, r.plainLen);
        byte[] expect = AegCrypto.hmacSha256(macKey, aad, r.nonce, r.cipher);
        if (!AegCrypto.constantTimeEquals(expect, r.tag)) {
            throw new IOException("AEG record tag mismatch: " + r.className + "#" + r.methodName);
        }
        return AegCrypto.chacha20(encKey, r.nonce, r.cipher);
    }

    // ------------------------------------------------------------------
    // 小工具
    // ------------------------------------------------------------------

    private static void writeU16(ByteArrayOutputStream os, int v) {
        os.write(v & 0xFF);
        os.write((v >>> 8) & 0xFF);
    }

    private static void writeU32(ByteArrayOutputStream os, int v) {
        os.write(v & 0xFF);
        os.write((v >>> 8) & 0xFF);
        os.write((v >>> 16) & 0xFF);
        os.write((v >>> 24) & 0xFF);
    }

    private static void writeStr(ByteArrayOutputStream os, String s) throws IOException {
        byte[] b = (s == null ? "" : s).getBytes(StandardCharsets.UTF_8);
        if (b.length > 0xFFFF) {
            throw new IOException("AEG string too long");
        }
        writeU16(os, b.length);
        os.write(b, 0, b.length);
    }

    public static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
