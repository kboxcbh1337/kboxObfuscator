package com.kbox.core.vmp;

import com.kbox.core.KBoxException;
import com.kbox.runtime.ChaCha20Poly1305;
import com.kbox.runtime.HardwareKeyRing;
import com.kbox.runtime.VmEngineA;
import com.kbox.runtime.VmEngineB;
import com.kbox.runtime.VmEngineC;
import com.kbox.runtime.VmEngineD;
import com.kbox.runtime.VmEngineE;
import com.kbox.runtime.VmEngineF;
import com.kbox.runtime.VmEngineG;
import org.objectweb.asm.Type;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.CRC32;

/**
 * Builds the KH2 canonical bundle consumed by independent VM-A..VM-G engines.
 * Every architecture receives its own container magic/version, wire opcode and
 * operand mapping, CRC, AEAD AAD, key, nonce and encrypted image.
 */
public final class HeteroVmImageEncoder {
    private HeteroVmImageEncoder() {}

    public static final int KH2_MAGIC = 0x4B483242;
    public static final int KH2_VERSION = 2;
    private static final SecureRandom RNG = new SecureRandom();

    private interface EngineCodec {
        int archId();
        int version();
        int magic();
        int containerMagic();
        int wireOpcode(int logical, int seed, int record);
        int wireOperand(int logical, int opcode, int seed, int record, int field);
        byte[] buildAad(String owner, String name, String desc, int registerCount,
                        int maxLocals, int maxStack, int argCount, int retSort,
                        int[] argSorts, int seed);
    }

    private static final EngineCodec[] CODECS = {
            new EngineCodec() {
                public int archId() { return 1; }
                public int version() { return VmEngineA.VERSION; }
                public int magic() { return VmEngineA.MAGIC; }
                public int containerMagic() { return VmEngineA.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineA.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineA.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineA.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 2; }
                public int version() { return VmEngineB.VERSION; }
                public int magic() { return VmEngineB.MAGIC; }
                public int containerMagic() { return VmEngineB.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineB.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineB.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineB.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 3; }
                public int version() { return VmEngineC.VERSION; }
                public int magic() { return VmEngineC.MAGIC; }
                public int containerMagic() { return VmEngineC.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineC.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineC.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineC.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 4; }
                public int version() { return VmEngineD.VERSION; }
                public int magic() { return VmEngineD.MAGIC; }
                public int containerMagic() { return VmEngineD.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineD.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineD.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineD.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 5; }
                public int version() { return VmEngineE.VERSION; }
                public int magic() { return VmEngineE.MAGIC; }
                public int containerMagic() { return VmEngineE.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineE.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineE.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineE.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 6; }
                public int version() { return VmEngineF.VERSION; }
                public int magic() { return VmEngineF.MAGIC; }
                public int containerMagic() { return VmEngineF.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineF.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineF.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineF.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            },
            new EngineCodec() {
                public int archId() { return 7; }
                public int version() { return VmEngineG.VERSION; }
                public int magic() { return VmEngineG.MAGIC; }
                public int containerMagic() { return VmEngineG.CONTAINER_MAGIC; }
                public int wireOpcode(int l, int s, int r) { return VmEngineG.wireOpcode(l, s, r); }
                public int wireOperand(int l, int o, int s, int r, int f) { return VmEngineG.wireOperand(l, o, s, r, f); }
                public byte[] buildAad(String ow, String n, String d, int rc, int ml, int ms,
                                       int ac, int rs, int[] as, int s) {
                    return VmEngineG.buildAad(ow, n, d, rc, ml, ms, ac, rs, as, s);
                }
            }
    };

    public static byte[] encode(VmpTranslator.Result r, String owner, String name,
                                String desc, int planSeed) {
        if (r == null) throw new KBoxException("hetero encoder: result is null");
        if (owner == null || name == null || desc == null) {
            throw new KBoxException("hetero encoder: method metadata is null");
        }
        byte[] kbase = VmpV3Container.encode(r);
        Type[] argTypes = Type.getArgumentTypes(desc);
        int[] argSorts = new int[argTypes.length];
        for (int i = 0; i < argTypes.length; i++) argSorts[i] = VmpMethodInjector.V3Sort.fromAsmType(argTypes[i]);
        int retSort = VmpMethodInjector.V3Sort.fromAsmReturnType(Type.getReturnType(desc));
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(KH2_MAGIC);
            d.writeInt(KH2_VERSION);
            d.writeInt(CODECS.length);
            writeUtf(d, owner);
            writeUtf(d, name);
            writeUtf(d, desc);
            for (EngineCodec codec : CODECS) {
                int engineSeed = engineSeed(planSeed, codec.archId());
                writeImage(d, codec, kbase, owner, name, desc, r, argSorts, retSort, engineSeed);
            }
            d.flush();
            Arrays.fill(kbase, (byte) 0);
            return bo.toByteArray();
        } catch (IOException e) {
            Arrays.fill(kbase, (byte) 0);
            throw new KBoxException("hetero KH2 bundle encode failed: " + e.getMessage());
        }
    }

    private static void writeImage(DataOutputStream d, EngineCodec codec, byte[] base,
                                   String owner, String name, String desc,
                                   VmpTranslator.Result r, int[] argSorts, int retSort,
                                   int engineSeed) throws IOException {
        byte[] image = base.clone();
        ByteBuffer bb = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        int payloadOff = 48;
        int count = bb.getInt(payloadOff + 8);
        if (count <= 1) throw new KBoxException("hetero encoder: invalid record count");
        bb.putInt(0, codec.containerMagic());
        bb.putInt(4, codec.version());
        bb.putInt(payloadOff, codec.magic());
        bb.putInt(payloadOff + 4, codec.version());
        int recOff = payloadOff + 32;
        for (int i = 0; i < count; i++) {
            int baseOff = recOff + i * 24;
            int logicalOp = bb.getInt(baseOff);
            bb.putInt(baseOff, codec.wireOpcode(logicalOp, engineSeed, i));
            for (int field = 1; field <= 5; field++) {
                int off = baseOff + field * 4;
                int logical = bb.getInt(off);
                bb.putInt(off, codec.wireOperand(logical, logicalOp, engineSeed, i, field));
            }
        }
        CRC32 crc = new CRC32();
        crc.update(image, recOff, count * 24);
        bb.putInt(payloadOff + 16, (int) crc.getValue());

        byte[] key = new byte[32];
        RNG.nextBytes(key);
        byte[] nonce = new byte[ChaCha20Poly1305.NONCE_LEN];
        RNG.nextBytes(nonce);
        byte[] wrappedKey = HardwareKeyRing.aesGcmEncrypt(HardwareKeyRing.vmpMaster(), key);
        if (wrappedKey == null) {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(image, (byte) 0);
            throw new KBoxException("hetero encoder: key wrapping unavailable");
        }
        byte[] aad = codec.buildAad(owner, name, desc, r.registerCount, r.maxLocals,
                r.maxStack, r.argCount, retSort, argSorts, engineSeed);
        byte[] cipher = new byte[image.length];
        byte[] tag = new byte[ChaCha20Poly1305.TAG_LEN];
        try {
            ChaCha20Poly1305.seal(key, nonce, aad, 0, aad.length,
                    image, 0, image.length, cipher, 0, tag, 0);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(image, (byte) 0);
        }

        d.writeInt(codec.archId());
        d.writeInt(engineSeed);
        d.writeInt(r.maxLocals);
        d.writeInt(r.maxStack);
        d.writeInt(r.argCount);
        d.writeInt(retSort);
        d.writeInt(r.registerCount);
        d.writeInt(argSorts.length);
        for (int s : argSorts) d.writeInt(s);
        writeBytes(d, cipher);
        writeBytes(d, wrappedKey);
        writeBytes(d, nonce);
        writeBytes(d, tag);
    }

    private static int engineSeed(int planSeed, int archId) {
        long z = HeteroVmp.mix((long) planSeed ^ ((long) archId * 0x9E3779B97F4A7C15L)
                ^ 0x4B4832424B483246L);
        int seed = (int) (z ^ (z >>> 32));
        return seed == 0 ? (0x48564D21 + archId) : seed;
    }

    private static void writeUtf(DataOutputStream d, String s) throws IOException {
        if (s == null) { d.writeInt(-1); return; }
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        d.writeInt(b.length);
        d.write(b);
    }

    private static void writeBytes(DataOutputStream d, byte[] b) throws IOException {
        if (b == null) { d.writeInt(-1); return; }
        d.writeInt(b.length);
        d.write(b);
    }
}
