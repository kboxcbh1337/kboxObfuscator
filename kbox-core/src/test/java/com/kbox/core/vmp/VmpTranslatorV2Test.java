package com.kbox.core.vmp;

import org.junit.Test;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.*;

public class VmpTranslatorV2Test {
    private static MethodNode method(String cls, String name) throws Exception {
        ClassNode cn = new ClassNode();
        new ClassReader(cls).accept(cn, 0);
        for (MethodNode m : cn.methods) if (m.name.equals(name)) return m;
        throw new AssertionError("method not found: " + name);
    }

    private static int[] records(VmpTranslator.Result r) {
        ByteBuffer b = ByteBuffer.wrap(r.code).order(ByteOrder.LITTLE_ENDIAN);
        int header = VmpOpV2.HEADER_BYTES;
        int count = b.getInt(8);
        int[] out = new int[(r.code.length - header) / 4];
        for (int i = 0; i < out.length; i++) out[i] = b.getInt(header + i * 4);
        assertEquals(count * 4, out.length);
        assertTrue(r.code.length == VmpOpV2.HEADER_BYTES + count * VmpOpV2.RECORD_BYTES);
        return out;
    }

    @Test public void denseSwitchMaxLocalsCoversScratch() throws Exception {
        MethodNode src = method(VmpSwitchFixture.class.getName(), "dense");
        assertTrue(VmpTranslatorV2.isSupported(src));
        VmpTranslator.Result r = VmpTranslatorV2.translate(src);
        assertEquals(2, r.isaVersion);
        int[] rec = records(r);
        int maxLocalSeen = -1;
        int localOps = 0;
        for (int i = 0; i < rec.length; i += 4) {
            int op = rec[i];
            if (op == VmpOpV2.ILOAD || op == VmpOpV2.ISTORE || op == VmpOpV2.FLOAD
                    || op == VmpOpV2.ASTORE || op == VmpOpV2.IINC) {
                localOps++;
                maxLocalSeen = Math.max(maxLocalSeen, rec[i + 1]);
                assertTrue("local " + rec[i + 1] + " < maxLocals " + r.maxLocals,
                        rec[i + 1] >= 0 && rec[i + 1] < r.maxLocals);
            }
        }
        assertTrue(localOps > 0);
        assertEquals(1, maxLocalSeen);
        assertEquals(2, r.maxLocals);
    }

    @Test public void wideLocalBoundaryIsReported() throws Exception {
        MethodNode src = new MethodNode(org.objectweb.asm.Opcodes.ASM9, 0, "wide", "()J", null, null);
        src.visitCode();
        src.visitInsn(org.objectweb.asm.Opcodes.LCONST_1);
        src.visitVarInsn(org.objectweb.asm.Opcodes.LSTORE, 0);
        src.visitVarInsn(org.objectweb.asm.Opcodes.LLOAD, 0);
        src.visitInsn(org.objectweb.asm.Opcodes.LRETURN);
        src.visitEnd();
        src.maxLocals = 2;
        src.maxStack = 2;
        VmpTranslator.Result r = VmpTranslatorV2.translate(src);
        assertEquals(2, r.maxLocals);
    }

    @Test public void containerRoundTripPreservesMetadata() throws Exception {
        MethodNode src = method(VmpSwitchFixture.class.getName(), "dense");
        VmpTranslator.Result r = VmpTranslatorV2.translate(src);
        byte[] enc = VmpV2Container.encode(r);
        ByteBuffer b = ByteBuffer.wrap(enc).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(com.kbox.runtime.VmpInterpreterV2.CONTAINER_MAGIC, b.getInt(0));
        assertEquals(com.kbox.runtime.VmpInterpreterV2.VERSION, b.getInt(4));
        assertEquals(r.code.length, b.getInt(8));
        assertEquals(0, b.getInt(12));
        assertTrue(b.getInt(16) >= 4);
        assertEquals(0, b.getInt(28));
        assertEquals(enc.length, 32 + b.getInt(8) + b.getInt(16) + b.getInt(24));

        int cpOff = 32 + b.getInt(8);
        int cpLen = b.getInt(16);
        assertEquals(4, cpLen);
        assertEquals(0, b.getInt(cpOff));
    }

    @Test public void containerEncodesConstantPoolLittleEndianForStringsClassesAndMembers() throws Exception {
        MethodNode src = new MethodNode(org.objectweb.asm.Opcodes.ASM9, 0, "cp", "()Ljava/lang/String;", null, null);
        src.visitCode();
        src.visitLdcInsn("hello");
        src.visitLdcInsn(org.objectweb.asm.Type.getObjectType("java/lang/String"));
        src.visitInsn(org.objectweb.asm.Opcodes.POP);
        src.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESTATIC, "java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;", false);
        src.visitInsn(org.objectweb.asm.Opcodes.ARETURN);
        src.visitEnd();
        src.maxLocals = 1;
        src.maxStack = 2;

        VmpTranslator.Result r = VmpTranslatorV2.translate(src);
        assertEquals(3, r.cpRaw.length);
        byte[] enc = VmpV2Container.encode(r);
        ByteBuffer b = ByteBuffer.wrap(enc).order(ByteOrder.LITTLE_ENDIAN);
        int cpOff = 32 + b.getInt(8);
        int cpLen = b.getInt(16);
        assertEquals(3, b.getInt(cpOff));
        assertEquals(cpLen, 4 + 8 + 5 + 8 + 16 + 8 + 63);
        int p = cpOff + 4;
        assertEquals(1, b.getInt(p)); p += 4;
        assertEquals(5, b.getInt(p)); p += 4;
        byte[] s = new byte[5]; b.position(p); b.get(s); p += 5;
        assertEquals("hello", new String(s, StandardCharsets.UTF_8));
        assertEquals(2, b.getInt(p)); p += 4;
        assertEquals(16, b.getInt(p)); p += 4;
        byte[] c = new byte[16]; b.position(p); b.get(c); p += 16;
        assertEquals("java/lang/String", new String(c, StandardCharsets.UTF_8));
        assertEquals(3, b.getInt(p)); p += 4;
        assertEquals(63, b.getInt(p)); p += 4;
        byte[] m = new byte[63]; b.position(p); b.get(m);
        assertEquals("java/lang/String\u0000valueOf\u0000(Ljava/lang/Object;)Ljava/lang/String;",
                new String(m, StandardCharsets.UTF_8));
    }
}

