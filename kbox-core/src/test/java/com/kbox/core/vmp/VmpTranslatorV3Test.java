package com.kbox.core.vmp;

import org.junit.Test;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.MethodNode;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

import static org.junit.Assert.*;

public class VmpTranslatorV3Test {
    private static final class Decoded {
        final int[] records;
        final byte[] bytes;
        Decoded(VmpTranslator.Result r) {
            bytes = r.code;
            ByteBuffer b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            int count = b.getInt(8);
            records = new int[count * 6];
            for (int i = 0; i < records.length; i++) {
                records[i] = b.getInt(VmpOpV3.HEADER_BYTES + i * 4);
            }
        }
        int count() { return records.length / 6; }
        int field(int rec, int field) { return records[rec * 6 + field]; }
    }

    private static Decoded decode(VmpTranslator.Result r) { return new Decoded(r); }

    private static MethodNode empty(String name, String desc) {
        MethodNode m = new MethodNode(Opcodes.ASM9, Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, name, desc, null, null);
        m.visitCode();
        m.maxLocals = 16;
        m.maxStack = 16;
        return m;
    }

    @Test public void programHeaderRegistersRecordsAndCrcFollowFrozenLayout() {
        MethodNode m = empty("layout", "(JI)I");
        m.visitCode();
        m.visitVarInsn(Opcodes.LLOAD, 1);
        m.visitInsn(Opcodes.L2I);
        m.visitVarInsn(Opcodes.ILOAD, 3);
        m.visitInsn(Opcodes.IADD);
        m.visitInsn(Opcodes.IRETURN);
        m.maxLocals = 4;
        m.maxStack = 2;
        m.visitEnd();
        VmpTranslator.Result r = VmpTranslatorV3.translate("Owner/Test", m, 0);
        assertEquals(3, r.isaVersion);
        assertEquals(4, r.maxLocals);
        assertEquals(2, r.maxStack);
        assertEquals(4 + 2 + 8, r.registerCount);

        ByteBuffer b = ByteBuffer.wrap(r.code).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(VmpOpV3.MAGIC, b.getInt(0));
        assertEquals(VmpOpV3.VERSION, b.getInt(4));
        assertEquals(VmpOpV3.HEADER_BYTES, 32);
        assertEquals(VmpOpV3.RECORD_BYTES, 24);
        int count = b.getInt(8);
        assertEquals(0, b.getInt(12));
        CRC32 crc = new CRC32();
        crc.update(r.code, VmpOpV3.HEADER_BYTES, r.code.length - VmpOpV3.HEADER_BYTES);
        assertEquals((int) crc.getValue(), b.getInt(16));
        assertEquals(r.registerCount, b.getInt(20));
        assertEquals(r.maxLocals, b.getInt(24));
        assertEquals(r.maxStack, b.getInt(28));
        assertEquals(VmpOpV3.HEADER_BYTES + count * VmpOpV3.RECORD_BYTES, r.code.length);

        Decoded d = decode(r);
        assertEquals(VmpOpV3.LLOAD, d.field(0, 0));
        assertEquals(VmpOpV3.L2I, d.field(1, 0));
        assertEquals(VmpOpV3.IRETURN, d.field(4, 0));
        assertEquals(VmpOpV3.END, d.field(count - 1, 0));
        for (int i = 0; i < count - 1; i++) assertNotEquals(VmpOpV3.END, d.field(i, 0));
    }

    @Test public void longAndDoubleUseTwoPhysicalRegistersAndWideMoves() {
        MethodNode m = empty("wide", "(JD)J");
        m.visitCode();
        m.visitVarInsn(Opcodes.DLOAD, 2);
        m.visitInsn(Opcodes.D2L);
        m.visitVarInsn(Opcodes.LLOAD, 0);
        m.visitInsn(Opcodes.LADD);
        m.visitInsn(Opcodes.LRETURN);
        m.maxLocals = 4;
        m.maxStack = 4;
        m.visitEnd();
        VmpTranslator.Result r = VmpTranslatorV3.translate(m);
        Decoded d = decode(r);
        // DLOAD 2 writes stack offset 0; D2L replaces the two slots in place.
        assertEquals(VmpOpV3.DLOAD, d.field(0, 0));
        assertEquals(4, d.field(0, 1));
        assertEquals(VmpOpV3.D2L, d.field(1, 0));
        assertEquals(4, d.field(1, 1));
        // LLOAD 0 lands on physical slot 2 because the first value is wide.
        assertEquals(VmpOpV3.LLOAD, d.field(2, 0));
        assertEquals(6, d.field(2, 1));
        assertEquals(VmpOpV3.LADD, d.field(3, 0));
        assertEquals(4, d.field(3, 1));
        assertEquals(4, d.field(3, 2));
        assertEquals(6, d.field(3, 3));
    }

    @Test public void arithmeticUsesLeftAndRightOperandOrder() {
        MethodNode m = empty("sub", "(II)I");
        m.visitCode();
        m.visitVarInsn(Opcodes.ILOAD, 0);
        m.visitVarInsn(Opcodes.ILOAD, 1);
        m.visitInsn(Opcodes.ISUB);
        m.visitInsn(Opcodes.IRETURN);
        m.maxLocals = 2;
        m.maxStack = 2;
        m.visitEnd();
        Decoded d = decode(VmpTranslatorV3.translate(m));
        int subtract = find(d, VmpOpV3.ISUB);
        assertEquals(2, d.field(subtract, 2)); // stack slot 0, left operand
        assertEquals(3, d.field(subtract, 3)); // stack slot 1, right operand
        assertEquals(2, d.field(subtract, 1)); // result overwrites slot 0
    }

    private static int find(Decoded d, int opcode) {
        for (int i = 0; i < d.count(); i++) if (d.field(i, 0) == opcode) return i;
        throw new AssertionError("opcode not found: " + opcode);
    }

    private static final class Sym {
        final String name; final int size;
        Sym(String name, int size) { this.name = name; this.size = size; }
        @Override public String toString() { return name; }
    }

    /** Executes the V3 register moves for a stack-permutation fixture. */
    private static Map<Integer, String> runStackFixture(String desc, Fixture f) {
        MethodNode m = empty("stack", desc);
        for (FixtureStep s : f.steps) s.emit(m);
        m.maxLocals = 16;
        m.maxStack = 16;
        if (f.returnOpcode == 0) {
            m.visitIincInsn(15, 0);
            m.visitInsn(Opcodes.RETURN);
        } else if (f.returnOpcode == Opcodes.RETURN) {
            m.visitInsn(Opcodes.RETURN);
        } else {
            m.visitInsn(f.returnOpcode);
        }
        m.visitEnd();
        VmpTranslator.Result r = VmpTranslatorV3.translate(m);
        Decoded d = decode(r);
        Map<Integer, Sym> regs = new HashMap<>();
        int slot = 0;
        Type[] args = Type.getArgumentTypes(desc);
        for (int i = 0; i < args.length; i++) {
            Sym s = new Sym("arg" + i, args[i].getSize());
            regs.put(slot, s);
            if (s.size == 2) regs.put(slot + 1, s);
            slot += s.size;
        }
        for (int pc = 0; pc < d.count(); pc++) {
            int op = d.field(pc, 0);
            int dst = d.field(pc, 1), a = d.field(pc, 2), b = d.field(pc, 3);
            if (op >= VmpOpV3.ILOAD && op <= VmpOpV3.ALOAD) {
                Sym s = regs.get(a);
                assertNotNull(s);
                regs.put(dst, s);
                if (s.size == 2) regs.put(dst + 1, s);
            } else if (op == VmpOpV3.IINC || (op >= VmpOpV3.ISTORE && op <= VmpOpV3.ASTORE)) {
                Sym s = regs.get(a);
                regs.put(dst, s);
                if (s != null && s.size == 2) regs.put(dst + 1, s);
            } else if (op == VmpOpV3.MOVE || op == VmpOpV3.MOVE_WIDE) {
                Sym s = regs.get(a);
                assertNotNull("source register " + a + " has no symbolic value", s);
                regs.put(dst, s);
                if (s.size == 2) regs.put(dst + 1, s);
            } else if (op == VmpOpV3.NOP || op == VmpOpV3.ICONST || op == VmpOpV3.LCONST
                    || op == VmpOpV3.FCONST || op == VmpOpV3.DCONST) {
                // Not used to seed identities in these fixtures.
            } else if (op == VmpOpV3.END || op == VmpOpV3.RETURN
                    || (op >= VmpOpV3.IRETURN && op <= VmpOpV3.ARETURN)
                    || op == VmpOpV3.ATHROW) {
                break;
            } else {
                throw new AssertionError("unexpected opcode in stack fixture: " + op);
            }
        }
        Map<Integer, String> out = new HashMap<>();
        for (Map.Entry<Integer, Sym> e : regs.entrySet()) {
            if (e.getKey() >= m.maxLocals && e.getKey() < m.maxLocals + m.maxStack) out.put(e.getKey() - m.maxLocals, e.getValue().name);
        }
        return out;
    }

    private interface FixtureStep { void emit(MethodNode m); }
    private static final class Fixture {
        final List<FixtureStep> steps = new ArrayList<>();
        final int returnOpcode;
        Fixture() { this(0); }
        Fixture(int returnOpcode) { this.returnOpcode = returnOpcode; }
    }
    private static FixtureStep load(int op, int var) { return m -> m.visitVarInsn(op, var); }
    private static FixtureStep stackOp(int op) { return m -> m.visitInsn(op); }
    private static FixtureStep store(int op, int var) { return m -> m.visitVarInsn(op, var); }

    private static void checkStack(String desc, Fixture f, String... expected) {
        Map<Integer, String> got = runStackFixture(desc, f);
        // Reconstruct expected physical slots from the declared argument types,
        // then compare every stack register that was written by the fixture.
        Map<String, Integer> widths = new HashMap<>();
        Type[] args = Type.getArgumentTypes(desc);
        for (int i = 0; i < args.length; i++) widths.put("arg" + i, args[i].getSize());
        int physical = 0;
        for (String name : expected) {
            for (int k = 0; k < widths.get(name); k++) {
                assertEquals(desc + " physical slot " + (physical + k), name, got.get(physical + k));
            }
            physical += widths.get(name);
        }
        assertTrue("unexpected extra stack slots: " + got, physical >= got.size());
    }

    private static boolean isWide(String desc, int argIndex) {
        Type[] args = Type.getArgumentTypes(desc);
        return argIndex < args.length && args[argIndex].getSize() == 2;
    }

    @Test public void allDupAndSwapFormsLowerToRegisterMoves() {
        Fixture dup = new Fixture();
        dup.steps.add(load(Opcodes.ILOAD, 0)); dup.steps.add(stackOp(Opcodes.DUP));
        dup.steps.add(store(Opcodes.ISTORE, 1)); dup.steps.add(store(Opcodes.ISTORE, 2));
        checkStack("(I)V", dup, "arg0", "arg0");

        Fixture dupX1 = new Fixture();
        dupX1.steps.add(load(Opcodes.ILOAD, 0)); dupX1.steps.add(load(Opcodes.ILOAD, 1));
        dupX1.steps.add(stackOp(Opcodes.DUP_X1));
        for (int i = 2; i <= 4; i++) dupX1.steps.add(store(Opcodes.ISTORE, i));
        checkStack("(II)V", dupX1, "arg1", "arg0", "arg1");

        Fixture dupX2a = new Fixture();
        for (int i = 0; i < 3; i++) dupX2a.steps.add(load(Opcodes.ILOAD, i));
        dupX2a.steps.add(stackOp(Opcodes.DUP_X2));
        for (int i = 3; i <= 6; i++) dupX2a.steps.add(store(Opcodes.ISTORE, i));
        checkStack("(III)V", dupX2a, "arg2", "arg0", "arg1", "arg2");

        Fixture dupX2b = new Fixture();
        dupX2b.steps.add(load(Opcodes.LLOAD, 0)); dupX2b.steps.add(load(Opcodes.ILOAD, 2));
        dupX2b.steps.add(stackOp(Opcodes.DUP_X2));
        dupX2b.steps.add(store(Opcodes.ISTORE, 3)); dupX2b.steps.add(store(Opcodes.LSTORE, 4));
        dupX2b.steps.add(store(Opcodes.ISTORE, 6));
        checkStack("(JI)V", dupX2b, "arg1", "arg0", "arg1");

        Fixture dup2a = new Fixture();
        dup2a.steps.add(load(Opcodes.ILOAD, 0)); dup2a.steps.add(load(Opcodes.ILOAD, 1));
        dup2a.steps.add(stackOp(Opcodes.DUP2));
        for (int i = 2; i <= 5; i++) dup2a.steps.add(store(Opcodes.ISTORE, i));
        checkStack("(II)V", dup2a, "arg0", "arg1", "arg0", "arg1");

        Fixture dup2b = new Fixture();
        dup2b.steps.add(load(Opcodes.LLOAD, 0)); dup2b.steps.add(stackOp(Opcodes.DUP2));
        dup2b.steps.add(store(Opcodes.LSTORE, 2)); dup2b.steps.add(store(Opcodes.LSTORE, 4));
        checkStack("(J)V", dup2b, "arg0", "arg0");

        Fixture dup2X1a = new Fixture();
        for (int i = 0; i < 3; i++) dup2X1a.steps.add(load(Opcodes.ILOAD, i));
        dup2X1a.steps.add(stackOp(Opcodes.DUP2_X1));
        for (int i = 3; i <= 7; i++) dup2X1a.steps.add(store(Opcodes.ISTORE, i));
        checkStack("(III)V", dup2X1a, "arg1", "arg2", "arg0", "arg1", "arg2");

        Fixture dup2X1b = new Fixture();
        dup2X1b.steps.add(load(Opcodes.ILOAD, 0)); dup2X1b.steps.add(load(Opcodes.LLOAD, 1));
        dup2X1b.steps.add(stackOp(Opcodes.DUP2_X1));
        dup2X1b.steps.add(store(Opcodes.LSTORE, 3)); dup2X1b.steps.add(store(Opcodes.ISTORE, 5));
        dup2X1b.steps.add(store(Opcodes.LSTORE, 6));
        checkStack("(IJ)V", dup2X1b, "arg1", "arg0", "arg1");

        Fixture swap = new Fixture();
        swap.steps.add(load(Opcodes.ILOAD, 0)); swap.steps.add(load(Opcodes.ILOAD, 1));
        swap.steps.add(stackOp(Opcodes.SWAP));
        swap.steps.add(store(Opcodes.ISTORE, 2)); swap.steps.add(store(Opcodes.ISTORE, 3));
        checkStack("(II)V", swap, "arg1", "arg0");
    }

    @Test public void allFourDup2X2FormsUseIndependentCopyAndBelowGroups() {
        Fixture f1 = new Fixture();
        for (int i = 0; i < 4; i++) f1.steps.add(load(Opcodes.ILOAD, i));
        f1.steps.add(stackOp(Opcodes.DUP2_X2));
        for (int i = 4; i <= 9; i++) f1.steps.add(store(Opcodes.ISTORE, i));
        checkStack("(IIII)V", f1, "arg2", "arg3", "arg0", "arg1", "arg2", "arg3");

        Fixture f2 = new Fixture();
        f2.steps.add(load(Opcodes.LLOAD, 0)); f2.steps.add(load(Opcodes.ILOAD, 2)); f2.steps.add(load(Opcodes.ILOAD, 3));
        f2.steps.add(stackOp(Opcodes.DUP2_X2));
        f2.steps.add(store(Opcodes.ISTORE, 4)); f2.steps.add(store(Opcodes.ISTORE, 5));
        f2.steps.add(store(Opcodes.LSTORE, 6));
        f2.steps.add(store(Opcodes.ISTORE, 8)); f2.steps.add(store(Opcodes.ISTORE, 9));
        checkStack("(JII)V", f2, "arg1", "arg2", "arg0", "arg1", "arg2");

        Fixture f3 = new Fixture();
        f3.steps.add(load(Opcodes.ILOAD, 0)); f3.steps.add(load(Opcodes.ILOAD, 1)); f3.steps.add(load(Opcodes.LLOAD, 2));
        f3.steps.add(stackOp(Opcodes.DUP2_X2));
        f3.steps.add(store(Opcodes.LSTORE, 4)); f3.steps.add(store(Opcodes.ISTORE, 6));
        f3.steps.add(store(Opcodes.ISTORE, 7)); f3.steps.add(store(Opcodes.LSTORE, 8));
        checkStack("(IIJ)V", f3, "arg2", "arg0", "arg1", "arg2");

        Fixture f4 = new Fixture();
        f4.steps.add(load(Opcodes.LLOAD, 0)); f4.steps.add(load(Opcodes.LLOAD, 2));
        f4.steps.add(stackOp(Opcodes.DUP2_X2));
        for (int i = 4; i <= 9; i += 2) f4.steps.add(store(Opcodes.LSTORE, i));
        checkStack("(JJ)V", f4, "arg1", "arg0", "arg1");
    }

    @Test public void popPop2BecomeNoOpsNotLegacyStackOpcodes() {
        for (int pop : new int[]{Opcodes.POP, Opcodes.POP2}) {
            MethodNode m = empty("pop", pop == Opcodes.POP ? "(I)V" : "(J)V");
            m.visitCode();
            if (pop == Opcodes.POP) m.visitVarInsn(Opcodes.ILOAD, 0);
            else m.visitVarInsn(Opcodes.LLOAD, 0);
            m.visitInsn(pop);
            m.visitInsn(Opcodes.RETURN);
            m.visitEnd();
            Decoded d = decode(VmpTranslatorV3.translate(m));
            for (int i = 0; i < d.count(); i++) {
                int op = d.field(i, 0);
                assertTrue(op < 0x20 || op > 0x28);
            }
        }
    }

    @Test public void zeroArgumentCallsAndWideArgumentSlotsAreExact() {
        MethodNode staticCall = empty("staticCall", "(Ljava/lang/String;)I");
        staticCall.visitCode();
        staticCall.visitVarInsn(Opcodes.ALOAD, 0);
        staticCall.visitMethodInsn(Opcodes.INVOKESTATIC, "pkg/Helper", "zero", "()I", false);
        staticCall.visitInsn(Opcodes.IRETURN);
        staticCall.visitEnd();
        Decoded d = decode(VmpTranslatorV3.translate(staticCall));
        int call = find(d, VmpOpV3.INVOKESTATIC);
        assertEquals(0, d.field(call, 2)); // static call receiver is zero
        assertEquals(0, d.field(call, 3)); // zero arguments
        assertEquals(0, d.field(call, 5)); // zero physical argument slots

        MethodNode instanceCall = empty("instanceCall", "(Lpkg/Helper;)I");
        instanceCall.visitCode();
        instanceCall.visitVarInsn(Opcodes.ALOAD, 0);
        instanceCall.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "pkg/Helper", "zero", "()I", false);
        instanceCall.visitInsn(Opcodes.IRETURN);
        instanceCall.visitEnd();
        d = decode(VmpTranslatorV3.translate(instanceCall));
        call = find(d, VmpOpV3.INVOKEVIRTUAL);
        // The receiver was pushed onto operand-stack slot 0, which maps to
        // physical register maxLocals + 0 (not local register 0).
        assertEquals(16, d.field(call, 2));
        assertEquals(0, d.field(call, 3));
        assertEquals(0, d.field(call, 5));

        MethodNode withWide = empty("wideArgs", "(JD)J");
        withWide.visitCode();
        withWide.visitVarInsn(Opcodes.LLOAD, 0);
        withWide.visitVarInsn(Opcodes.DLOAD, 2);
        withWide.visitMethodInsn(Opcodes.INVOKESTATIC, "pkg/Helper", "sum", "(JD)J", false);
        withWide.visitInsn(Opcodes.LRETURN);
        withWide.visitEnd();
        d = decode(VmpTranslatorV3.translate(withWide));
        call = find(d, VmpOpV3.INVOKESTATIC);
        assertEquals(0, d.field(call, 2));
        // The first wide argument is the first operand-stack slot: maxLocals + 0.
        assertEquals(16, d.field(call, 3));
        assertEquals(4, d.field(call, 5));
    }

    @Test public void classConstantsAndExceptionTableUseFrozenDescriptors() {
        MethodNode m = empty("exceptions", "()I");
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        m.visitCode();
        m.visitLdcInsn(Type.getObjectType("java/lang/String"));
        m.visitInsn(Opcodes.POP);
        m.tryCatchBlocks.add(new org.objectweb.asm.tree.TryCatchBlockNode(start, end, handler, null));
        m.tryCatchBlocks.add(new org.objectweb.asm.tree.TryCatchBlockNode(start, end, handler,
                "java/lang/IllegalArgumentException"));
        m.instructions.add(start);
        m.visitInsn(Opcodes.NOP);
        m.instructions.add(end);
        m.visitInsn(Opcodes.ICONST_0);
        m.visitInsn(Opcodes.IRETURN);
        m.instructions.add(handler);
        m.visitVarInsn(Opcodes.ASTORE, 0);
        m.visitInsn(Opcodes.ICONST_1);
        m.visitInsn(Opcodes.IRETURN);
        m.maxLocals = 1;
        m.maxStack = 1;
        m.visitEnd();
        VmpTranslator.Result r = VmpTranslatorV3.translate(m);
        boolean classDescriptor = false;
        boolean catchDescriptor = false;
        for (Object o : r.cpRaw) {
            String s = String.valueOf(o);
            if (s.equals("C:Ljava/lang/String;")) classDescriptor = true;
            if (s.equals("C:Ljava/lang/IllegalArgumentException;")) catchDescriptor = true;
        }
        assertTrue(classDescriptor);
        assertTrue(catchDescriptor);
        assertEquals(2, r.exceptions.length);
        assertEquals(4, r.exceptions[0].length);
        assertEquals(VmpOpV3.CATCH_ANY, r.exceptions[0][3]);
        for (int[] row : r.exceptions) { assertTrue(row[0] >= 0); assertTrue(row[1] >= row[0]); assertTrue(row[2] >= row[1]); }
        assertEquals(4, r.exceptions[1].length);
        int typedCp = r.exceptions[1][3];
        assertTrue(typedCp >= 0 && typedCp < r.cpRaw.length);
        assertEquals("C:Ljava/lang/IllegalArgumentException;", r.cpRaw[typedCp]);
        assertTrue(r.exceptions[1][0] >= 0 && r.exceptions[1][2] < r.registerCount);
    }

    @Test public void unsupportedAndUnsafeOperationsAreRejectedNotSilentlyFallbacked() {
        MethodNode create = empty("create", "()Ljava/lang/Object;");
        create.visitCode();
        create.visitTypeInsn(Opcodes.NEW, "java/lang/Object");
        create.visitInsn(Opcodes.ARETURN);
        create.visitEnd();
        try {
            VmpTranslatorV3.translate(create);
            fail("NEW without matching <init> must be rejected by ISA v3");
        } catch (VmpTranslator.UnsupportedOpcodeException expected) {
            assertTrue(expected.getMessage().toLowerCase().contains("unsupported opcode"));
        }

        MethodNode ctor = empty("ctor", "()V");
        ctor.visitCode();
        ctor.visitInsn(Opcodes.RETURN);
        ctor.visitEnd();
        ctor.name = "<init>";
        try {
            VmpTranslatorV3.translate(ctor);
            fail("constructors must be rejected by ISA v3");
        } catch (VmpTranslator.UnsupportedOpcodeException expected) {
            assertTrue(expected.getMessage().contains("constructor"));
        }
    }

    @Test public void interleaveKeepsBranchTargetsInsideRecordSpace() {
        MethodNode m = empty("loop", "(I)I");
        LabelNode head = new LabelNode();
        LabelNode exit = new LabelNode();
        m.visitCode();
        m.visitInsn(Opcodes.ICONST_0);
        m.visitVarInsn(Opcodes.ISTORE, 1);
        m.visitLabel(head.getLabel());
        m.visitVarInsn(Opcodes.ILOAD, 1);
        m.visitVarInsn(Opcodes.ILOAD, 0);
        m.visitJumpInsn(Opcodes.IF_ICMPGE, exit.getLabel());
        m.visitIincInsn(1, 1);
        m.visitJumpInsn(Opcodes.GOTO, head.getLabel());
        m.visitLabel(exit.getLabel());
        m.visitVarInsn(Opcodes.ILOAD, 1);
        m.visitInsn(Opcodes.IRETURN);
        m.visitEnd();
        Decoded d = decode(VmpTranslatorV3.translate(m, 4));
        int branches = 0;
        for (int i = 0; i < d.count(); i++) {
            int op = d.field(i, 0);
            if ((op >= VmpOpV3.IFEQ && op <= VmpOpV3.GOTO)) {
                int target = d.field(i, 5);
                assertTrue("branch target " + target, target >= 0 && target < d.count());
                branches++;
            }
        }
        assertEquals(2, branches);
        assertEquals(VmpOpV3.END, d.field(d.count() - 1, 0));
    }

    @Test public void rejectedOpcodesCarryOpcodeNameAndInstructionIndex() {
        MethodNode create = empty("create", "()Ljava/lang/Object;");
        create.visitCode();
        create.visitInsn(Opcodes.ACONST_NULL);
        create.visitTypeInsn(Opcodes.NEW, "java/lang/Object");
        create.visitInsn(Opcodes.ARETURN);
        create.visitEnd();
        String reason = VmpTranslatorV3.ineligibilityReason(create);
        assertNotNull(reason);
        assertTrue(reason, reason.contains("NEW (187)") && reason.contains("instruction index 1"));
        assertNull("supported arithmetic must remain eligible", VmpTranslatorV3.ineligibilityReason(simpleAdd()));
    }

    @Test public void newWithMatchingConstructorTranslatesToNewAndConstructorRecords() {
        MethodNode create = empty("create", "()Ljava/lang/Object;");
        create.visitCode();
        create.visitTypeInsn(Opcodes.NEW, "java/lang/Object");
        create.visitInsn(Opcodes.DUP);
        create.visitMethodInsn(Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        create.visitInsn(Opcodes.ARETURN);
        create.visitEnd();
        Decoded d = decode(VmpTranslatorV3.translate(create));
        int newCount = 0;
        int ctorCount = 0;
        for (int i = 0; i < d.count(); i++) {
            if (d.field(i, 0) == VmpOpV3.NEW) newCount++;
            if (d.field(i, 0) == VmpOpV3.CONSTRUCTOR) ctorCount++;
        }
        assertEquals(1, newCount);
        assertEquals(1, ctorCount);
        assertNull(VmpTranslatorV3.ineligibilityReason(create));
    }

    @Test public void categoryTwoDup2AndSwapLoweringMatchesVerifierShapes() {
        MethodNode dup2 = empty("dup2", "()J");
        dup2.visitCode();
        dup2.visitInsn(Opcodes.LCONST_0);
        dup2.visitInsn(Opcodes.DUP2);
        dup2.visitInsn(Opcodes.LADD);
        dup2.visitInsn(Opcodes.LRETURN);
        dup2.visitEnd();
        Decoded d = decode(VmpTranslatorV3.translate(dup2));
        assertTrue("DUP2 must emit explicit wide register moves", countOp(d, VmpOpV3.MOVE_WIDE) >= 3);

        MethodNode swap = empty("swap", "()I");
        swap.visitCode();
        swap.visitInsn(Opcodes.ICONST_1);
        swap.visitInsn(Opcodes.ICONST_2);
        swap.visitInsn(Opcodes.SWAP);
        swap.visitInsn(Opcodes.ISUB);
        swap.visitInsn(Opcodes.IRETURN);
        swap.visitEnd();
        Decoded s = decode(VmpTranslatorV3.translate(swap));
        assertTrue("SWAP must use scratch registers", countOp(s, VmpOpV3.MOVE) >= 4);
    }

    private static MethodNode simpleAdd() {
        MethodNode m = empty("add", "(II)I");
        m.visitCode();
        m.visitVarInsn(Opcodes.ILOAD, 0);
        m.visitVarInsn(Opcodes.ILOAD, 1);
        m.visitInsn(Opcodes.IADD);
        m.visitInsn(Opcodes.IRETURN);
        m.maxLocals = 2;
        m.maxStack = 2;
        m.visitEnd();
        return m;
    }

    private static int countOp(Decoded d, int opcode) {
        int n = 0;
        for (int i = 0; i < d.count(); i++) if (d.field(i, 0) == opcode) n++;
        return n;
    }

    @Test public void exceptionOnlyMethodsWithoutNewAreEligibleAndRetainTable() {
        MethodNode divide = empty("divide", "(I)I");
        LabelNode start = new LabelNode();
        LabelNode end = new LabelNode();
        LabelNode handler = new LabelNode();
        divide.visitCode();
        divide.instructions.add(start);
        divide.visitIntInsn(Opcodes.BIPUSH, 100);
        divide.visitVarInsn(Opcodes.ILOAD, 0);
        divide.visitInsn(Opcodes.IDIV);
        divide.instructions.add(end);
        divide.visitInsn(Opcodes.IRETURN);
        divide.instructions.add(handler);
        divide.visitVarInsn(Opcodes.ASTORE, 1);
        divide.visitInsn(Opcodes.ICONST_M1);
        divide.visitInsn(Opcodes.IRETURN);
        divide.tryCatchBlocks.add(new org.objectweb.asm.tree.TryCatchBlockNode(
                start, end, handler, "java/lang/ArithmeticException"));
        divide.maxLocals = 2;
        divide.maxStack = 2;
        divide.visitEnd();
        assertNull(VmpTranslatorV3.ineligibilityReason(divide));
        VmpTranslator.Result r = VmpTranslatorV3.translate(divide);
        assertEquals(1, r.exceptions.length);
        assertTrue(r.exceptions[0][0] < r.exceptions[0][1]);
        assertTrue(r.exceptions[0][2] >= r.exceptions[0][1]);
    }
}
