package com.kbox.core.vmp;

import com.kbox.core.BuildStateScope;
import com.kbox.core.ProtectionPipeline;
import com.kbox.runtime.HardwareKeyRing;
import com.kbox.runtime.ChaCha20;
import org.objectweb.asm.ClassReader;
import org.junit.Test;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.HashMap;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.*;

public class VmpMethodInjectorRegressionTest {

    @Test public void reportsOnlyMethodsWhoseBodiesWereRewritten() {
        ClassNode owner = classNode(Opcodes.ACC_PUBLIC, "example/Target");
        MethodNode method = constantMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "value");
        owner.methods.add(method);

        String key = owner.name + "#" + method.name + "#" + method.desc;
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        planned.put(key, VmpTranslator.translate(method));

        Set<String> injected = new VmpMethodInjector().rewrite(owner, planned);

        assertEquals(java.util.Collections.singleton(key), injected);
        boolean dispatchStubFound = false;
        for (org.objectweb.asm.tree.AbstractInsnNode insn = method.instructions.getFirst();
             insn != null; insn = insn.getNext()) {
            if (insn instanceof MethodInsnNode) {
                MethodInsnNode call = (MethodInsnNode) insn;
                if ("com/kbox/runtime/VmpInterpreter".equals(call.owner)
                        && "execute".equals(call.name)) {
                    dispatchStubFound = true;
                }
            }
        }
        assertTrue("the original body was replaced by the VMP dispatch stub", dispatchStubFound);
    }

    @Test public void failedSecondInjectionRollsBackWholeClassTransaction() {
        ClassNode owner = classNode(Opcodes.ACC_PUBLIC, "example/Rollback");
        MethodNode first = constantMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "first");
        MethodNode second = constantMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "second");
        // Constructors are explicitly rejected by V2. Put the eligible method
        // first in the list so it is mutated before the second method fails.
        owner.methods.add(first);
        owner.methods.add(second);
        String firstKey = owner.name + "#first#()I";
        String secondKey = owner.name + "#second#()I";
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        planned.put(firstKey, VmpTranslator.translate(first));
        // Force the second injection to fail through the unsupported-ISA
        // branch after the first method has already been rewritten.
        VmpTranslator.Result bad = new VmpTranslator.Result(new byte[0], new Object[0], 0, 0, 0, null, 0, 99);
        planned.put(secondKey, bad);

        int originalFields = owner.fields.size();
        int firstInsnCount = first.instructions.size();
        Set<String> injected = new VmpMethodInjector().rewrite(owner, planned);

        assertTrue("failed transaction reports no injected methods", injected.isEmpty());
        assertEquals("all injected fields restored", originalFields, owner.fields.size());
        assertEquals("first method body restored", firstInsnCount, first.instructions.size());
        assertEquals("second method body restored", 2, second.instructions.size());
        assertFalse(planned.containsKey(firstKey));
        assertFalse(planned.containsKey(secondKey));
    }

    @Test public void interfaceMethodsAreNotReportedAsInjected() {
        ClassNode owner = classNode(Opcodes.ACC_PUBLIC | Opcodes.ACC_INTERFACE,
                "example/Contract");
        MethodNode method = constantMethod(Opcodes.ACC_PUBLIC | Opcodes.ACC_STATIC, "value");
        owner.methods.add(method);

        String key = owner.name + "#" + method.name + "#" + method.desc;
        Map<String, VmpTranslator.Result> planned = new HashMap<>();
        planned.put(key, VmpTranslator.translate(method));

        Set<String> injected = new VmpMethodInjector().rewrite(owner, planned);

        assertTrue(injected.isEmpty());
        assertFalse(planned.containsKey(key));
        assertEquals("the skipped method body remains intact", 2, method.instructions.size());
    }

    @Test public void vmpKeyEnvelopeUsesTheCurrentProductSeed() {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seedA = new byte[32];
                byte[] seedB = new byte[32];
                java.util.Arrays.fill(seedA, (byte) 0x35);
                java.util.Arrays.fill(seedB, (byte) 0x6A);
                byte[] payload = new byte[]{1, 2, 3, 4};

                HardwareKeyRing.attachBuildSeed(seedA);
                byte[] envelope = HardwareKeyRing.aesGcmEncrypt(
                        HardwareKeyRing.vmpMaster(), payload);
                assertNotNull(envelope);
                assertArrayEquals(payload, HardwareKeyRing.aesGcmDecrypt(
                        HardwareKeyRing.vmpMaster(), envelope));

                HardwareKeyRing.attachBuildSeed(seedB);
                assertNull(HardwareKeyRing.aesGcmDecrypt(
                        HardwareKeyRing.vmpMaster(), envelope));
            }
        }
    }

    @Test public void identicalProgramsGetDifferentPerMethodMappingsAndRoundTrip() throws Exception {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x4D);
                HardwareKeyRing.attachBuildSeed(seed);

                VmpTranslator.Result firstMethod = checksumMethod("checksum");
                VmpTranslator.Result secondMethod = checksumMethod("checksumMirror");
                VmpMethodInjector.EncryptedProgram first = VmpMethodInjector.encrypt(firstMethod);
                VmpMethodInjector.EncryptedProgram second = VmpMethodInjector.encrypt(secondMethod);
                byte[] firstKey = unwrap(first);
                byte[] secondKey = unwrap(second);

                assertArrayEquals("the fixture methods have the same logical program",
                        firstMethod.code, secondMethod.code);
                assertFalse("different methods get independent keys", Arrays.equals(firstKey, secondKey));
                assertFalse("different methods get distinct encoded streams", Arrays.equals(first.code, second.code));
                assertFalse("opcode permutations differ",
                        Arrays.equals(VmpMethodInjector.opcodePerm(firstKey),
                                VmpMethodInjector.opcodePerm(secondKey)));
                assertFalse("handler-slot layouts differ",
                        Arrays.equals(VmpMethodInjector.microPerm(firstKey),
                                VmpMethodInjector.microPerm(secondKey)));
                assertArrayEquals(firstMethod.code, decode(first, firstKey));
                assertArrayEquals(secondMethod.code, decode(second, secondKey));
            }
        }
    }

    @Test public void restrictedAutomaticLifterRecoversArithmeticLoopSemantics() throws Exception {
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                byte[] seed = new byte[32];
                Arrays.fill(seed, (byte) 0x29);
                HardwareKeyRing.attachBuildSeed(seed);

                VmpMethodInjector.EncryptedProgram program =
                        VmpMethodInjector.encrypt(checksumMethod("checksum"));
                byte[] lifted = decode(program, unwrap(program));
                for (int input = -8; input <= 2048; input++) {
                    assertEquals("lifted semantics for input " + input,
                            VmpTestFixture.checksum(input), executeRestrictedLift(lifted, input));
                }
                assertEquals(VmpTestFixture.checksum(Integer.MIN_VALUE),
                        executeRestrictedLift(lifted, Integer.MIN_VALUE));
            }
        }
    }

    private static VmpTranslator.Result checksumMethod(String methodName) throws Exception {
        String resource = "/com/kbox/core/vmp/VmpTestFixture.class";
        try (java.io.InputStream in = VmpTestFixture.class.getResourceAsStream(resource)) {
            assertNotNull("compiled fixture class is on the test class path", in);
            ClassNode owner = new ClassNode(Opcodes.ASM9);
            new ClassReader(in).accept(owner, 0);
            for (MethodNode method : owner.methods) {
                if (methodName.equals(method.name) && "(I)I".equals(method.desc)) {
                    return VmpTranslator.translate(method);
                }
            }
        }
        throw new AssertionError(methodName + " fixture method was not found");
    }

    private static byte[] unwrap(VmpMethodInjector.EncryptedProgram program) {
        byte[] key = HardwareKeyRing.aesGcmDecrypt(
                HardwareKeyRing.vmpMaster(), program.wrappedK);
        assertNotNull("test can unwrap the per-method key from the build seed", key);
        return key;
    }

    private static byte[] decode(VmpMethodInjector.EncryptedProgram program, byte[] key) {
        byte[] code = program.code.clone();
        ChaCha20.Keystream stream = new ChaCha20.Keystream(key);
        int[] inverse = VmpMethodInjector.inversePerm(VmpMethodInjector.opcodePerm(key));
        int twin = VmpMethodInjector.opcodeTwin(key);
        for (int i = 0; i < code.length; i++) code[i] ^= stream.at(i);
        for (int pc = 0; pc < code.length;) {
            int stored = code[pc] & 0xFF;
            int opcode = inverse[stored ^ twin];
            code[pc] = (byte) opcode;
            if (opcode == (VmpOp.END & 0xFF)) break;
            int operands = VmpOp.operandBytes(opcode);
            if (operands < 0 || pc + 1 + operands > code.length) {
                throw new AssertionError("invalid lifted instruction at pc " + pc);
            }
            pc += 1 + operands;
        }
        return code;
    }

    /** Deliberately limited proof-of-concept lifter for VmpTestFixture.checksum. */
    private static int executeRestrictedLift(byte[] code, int argument) {
        int[] locals = new int[8];
        int[] stack = new int[16];
        locals[0] = argument;
        int sp = 0;
        int pc = 0;
        int steps = 0;
        while (pc < code.length && steps++ < 100000) {
            int op = code[pc++] & 0xFF;
            switch (op) {
                case VmpOp.ICONST:
                    stack[sp++] = readInt(code, pc);
                    pc += 4;
                    break;
                case VmpOp.ILOAD:
                    stack[sp++] = locals[readUnsignedShort(code, pc)];
                    pc += 2;
                    break;
                case VmpOp.ISTORE:
                    locals[readUnsignedShort(code, pc)] = stack[--sp];
                    pc += 2;
                    break;
                case VmpOp.IADD: {
                    int right = stack[--sp];
                    stack[sp - 1] += right;
                    break;
                }
                case VmpOp.IMUL: {
                    int right = stack[--sp];
                    stack[sp - 1] *= right;
                    break;
                }
                case VmpOp.IXOR: {
                    int right = stack[--sp];
                    stack[sp - 1] ^= right;
                    break;
                }
                case VmpOp.IUSHR: {
                    int shift = stack[--sp];
                    stack[sp - 1] >>>= shift;
                    break;
                }
                case VmpOp.IINC: {
                    int slot = readUnsignedShort(code, pc);
                    locals[slot] += readInt(code, pc + 2);
                    pc += 6;
                    break;
                }
                case VmpOp.IF_ICMPLT:
                case VmpOp.IF_ICMPGE: {
                    int target = readInt(code, pc);
                    pc += 4;
                    int right = stack[--sp];
                    int left = stack[--sp];
                    if ((op == (VmpOp.IF_ICMPLT & 0xFF) && left < right)
                            || (op == (VmpOp.IF_ICMPGE & 0xFF) && left >= right)) pc = target;
                    break;
                }
                case VmpOp.GOTO:
                    pc = readInt(code, pc);
                    break;
                case VmpOp.IRETURN & 0xFF:
                    return stack[--sp];
                case VmpOp.END & 0xFF:
                    throw new AssertionError("lifted method ended without IRETURN");
                default:
                    throw new AssertionError("restricted lifter does not support opcode 0x"
                            + Integer.toHexString(op));
            }
        }
        throw new AssertionError("restricted lifter exceeded its instruction budget");
    }

    private static int readInt(byte[] bytes, int at) {
        return ((bytes[at] & 0xFF) << 24) | ((bytes[at + 1] & 0xFF) << 16)
                | ((bytes[at + 2] & 0xFF) << 8) | (bytes[at + 3] & 0xFF);
    }

    private static int readUnsignedShort(byte[] bytes, int at) {
        return ((bytes[at] & 0xFF) << 8) | (bytes[at + 1] & 0xFF);
    }

    private static ClassNode classNode(int access, String name) {
        ClassNode node = new ClassNode(Opcodes.ASM9);
        node.version = Opcodes.V1_8;
        node.access = access;
        node.name = name;
        node.superName = "java/lang/Object";
        node.interfaces = new java.util.ArrayList<>();
        node.fields = new java.util.ArrayList<>();
        node.methods = new java.util.ArrayList<>();
        return node;
    }

    private static MethodNode constantMethod(int access, String name) {
        MethodNode method = new MethodNode(Opcodes.ASM9, access, name, "()I", null, null);
        method.visitCode();
        method.visitInsn(Opcodes.ICONST_3);
        method.visitInsn(Opcodes.IRETURN);
        method.visitMaxs(1, 0);
        method.visitEnd();
        return method;
    }
}
