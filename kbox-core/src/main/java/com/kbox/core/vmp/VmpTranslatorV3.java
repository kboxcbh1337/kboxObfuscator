package com.kbox.core.vmp;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.Frame;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * KBox Obfuscator NextGen20261220 VMP ISA v3 translator.
 *
 * <p>V3 is a register machine, not a stack interpreter: JVM locals occupy
 * registers [0,maxLocals), JVM operand-stack physical slots occupy registers
 * [maxLocals,maxLocals+maxStack), and eight reserved scratch registers follow.
 * Long/double values occupy two adjacent physical registers. The translator
 * consumes ASM's verified frame model to resolve every slot and lowers all
 * stack manipulation into explicit MOVE/MOVE_WIDE records.
 */
public final class VmpTranslatorV3 {
    public static final int SCRATCH_REGISTERS = 8;
    private static final int MAX_RECORDS = 8_000_000;
    private static final int MAX_REGISTERS = 2_000_000;

    private VmpTranslatorV3() {}

    public static boolean isSupported(String owner, MethodNode mn) {
        try {
            translate(owner, mn, 0);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public static boolean isSupported(MethodNode mn) {
        return isSupported("KBox/VmpSyntheticOwner", mn);
    }

    public static VmpTranslator.Result translate(MethodNode mn) {
        return translate("KBox/VmpSyntheticOwner", mn, 0);
    }

    public static VmpTranslator.Result translate(MethodNode mn, int interleaveStrength) {
        return translate("KBox/VmpSyntheticOwner", mn, interleaveStrength);
    }

    public static VmpTranslator.Result translate(String owner, MethodNode source,
                                                  int interleaveStrength) {
        if (source == null) throw new IllegalArgumentException("V3 method node must not be null");
        if (owner == null || owner.isEmpty()) owner = "KBox/VmpSyntheticOwner";
        if ((source.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "native/abstract method has no bytecode");
        }
        if ("<clinit>".equals(source.name)) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "class initializers are excluded from V3 virtualization");
        }
        if ("<init>".equals(source.name)) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "direct constructor virtualization is outside the V3 verifier-safe matrix");
        }

        MethodNode mn = source;
        if (VmpLowering.needsLowering(source)) {
            try {
                mn = VmpLowering.lowerV2(source);
            } catch (VmpLowering.Unsupported ex) {
                throw new VmpTranslator.UnsupportedOpcodeException(-1, ex.getMessage());
            }
        }
        // Methods transformed by earlier passes (CFG/constant/pump) can carry a
        // stale maxStack/maxLocals. ASM's Analyzer enforces those declared limits,
        // so valid methods otherwise fail with "Insufficient maximum stack size".
        // Recompute frame bounds before analyzing; this is metadata-only and does
        // not change semantic instructions.
        try {
            org.objectweb.asm.tree.ClassNode tmpCn = new org.objectweb.asm.tree.ClassNode();
            tmpCn.version = 52;
            tmpCn.access = Opcodes.ACC_PUBLIC;
            tmpCn.name = owner;
            tmpCn.superName = "java/lang/Object";
            org.objectweb.asm.tree.MethodNode copy = new org.objectweb.asm.tree.MethodNode(
                    mn.access, mn.name, mn.desc, mn.signature,
                    mn.exceptions == null ? null : mn.exceptions.toArray(new String[0]));
            for (org.objectweb.asm.tree.AbstractInsnNode ins = mn.instructions.getFirst(); ins != null; ins = ins.getNext()) copy.instructions.add(ins.clone(null));
            copy.tryCatchBlocks.addAll(mn.tryCatchBlocks);
            copy.maxLocals = mn.maxLocals;
            copy.maxStack = mn.maxStack;
            tmpCn.methods.add(copy);
            org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                    org.objectweb.asm.ClassWriter.COMPUTE_FRAMES) {
                @Override protected ClassLoader getClassLoader() { return VmpTranslatorV3.class.getClassLoader(); }
            };
            tmpCn.accept(cw);
            byte[] recomputed = cw.toByteArray();
            org.objectweb.asm.tree.ClassNode reread = new org.objectweb.asm.tree.ClassNode();
            new org.objectweb.asm.ClassReader(recomputed).accept(reread, 0);
            for (org.objectweb.asm.tree.MethodNode rm : reread.methods) {
                if (rm.name.equals(mn.name) && rm.desc.equals(mn.desc)) {
                    if (rm.maxLocals > mn.maxLocals) mn.maxLocals = rm.maxLocals;
                    if (rm.maxStack > mn.maxStack) mn.maxStack = rm.maxStack;
                    break;
                }
            }
        } catch (Throwable ignored) {
            // Temporary class frame computation can fail for unusual handler
            // shapes. A bounded upper estimate lets the Analyzer validate real
            // frames instead of rejecting a valid method from stale maxStack.
            int estimate = Math.min(MAX_REGISTERS / 2, mn.instructions.size() + 8);
            if (estimate > mn.maxStack) mn.maxStack = estimate;
            // Fall back to the original frame values; Analyzer below still fails
            // closed with a precise diagnostic instead of miscompiling.
        }
        Frame<BasicValue>[] frames;
        try {
            frames = new Analyzer<BasicValue>(
                    new BasicInterpreter()).analyze(owner, mn);
        } catch (AnalyzerException ex) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "V3 frame analysis failed: " + ex.getMessage());
        } catch (RuntimeException ex) {
            if (System.getProperty("kbox.debug.v3") != null) ex.printStackTrace();
            if (ex instanceof VmpTranslator.UnsupportedOpcodeException) throw ex;
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "V3 frame analysis failed: " + ex);
        }

        int maxLocals = mn.maxLocals;
        int maxStack = mn.maxStack;
        long scratchBaseLong = (long) maxLocals + maxStack;
        long registerCountLong = scratchBaseLong + SCRATCH_REGISTERS;
        if (maxLocals < 0 || maxStack < 0 || registerCountLong > MAX_REGISTERS) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "V3 register frame exceeds limit: locals=" + maxLocals
                            + ", stack=" + maxStack);
        }
        int scratchBase = (int) scratchBaseLong;
        // ASM's Analyzer may grow maxLocals/maxStack while building frames.
        // Recompute the frozen machine header from the analyzed MethodNode.
        maxLocals = mn.maxLocals;
        maxStack = mn.maxStack;
        scratchBaseLong = (long) maxLocals + maxStack;
        registerCountLong = scratchBaseLong + SCRATCH_REGISTERS;
        if (maxLocals < 0 || maxStack < 0 || registerCountLong > MAX_REGISTERS) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "V3 analyzed register frame exceeds limit: locals=" + maxLocals
                            + ", stack=" + maxStack);
        }
        scratchBase = (int) scratchBaseLong;
        int registerCount = (int) registerCountLong;

        Map<LabelNode, Integer> labelRec = new HashMap<>();
        List<Rec> records = new ArrayList<>();
        List<Pending> pending = new ArrayList<>();
        ConstantPool cp = new ConstantPool();
        int effectiveStrength = Math.max(0, Math.min(interleaveStrength, 4));
        long seq = 0;
        InsnList insns = mn.instructions;
        for (int i = 0; i < insns.size(); i++) {
            AbstractInsnNode n = insns.get(i);
            if (n instanceof LabelNode) {
                labelRec.put((LabelNode) n, records.size());
                continue;
            }
            if (!isRealInstruction(n)) {
                if (n.getOpcode() >= 0) {
                    throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode(),
                            "unknown pseudo-instruction with opcode");
                }
                continue;
            }
            Frame<BasicValue> before = i < frames.length ? frames[i] : null;
            Frame<BasicValue> after = afterFrame(insns, frames, i);
            if (before != null) {
                List<Rec> emitted;
                try {
                    emitted = encode(owner, n, i, before, after, maxLocals, maxStack,
                            scratchBase, registerCount, cp, pending, insns);
                } catch (VmpTranslator.UnsupportedOpcodeException ex) {
                    throw atInstruction(n.getOpcode(), i, ex.getMessage());
                } catch (RuntimeException ex) {
                    throw atInstruction(n.getOpcode(), i, ex.toString());
                }
                if (emitted.isEmpty()) {
                    throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode(),
                            "instruction produced no V3 record");
                }
                records.addAll(emitted);
                if (records.size() > MAX_RECORDS) {
                    throw new VmpTranslator.UnsupportedOpcodeException(-1, "too many V3 records");
                }
                if (effectiveStrength > 0) {
                    int fillers = fillerNops(seq++, effectiveStrength);
                    for (int k = 0; k < fillers; k++) {
                        records.add(new Rec(VmpOpV3.NOP, 0, 0, 0, 0, 0));
                    }
                }
                continue;
            }
            if (n instanceof JumpInsnNode || n.getOpcode() == Opcodes.ATHROW
                    || (n.getOpcode() >= Opcodes.IRETURN && n.getOpcode() <= Opcodes.RETURN)) {
                if (effectiveStrength > 0) seq++;
                continue;
            }
            throw atInstruction(n.getOpcode(), i, "reachable instruction has no verifier frame");
        }

        for (Pending p : pending) {
            Integer target = labelRec.get(p.target);
            if (target == null) {
                throw new VmpTranslator.UnsupportedOpcodeException(p.opcode,
                        "V3 branch target label was not mapped");
            }
            p.record.aux = target.intValue();
        }
        records.add(new Rec(VmpOpV3.END, 0, 0, 0, 0, 0));
        int endIndex = records.size() - 1;

        int[][] ex = null;
        if (mn.tryCatchBlocks != null && !mn.tryCatchBlocks.isEmpty()) {
            ex = new int[mn.tryCatchBlocks.size()][];
            for (int i = 0; i < mn.tryCatchBlocks.size(); i++) {
                org.objectweb.asm.tree.TryCatchBlockNode tcb = mn.tryCatchBlocks.get(i);
                Integer start = labelRec.get(tcb.start);
                Integer end = labelRec.get(tcb.end);
                Integer handler = labelRec.get(tcb.handler);
                if (start == null || end == null || handler == null) {
                    throw new VmpTranslator.UnsupportedOpcodeException(-1,
                            "V3 exception table label missing");
                }
                if (start < 0 || end < start || end > endIndex
                        || handler < 0 || handler >= endIndex) {
                    throw new VmpTranslator.UnsupportedOpcodeException(-1,
                            "V3 exception table range invalid");
                }
                int catchCp = tcb.type == null ? VmpOpV3.CATCH_ANY : cp.classRef(tcb.type);
                ex[i] = new int[]{start, end, handler, catchCp};
            }
        }

        byte[] program = writeProgram(records, registerCount, maxLocals, maxStack);
        return new VmpTranslator.Result(program, cp.toArray(), maxLocals, maxStack,
                Type.getArgumentTypes(mn.desc).length, ex,
                Type.getReturnType(mn.desc).getSort(), VmpOpV3.VERSION, registerCount);
    }

    /** Returns true when a class initializer writes a static final field, which
     *  cannot be safely reproduced through reflection-based PUTSTATIC. */
    public static boolean hasStaticFinalWrite(ClassNode cn, MethodNode clinit) {
        if (cn == null || clinit == null || clinit.instructions == null) return false;
        for (AbstractInsnNode n = clinit.instructions.getFirst(); n != null; n = n.getNext()) {
            if (!(n instanceof FieldInsnNode)) continue;
            FieldInsnNode f = (FieldInsnNode) n;
            if (f.getOpcode() != Opcodes.PUTSTATIC || !cn.name.equals(f.owner)) continue;
            for (FieldNode fn : cn.fields) {
                if (fn.name.equals(f.name) && fn.desc.equals(f.desc)
                        && (fn.access & Opcodes.ACC_FINAL) != 0) return true;
            }
        }
        return false;
    }

    /**
     * Builds the verifier-safe body used for shell-split virtualization of
     * {@code <init>} and {@code <clinit>}. The original constructor keeps its
     * super/this invocation prefix; the remaining instructions are translated
     * with the receiver as static slot 0. {@code <clinit>} keeps its class-init
     * metadata prefix in the caller and translates the original body as a static
     * {@code ()V} program.
     */
    public static MethodNode constructorBodyNode(String owner, MethodNode ctor) {
        return constructorBodyNode(owner, null, ctor);
    }

    public static MethodNode constructorBodyNode(String owner, String superName, MethodNode ctor) {
        if (ctor == null || !"<init>".equals(ctor.name)) return null;
        try { return buildShellBody(owner, superName, ctor); } catch (RuntimeException ex) { return null; }
    }

    public static MethodNode clinitBodyNode(String owner, MethodNode clinit) {
        if (clinit == null || !"<clinit>".equals(clinit.name)) return null;
        try { return buildShellBody(owner, null, clinit); } catch (RuntimeException ex) { return null; }
    }

    /**
     * Locates the verifier-required constructor call with a conservative
     * uninitialized-object provenance scan. It never guesses from an owner
     * string alone: every ALOAD 0 carries a distinct this-token, every NEW
     * carries a distinct new-token, and only the INVOKESPECIAL whose receiver
     * is the this-token is accepted. Nested allocations such as
     * {@code super(new Base())} therefore consume their own new-token and are
     * skipped. Only a straight-line prefix is modelled; an unmodelled
     * instruction, branch or ambiguity returns -1 so the shell is reported
     * UNSUPPORTED and the original bytecode is kept.
     */
    public static int findConstructorInitCall(MethodNode ctor, String ownerName, String superName) {
        return findConstructorInitCall(ctor, ownerName, superName, true);
    }

    /**
     * Backward-compatible owner-less overload. It runs the same
     * uninitialized-this provenance scan but cannot verify the this/super
     * owner, so it accepts only a receiver that is provably local 0.
     */
    public static int findConstructorInitCall(MethodNode ctor) {
        return findConstructorInitCall(ctor, null, null, false);
    }

    private static int findConstructorInitCall(MethodNode ctor, String ownerName,
                                               String superName, boolean requireOwner) {
        if (ctor == null || ctor.instructions == null) return -1;
        final String THIS = "this";
        java.util.ArrayDeque<String> stack = new java.util.ArrayDeque<>();
        java.util.HashMap<Integer, String> locals = new java.util.HashMap<>();
        // Java verifier semantics: at the entry of <init> local 0 holds
        // "uninitializedThis". ALOAD 0 is modelled as THIS; every NEW pushes
        // a distinct new-token. Consequently super(new Base()) consumes the
        // new-token and is not mistaken for the this/super boundary.
        int newSeq = 0;
        for (int i = 0; i < ctor.instructions.size(); i++) {
            AbstractInsnNode n = ctor.instructions.get(i);
            int op = n.getOpcode();
            if (op < 0) continue;
            if (n instanceof JumpInsnNode || n instanceof LookupSwitchInsnNode
                    || n instanceof TableSwitchInsnNode
                    || op == Opcodes.JSR || op == Opcodes.RET
                    || op == Opcodes.RETURN || op == Opcodes.ATHROW
                    || (op >= Opcodes.IRETURN && op <= Opcodes.ARETURN)) {
                return -1;
            }
            if (n instanceof TypeInsnNode && op == Opcodes.NEW) {
                stack.push("new" + (newSeq++) + ":" + ((TypeInsnNode) n).desc);
                continue;
            }
            if (n instanceof InsnNode) {
                int st = stackOp(op, stack);
                if (st < 0) return -1;
                if (st > 0) continue;
            }
            if (n instanceof VarInsnNode) {
                VarInsnNode v = (VarInsnNode) n;
                if (op >= Opcodes.ILOAD && op <= Opcodes.ALOAD) {
                    String t = v.var == 0 && op == Opcodes.ALOAD ? THIS : locals.get(v.var);
                    stack.push(t == null ? ("?" + v.var) : t);
                    continue;
                }
                if (op >= Opcodes.ISTORE && op <= Opcodes.ASTORE) {
                    if (stack.isEmpty()) return -1;
                    locals.put(v.var, stack.pop());
                    continue;
                }
                return -1;
            }
            if (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5) { stack.push("const"); continue; }
            if ((op >= Opcodes.LCONST_0 && op <= Opcodes.LCONST_1)
                    || (op >= Opcodes.FCONST_0 && op <= Opcodes.FCONST_2)
                    || (op >= Opcodes.DCONST_0 && op <= Opcodes.DCONST_1)
                    || n instanceof LdcInsnNode || n instanceof IntInsnNode) {
                stack.push("const");
                continue;
            }
            if (n instanceof FieldInsnNode) {
                if (op == Opcodes.GETSTATIC) { stack.push("static"); continue; }
                if (op == Opcodes.GETFIELD) {
                    if (stack.isEmpty()) return -1;
                    stack.pop(); stack.push("field"); continue;
                }
                if (op == Opcodes.PUTSTATIC) {
                    if (stack.isEmpty()) return -1;
                    stack.pop(); continue;
                }
                if (op == Opcodes.PUTFIELD) {
                    if (stack.size() < 2) return -1;
                    stack.pop(); stack.pop(); continue;
                }
                return -1;
            }
            if (n instanceof TypeInsnNode) {
                if (op == Opcodes.CHECKCAST) {
                    if (stack.isEmpty()) return -1;
                    String v = stack.pop(); stack.push(v); continue;
                }
                if (op == Opcodes.INSTANCEOF) {
                    if (stack.isEmpty()) return -1;
                    stack.pop(); stack.push("int"); continue;
                }
                if (op == Opcodes.ANEWARRAY || op == Opcodes.NEWARRAY) {
                    if (stack.isEmpty()) return -1;
                    stack.pop(); stack.push("arr"); continue;
                }
                return -1;
            }
            if (n instanceof MultiANewArrayInsnNode) {
                MultiANewArrayInsnNode ma = (MultiANewArrayInsnNode) n;
                if (stack.size() < ma.dims) return -1;
                for (int k = 0; k < ma.dims; k++) stack.pop();
                stack.push("arr");
                continue;
            }
            if (n instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode) {
                org.objectweb.asm.tree.InvokeDynamicInsnNode indy =
                        (org.objectweb.asm.tree.InvokeDynamicInsnNode) n;
                int values = Type.getArgumentTypes(indy.desc).length;
                if (stack.size() < values) return -1;
                for (int k = 0; k < values; k++) stack.pop();
                if (Type.getReturnType(indy.desc).getSort() != Type.VOID) stack.push("call");
                continue;
            }
            if (!(n instanceof MethodInsnNode)) return -1;
            MethodInsnNode m = (MethodInsnNode) n;
            if (op != Opcodes.INVOKESPECIAL || !"<init>".equals(m.name)) {
                int values = Type.getArgumentTypes(m.desc).length
                        + (op == Opcodes.INVOKESTATIC ? 0 : 1);
                if (stack.size() < values) return -1;
                for (int k = 0; k < values; k++) stack.pop();
                if (Type.getReturnType(m.desc).getSort() != Type.VOID) stack.push("call");
                continue;
            }
            int argv = Type.getArgumentTypes(m.desc).length;
            if (stack.size() < argv + 1) return -1;
            for (int k = 0; k < argv; k++) stack.pop();
            String receiver = stack.pop();
            if (receiver != null && receiver.startsWith("new") && receiver.endsWith(":" + m.owner)) {
                replaceToken(stack, locals, receiver, "init:" + m.owner);
                continue;
            }
            if (THIS.equals(receiver)) {
                if (requireOwner && !m.owner.equals(ownerName)
                        && (superName == null || !m.owner.equals(superName))) {
                    return -1;
                }
                return i;
            }
            return -1;
        }
        return -1;
    }

    /**
     * Models one stack-only (InsnNode) instruction. Returns 1 when the opcode
     * was modelled, 0 when it is not a stack-only opcode, and -1 when the
     * modelled opcode underflows the abstract stack. The caller converts any
     * -1 into a fail-closed UNSUPPORTED result for the whole shell.
     */
    private static int stackOp(int op, java.util.ArrayDeque<String> stack) {
        switch (op) {
            case Opcodes.NOP: return 1;
            case Opcodes.ACONST_NULL: stack.push("null"); return 1;
            case Opcodes.DUP: {
                if (stack.isEmpty()) return -1;
                String v = stack.pop(); stack.push(v); stack.push(v); return 1;
            }
            case Opcodes.DUP_X1: {
                if (stack.size() < 2) return -1;
                String a = stack.pop(), b = stack.pop();
                stack.push(a); stack.push(b); stack.push(a); return 1;
            }
            case Opcodes.DUP_X2: {
                if (stack.size() < 3) return -1;
                String a = stack.pop(), b = stack.pop(), c = stack.pop();
                stack.push(a); stack.push(c); stack.push(b); stack.push(a); return 1;
            }
            case Opcodes.DUP2: {
                if (stack.size() < 2) return -1;
                String a = stack.pop(), b = stack.pop();
                stack.push(b); stack.push(a); stack.push(b); stack.push(a); return 1;
            }
            case Opcodes.DUP2_X1: {
                if (stack.size() < 3) return -1;
                String a = stack.pop(), b = stack.pop(), c = stack.pop();
                stack.push(b); stack.push(a); stack.push(c); stack.push(b); stack.push(a); return 1;
            }
            case Opcodes.DUP2_X2: {
                if (stack.size() < 4) return -1;
                String a = stack.pop(), b = stack.pop(), c = stack.pop(), d = stack.pop();
                stack.push(b); stack.push(a); stack.push(d); stack.push(c);
                stack.push(b); stack.push(a); return 1;
            }
            case Opcodes.SWAP: {
                if (stack.size() < 2) return -1;
                String a = stack.pop(), b = stack.pop();
                stack.push(a); stack.push(b); return 1;
            }
            case Opcodes.POP: {
                if (stack.isEmpty()) return -1;
                stack.pop(); return 1;
            }
            case Opcodes.POP2: {
                if (stack.size() < 2) return -1;
                stack.pop(); stack.pop(); return 1;
            }
            case Opcodes.IADD: case Opcodes.LADD: case Opcodes.FADD: case Opcodes.DADD:
            case Opcodes.ISUB: case Opcodes.LSUB: case Opcodes.FSUB: case Opcodes.DSUB:
            case Opcodes.IMUL: case Opcodes.LMUL: case Opcodes.FMUL: case Opcodes.DMUL:
            case Opcodes.IDIV: case Opcodes.LDIV: case Opcodes.FDIV: case Opcodes.DDIV:
            case Opcodes.IREM: case Opcodes.LREM: case Opcodes.FREM: case Opcodes.DREM:
            case Opcodes.ISHL: case Opcodes.LSHL: case Opcodes.ISHR: case Opcodes.LSHR:
            case Opcodes.IUSHR: case Opcodes.LUSHR: case Opcodes.IAND: case Opcodes.LAND:
            case Opcodes.IOR: case Opcodes.LOR: case Opcodes.IXOR: case Opcodes.LXOR:
            case Opcodes.LCMP: case Opcodes.FCMPL: case Opcodes.FCMPG:
            case Opcodes.DCMPL: case Opcodes.DCMPG: {
                if (stack.size() < 2) return -1;
                stack.pop(); stack.pop(); stack.push("calc"); return 1;
            }
            case Opcodes.INEG: case Opcodes.LNEG: case Opcodes.FNEG: case Opcodes.DNEG:
            case Opcodes.I2L: case Opcodes.I2F: case Opcodes.I2D:
            case Opcodes.L2I: case Opcodes.L2F: case Opcodes.L2D:
            case Opcodes.F2I: case Opcodes.F2L: case Opcodes.F2D:
            case Opcodes.D2I: case Opcodes.D2L: case Opcodes.D2F:
            case Opcodes.I2B: case Opcodes.I2C: case Opcodes.I2S: {
                if (stack.isEmpty()) return -1;
                String v = stack.pop(); stack.push(v); return 1;
            }
            case Opcodes.IALOAD: case Opcodes.LALOAD: case Opcodes.FALOAD:
            case Opcodes.DALOAD: case Opcodes.AALOAD: case Opcodes.BALOAD:
            case Opcodes.CALOAD: case Opcodes.SALOAD: {
                if (stack.size() < 2) return -1;
                stack.pop(); stack.pop(); stack.push("elem"); return 1;
            }
            case Opcodes.IASTORE: case Opcodes.LASTORE: case Opcodes.FASTORE:
            case Opcodes.DASTORE: case Opcodes.AASTORE: case Opcodes.BASTORE:
            case Opcodes.CASTORE: case Opcodes.SASTORE: {
                if (stack.size() < 3) return -1;
                stack.pop(); stack.pop(); stack.pop(); return 1;
            }
            case Opcodes.ARRAYLENGTH: {
                if (stack.isEmpty()) return -1;
                stack.pop(); stack.push("int"); return 1;
            }
            default: return 0;
        }
    }

    private static void replaceToken(java.util.ArrayDeque<String> stack,
                                     java.util.HashMap<Integer, String> locals,
                                     String from, String to) {
        java.util.ArrayList<String> list = new java.util.ArrayList<>(stack);
        stack.clear();
        for (int k = list.size() - 1; k >= 0; k--) {
            stack.push(from.equals(list.get(k)) ? to : list.get(k));
        }
        for (java.util.Map.Entry<Integer, String> e : locals.entrySet()) {
            if (from.equals(e.getValue())) e.setValue(to);
        }
    }

    private static MethodNode buildShellBody(String owner, String superName, MethodNode source) {
        if (source == null || source.instructions == null) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1, "null shell source");
        }
        boolean clinit = "<clinit>".equals(source.name);
        boolean ctor = "<init>".equals(source.name);
        if (!clinit && !ctor) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1, "not a constructor/class initializer");
        }
        if (source.tryCatchBlocks != null && !source.tryCatchBlocks.isEmpty()) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "constructor/class-initializer try/catch is outside V3 shell matrix");
        }
        int initIndex = -1;
        if (ctor) {
            initIndex = findConstructorInitCall(source, owner, superName);
            if (initIndex < 0) {
                throw new VmpTranslator.UnsupportedOpcodeException(-1,
                        "constructor has no super/this <init> call");
            }
            for (int i = 0; i <= initIndex; i++) {
                AbstractInsnNode n = source.instructions.get(i);
                int op = n.getOpcode();
                if (op < 0) continue;
                if (n instanceof LookupSwitchInsnNode || n instanceof TableSwitchInsnNode
                        || op == Opcodes.JSR || op == Opcodes.RET
                        || op == Opcodes.MONITORENTER || op == Opcodes.MONITOREXIT) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "constructor prefix before super/this is not straight-line");
                }
                if (n instanceof JumpInsnNode) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "constructor prefix before super/this has a branch");
                }
            }
        }
        String bodyDesc = clinit ? "()V"
                : "(L" + owner.replace('.', '/') + ";" + source.desc.substring(1);
        String bodyName = clinit ? "$kboxv3$clinit" : "$kboxv3$ctor";
        MethodNode body = new MethodNode(Opcodes.ASM9,
                Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC | Opcodes.ACC_SYNTHETIC,
                bodyName, bodyDesc, null, null);
        int from = ctor ? initIndex + 1 : 0;
        Map<LabelNode, LabelNode> labels = new HashMap<>();
        for (int i = from; i < source.instructions.size(); i++) {
            AbstractInsnNode n = source.instructions.get(i);
            if (n instanceof LabelNode) labels.put((LabelNode) n, new LabelNode());
        }
        for (int i = from; i < source.instructions.size(); i++) {
            AbstractInsnNode n = source.instructions.get(i);
            if (n instanceof FrameNode || n instanceof LineNumberNode) continue;
            if (n instanceof JumpInsnNode && !labels.containsKey(((JumpInsnNode) n).label)) {
                throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode(),
                        "constructor suffix branches outside shell body");
            }
            if (n instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode l = (LookupSwitchInsnNode) n;
                if (!labels.containsKey(l.dflt) || anyMissing(l.labels, labels)) {
                    throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode(),
                            "constructor suffix switch escapes shell body");
                }
            }
            if (n instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode l = (TableSwitchInsnNode) n;
                if (!labels.containsKey(l.dflt) || anyMissing(l.labels, labels)) {
                    throw new VmpTranslator.UnsupportedOpcodeException(n.getOpcode(),
                            "constructor suffix switch escapes shell body");
                }
            }
            body.instructions.add(n.clone(labels));
        }
        if (body.instructions.size() == 0) body.instructions.add(new InsnNode(Opcodes.RETURN));
        body.maxLocals = source.maxLocals;
        body.maxStack = source.maxStack;
        return body;
    }

    private static boolean anyMissing(List<LabelNode> labels, Map<LabelNode, LabelNode> map) {
        for (LabelNode l : labels) if (!map.containsKey(l)) return true;
        return false;
    }

    public static boolean isSupportedShell(String owner, MethodNode mn) {
        try {
            translateShell(owner, mn, 0);
            return true;
        } catch (RuntimeException ex) {
            return false;
        }
    }

    public static String shellIneligibilityReason(String owner, MethodNode mn) {
        return shellIneligibilityReason(owner, null, mn);
    }

    public static String shellIneligibilityReason(String owner, String superName, MethodNode mn) {
        try {
            translateShell(owner, superName, mn, 0);
            return null;
        } catch (VmpTranslator.UnsupportedOpcodeException ex) {
            return ex.getMessage();
        } catch (RuntimeException ex) {
            return "shell translation failed: " + ex;
        }
    }

    /** Translates a verifier-safe constructor/class-initializer shell body into V3. */
    public static VmpTranslator.Result translateShell(String owner, MethodNode source,
                                                       int interleaveStrength) {
        return translateShell(owner, null, source, interleaveStrength);
    }

    public static VmpTranslator.Result translateShell(String owner, String superName,
                                                       MethodNode source, int interleaveStrength) {
        MethodNode body = buildShellBody(owner, superName, source);
        return translate(owner, body, interleaveStrength);
    }

    /** Returns a precise V3 rejection reason, or null when the method is eligible. */
    public static String ineligibilityReason(MethodNode mn) {
        try {
            translate(mn);
            return null;
        } catch (VmpTranslator.UnsupportedOpcodeException ex) {
            return ex.getMessage();
        } catch (RuntimeException ex) {
            return "V3 translation failed: " + ex;
        }
    }

    private static VmpTranslator.UnsupportedOpcodeException atInstruction(
            int opcode, int index, String detail) {
        String clean = detail == null ? "rejected" : detail;
        String prefix = "Unsupported opcode: ";
        if (clean.startsWith(prefix)) clean = clean.substring(prefix.length());
        return new VmpTranslator.UnsupportedOpcodeException(opcode,
                "opcode " + opcodeName(opcode) + " (" + opcode + ") at instruction index "
                        + index + ": " + clean);
    }

    private static String opcodeName(int op) {
        if (op < 0) return "PSEUDO";
        String[] names = org.objectweb.asm.util.Printer.OPCODES;
        return op < names.length ? names[op] : "UNKNOWN";
    }

    private static Frame<BasicValue> afterFrame(InsnList insns,
                                                Frame<BasicValue>[] frames, int index) {
        for (int j = index + 1; j < frames.length; j++) {
            if (isRealInstruction(insns.get(j))) return frames[j];
        }
        return null;
    }

    private static boolean hasMatchingConstructor(InsnList insns, int newIndex, String owner) {
        int depth = 0; // number of unmatched NEW instructions on the current path
        for (int j = newIndex + 1; j < insns.size(); j++) {
            AbstractInsnNode q = insns.get(j);
            if (q instanceof FrameNode || q instanceof LineNumberNode) continue;
            if (q instanceof LabelNode) {
                // A label inside the NEW..<init> window is only safe when it is
                // not a branch/exception target; otherwise an uninitialized object
                // could escape on another path.
                for (int k = 0; k < insns.size(); k++) {
                    AbstractInsnNode b = insns.get(k);
                    boolean jumpsTo = (b instanceof JumpInsnNode && ((JumpInsnNode) b).label == q)
                            || (b instanceof LookupSwitchInsnNode && ((LookupSwitchInsnNode) b).labels.contains(q))
                            || (b instanceof LookupSwitchInsnNode && ((LookupSwitchInsnNode) b).dflt == q)
                            || (b instanceof TableSwitchInsnNode && ((TableSwitchInsnNode) b).labels.contains(q))
                            || (b instanceof TableSwitchInsnNode && ((TableSwitchInsnNode) b).dflt == q);
                    if (jumpsTo) return false;
                }
                continue;
            }
            if (q instanceof JumpInsnNode || q instanceof LookupSwitchInsnNode
                    || q instanceof TableSwitchInsnNode) return false;
            int qop = q.getOpcode();
            if (qop == Opcodes.ATHROW || (qop >= Opcodes.IRETURN && qop <= Opcodes.RETURN)) {
                return false; // uninitialized object must not reach a terminal instruction
            }
            if (q instanceof TypeInsnNode && qop == Opcodes.NEW) {
                depth++;
                continue;
            }
            if (q instanceof MethodInsnNode) {
                MethodInsnNode m = (MethodInsnNode) q;
                if (m.getOpcode() == Opcodes.INVOKESPECIAL && "<init>".equals(m.name)
                        && owner.equals(m.owner)) {
                    return depth == 0;
                }
                if (m.getOpcode() == Opcodes.INVOKESPECIAL && "<init>".equals(m.name)) {
                    if (depth == 0) return false;
                    depth--;
                }
            }
        }
        return false;
    }
    /** Packs an InvokeDynamic site into the same metadata format consumed by JnicIndy. */
    static String encodeIndyMeta(String callerClass, org.objectweb.asm.tree.InvokeDynamicInsnNode id) {
        org.objectweb.asm.Handle b = id.bsm;
        StringBuilder tags = new StringBuilder();
        java.util.List<String> parts = new java.util.ArrayList<String>();
        for (Object a : id.bsmArgs) appendIndyArg(a, tags, parts);
        String meta = b.getOwner() + "\u001f" + b.getName() + "\u001f" + b.getDesc()
                + "\u001f" + b.getTag() + "\u001f" + (b.isInterface() ? "1" : "0")
                + "\u001f" + id.name + "\u001f" + id.desc + "\u001f" + tags
                + "\u001f" + String.join("\u001e", parts)
                + "\u001f" + callerClass;
        return java.util.Base64.getEncoder().encodeToString(
                meta.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static void appendIndyArg(Object a, StringBuilder tags, java.util.List<String> parts) {
        if (a instanceof String) { parts.add((String) a); tags.append('s'); return; }
        if (a instanceof Integer) { parts.add(Integer.toString((Integer) a)); tags.append('i'); return; }
        if (a instanceof Long) { parts.add(Long.toString((Long) a)); tags.append('l'); return; }
        if (a instanceof Float) { parts.add(Float.toString((Float) a)); tags.append('f'); return; }
        if (a instanceof Double) { parts.add(Double.toString((Double) a)); tags.append('d'); return; }
        if (a instanceof org.objectweb.asm.Handle) {
            org.objectweb.asm.Handle h = (org.objectweb.asm.Handle) a;
            parts.add(h.getOwner() + "|" + h.getName() + "|" + h.getDesc()
                    + "|" + h.getTag() + "|" + (h.isInterface() ? "1" : "0"));
            tags.append('h'); return;
        }
        if (a instanceof Type) {
            Type t = (Type) a;
            if (t.getSort() == Type.METHOD) { parts.add(t.getDescriptor()); tags.append('m'); }
            else { parts.add(t.getInternalName()); tags.append('c'); }
            return;
        }
        parts.add(""); tags.append('n');
    }
    // ---------------- encoding ----------------
    private static List<Rec> encode(String owner, AbstractInsnNode n, int insnIndex,
                                    Frame<BasicValue> before, Frame<BasicValue> after,
                                    int maxLocals, int maxStack,
                                    int scratchBase, int registerCount,
                                    ConstantPool cp, List<Pending> pending,
                                    InsnList insns) {
        int op = n.getOpcode();
        if (op == Opcodes.NOP) return one(VmpOpV3.NOP, 0, 0, 0, 0, 0);
        if (op == Opcodes.ACONST_NULL) return one(VmpOpV3.ACONST_NULL, stackReg(after, maxLocals, 0), 0, 0, 0, 0);
        if (op == Opcodes.ICONST_M1 || (op >= Opcodes.ICONST_0 && op <= Opcodes.ICONST_5)) {
            return one(VmpOpV3.ICONST, stackReg(after, maxLocals, 0), 0, 0,
                    op == Opcodes.ICONST_M1 ? -1 : op - Opcodes.ICONST_0, 0);
        }
        if (op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1) {
            return one(VmpOpV3.LCONST, stackReg(after, maxLocals, 0),
                    op == Opcodes.LCONST_1 ? 1 : 0, 0, 0, 0);
        }
        if (op >= Opcodes.FCONST_0 && op <= Opcodes.FCONST_2) {
            float value = (float) (op - Opcodes.FCONST_0);
            return one(VmpOpV3.FCONST, stackReg(after, maxLocals, 0), 0, 0,
                    Float.floatToRawIntBits(value), 0);
        }
        if (op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1) {
            long bits = Double.doubleToRawLongBits((double) (op - Opcodes.DCONST_0));
            return one(VmpOpV3.DCONST, stackReg(after, maxLocals, 0), (int) bits, 0,
                    (int) (bits >>> 32), 0);
        }
        if (n instanceof IntInsnNode) {
            IntInsnNode intInsn = (IntInsnNode) n;
            if (op == Opcodes.BIPUSH || op == Opcodes.SIPUSH) {
                return one(VmpOpV3.ICONST, stackReg(after, maxLocals, 0), 0, 0, intInsn.operand, 0);
            }
            if (op == Opcodes.NEWARRAY) {
                return one(VmpOpV3.NEWARRAY, stackReg(after, maxLocals, 0),
                        stackReg(before, maxLocals, 0), 0, intInsn.operand, 0);
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (n instanceof LdcInsnNode) {
            LdcInsnNode ldc = (LdcInsnNode) n;
            int dst = stackReg(after, maxLocals, 0);
            if (ldc.cst instanceof Integer) return one(VmpOpV3.ICONST, dst, 0, 0, (Integer) ldc.cst, 0);
            if (ldc.cst instanceof Float) return one(VmpOpV3.FCONST, dst, 0, 0,
                    Float.floatToRawIntBits((Float) ldc.cst), 0);
            if (ldc.cst instanceof Long) {
                long bits = (Long) ldc.cst;
                return one(VmpOpV3.LCONST, dst, (int) bits, 0, (int) (bits >>> 32), 0);
            }
            if (ldc.cst instanceof Double) {
                long bits = Double.doubleToRawLongBits((Double) ldc.cst);
                return one(VmpOpV3.DCONST, dst, (int) bits, 0, (int) (bits >>> 32), 0);
            }
            if (ldc.cst instanceof String) return one(VmpOpV3.STRING, dst, 0, 0, cp.stringRef((String) ldc.cst), 0);
            if (ldc.cst instanceof Type) {
                Type t = (Type) ldc.cst;
                if (t.getSort() == Type.METHOD || t.getSort() == Type.VOID) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op, "non-class ldc type");
                }
                return one(VmpOpV3.CLASS, dst, 0, 0, cp.classRef(t.getDescriptor()), 0);
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (n instanceof VarInsnNode) {
            VarInsnNode v = (VarInsnNode) n;
            if (op >= Opcodes.ILOAD && op <= Opcodes.ALOAD) {
                int dst = stackReg(after, maxLocals, 0);
                return one(loadStoreOpcode(op, true), dst, v.var, 0, 0, 0);
            }
            if (op >= Opcodes.ISTORE && op <= Opcodes.ASTORE) {
                int src = stackReg(before, maxLocals, 0);
                return one(loadStoreOpcode(op, false), v.var, src, 0, 0, 0);
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (n instanceof IincInsnNode) {
            IincInsnNode inc = (IincInsnNode) n;
            return one(VmpOpV3.IINC, inc.var, inc.var, 0, inc.incr, 0);
        }
        if (n instanceof JumpInsnNode) {
            JumpInsnNode j = (JumpInsnNode) n;
            int vop = opcode(op);
            Rec r;
            if (op == Opcodes.GOTO) {
                r = new Rec(vop, 0, 0, 0, 0, 0);
            } else if (op >= Opcodes.IFEQ && op <= Opcodes.IFLE) {
                r = new Rec(vop, 0, stackReg(before, maxLocals, 0), 0, 0, 0);
            } else if ((op >= Opcodes.IF_ICMPEQ && op <= Opcodes.IF_ICMPLE)
                    || op == Opcodes.IF_ACMPEQ || op == Opcodes.IF_ACMPNE) {
                r = new Rec(vop, 0, stackReg(before, maxLocals, 1), stackReg(before, maxLocals, 0), 0, 0);
            } else if (op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
                r = new Rec(vop, 0, stackReg(before, maxLocals, 0), 0, 0, 0);
            } else {
                throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
            pending.add(new Pending(r, op, j.label));
            return one(r);
        }
        if (n instanceof FieldInsnNode) {
            FieldInsnNode f = (FieldInsnNode) n;
            int idx = cp.memberRef(f.owner, f.name, f.desc);
            int vop = opcode(op);
            switch (op) {
                case Opcodes.GETSTATIC:
                    return one(vop, stackReg(after, maxLocals, 0), 0, 0, idx, 0);
                case Opcodes.PUTSTATIC:
                    return one(vop, 0, stackReg(before, maxLocals, 0), 0, idx, 0);
                case Opcodes.GETFIELD:
                    return one(vop, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 0), 0, idx, 0);
                case Opcodes.PUTFIELD:
                    return one(vop, 0, stackReg(before, maxLocals, 1), stackReg(before, maxLocals, 0), idx, 0);
                default:
                    throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
        }
        if (n instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode) {
            org.objectweb.asm.tree.InvokeDynamicInsnNode id =
                    (org.objectweb.asm.tree.InvokeDynamicInsnNode) n;
            int idx = cp.invokeDynamicRef(encodeIndyMeta(owner, id));
            Type[] args = Type.getArgumentTypes(id.desc);
            int argSlots = 0;
            for (Type a : args) argSlots += a.getSize();
            int firstArgReg = args.length == 0 ? 0 : stackReg(before, maxLocals, args.length - 1);
            int dst = Type.getReturnType(id.desc).getSort() == Type.VOID ? 0
                    : maxLocals + stackSlots(before) - argSlots;
            return one(VmpOpV3.INVOKEDYNAMIC, dst, 0, firstArgReg, idx, argSlots);
        }        if (n instanceof MethodInsnNode) {
            MethodInsnNode m = (MethodInsnNode) n;

            if (op == Opcodes.INVOKESPECIAL && "<clinit>".equals(m.name)) {
                throw new VmpTranslator.UnsupportedOpcodeException(op, "class initializer invocation unsupported");
            }
            if (op == Opcodes.INVOKESPECIAL && "<init>".equals(m.name)) {
                int idx = cp.memberRef(m.owner, m.name, m.desc);
                Type[] args = Type.getArgumentTypes(m.desc);
                int argSlots = 0; for (Type a : args) argSlots += a.getSize();
                int receiverReg = stackReg(before, maxLocals, args.length);
                int firstArgReg = args.length == 0 ? 0 : stackReg(before, maxLocals, args.length - 1);
                return one(VmpOpV3.CONSTRUCTOR, 0, receiverReg, firstArgReg, idx, argSlots);
            }
            int vop = opcode(op);
            int idx = cp.memberRef(m.owner, m.name, m.desc);
            Type[] args = Type.getArgumentTypes(m.desc);
            int argSlots = 0;
            for (Type a : args) argSlots += a.getSize();
            boolean instance = op != Opcodes.INVOKESTATIC;
            int receiverReg = instance ? stackReg(before, maxLocals, args.length) : 0;
            int firstArgReg = args.length == 0 ? 0 : stackReg(before, maxLocals, args.length - 1);
            int consumedSlots = argSlots + (instance ? 1 : 0);
            int dst = Type.getReturnType(m.desc).getSort() == Type.VOID ? 0
                    : maxLocals + stackSlots(before) - consumedSlots;
            return one(vop, dst, receiverReg, firstArgReg, idx, argSlots);
        }
        if (n instanceof TypeInsnNode) {
            TypeInsnNode t = (TypeInsnNode) n;
            if (op == Opcodes.NEW) {
                if (!hasMatchingConstructor(insns, insnIndex, t.desc)) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "NEW without matching constructor invocation");
                }
                return one(VmpOpV3.NEW, stackReg(after, maxLocals, 0), 0, 0, cp.classRef(t.desc), 0);
            }
            int vop = opcode(op);
            int idx = cp.classRef(t.desc);
            switch (op) {
                case Opcodes.ANEWARRAY:
                    return one(vop, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 0), 0, idx, 0);
                case Opcodes.CHECKCAST:
                case Opcodes.INSTANCEOF:
                    return one(vop, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 0), 0, idx, 0);
                default:
                    throw new VmpTranslator.UnsupportedOpcodeException(op);
            }
        }
        if (n instanceof MultiANewArrayInsnNode) {
            MultiANewArrayInsnNode m = (MultiANewArrayInsnNode) n;
            if (m.dims != 2) throw new VmpTranslator.UnsupportedOpcodeException(op);
            String component = m.desc.substring(2);
            int prim = component.length() == 1 ? primitiveArrayCode(component.charAt(0)) : -1;
            if (prim > 0) {
                return one(VmpOpV3.NEWARRAY_DIM2, stackReg(after, maxLocals, 0),
                        stackReg(before, maxLocals, 1), stackReg(before, maxLocals, 0), prim, 0);
            }
            if (component.startsWith("L") && component.endsWith(";") && component.indexOf(';') == component.length() - 1) {
                String internal = component.substring(1, component.length() - 1);
                return one(VmpOpV3.NEWARRAY_DIM2, stackReg(after, maxLocals, 0),
                        stackReg(before, maxLocals, 1), stackReg(before, maxLocals, 0), -1, cp.classRef(internal));
            }
            throw new VmpTranslator.UnsupportedOpcodeException(op);
        }
        if (op == Opcodes.ARRAYLENGTH) {
            return one(VmpOpV3.ARRAYLENGTH, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 0), 0, 0, 0);
        }
        if (op >= Opcodes.IALOAD && op <= Opcodes.SALOAD) {
            return one(opcode(op), stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 1),
                    stackReg(before, maxLocals, 0), 0, 0);
        }
        if (op >= Opcodes.IASTORE && op <= Opcodes.SASTORE) {
            return one(opcode(op), 0, stackReg(before, maxLocals, 2), stackReg(before, maxLocals, 1),
                    stackReg(before, maxLocals, 0), 0);
        }
        if (op == Opcodes.POP || op == Opcodes.POP2 || op == Opcodes.DUP || op == Opcodes.DUP_X1
                || op == Opcodes.DUP_X2 || op == Opcodes.DUP2 || op == Opcodes.DUP2_X1
                || op == Opcodes.DUP2_X2 || op == Opcodes.SWAP) {
            return encodeStackOp(op, before, after, maxLocals, scratchBase);
        }
        if (op == Opcodes.ATHROW) {
            return one(VmpOpV3.ATHROW, 0, stackReg(before, maxLocals, 0), 0, 0, 0);
        }
        if (op == Opcodes.IRETURN || op == Opcodes.LRETURN || op == Opcodes.FRETURN
                || op == Opcodes.DRETURN || op == Opcodes.ARETURN) {
            return one(opcode(op), 0, stackReg(before, maxLocals, 0), 0, 0, 0);
        }
        if (op == Opcodes.RETURN) return one(VmpOpV3.RETURN, 0, 0, 0, 0, 0);
        int vop = opcode(op);
        if (vop < 0) throw new VmpTranslator.UnsupportedOpcodeException(op);
        int kind = operandKind(op);
        if (kind == 1) {
            return one(vop, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 0), 0, 0, 0);
        }
        return one(vop, stackReg(after, maxLocals, 0), stackReg(before, maxLocals, 1),
                stackReg(before, maxLocals, 0), 0, 0);
    }

    private static int operandKind(int op) {
        if (op == Opcodes.INEG || op == Opcodes.LNEG || op == Opcodes.FNEG || op == Opcodes.DNEG
                || (op >= Opcodes.I2L && op <= Opcodes.I2S) || op == Opcodes.L2I
                || (op >= Opcodes.L2F && op <= Opcodes.L2D) || (op >= Opcodes.F2I && op <= Opcodes.F2D)
                || (op >= Opcodes.D2I && op <= Opcodes.D2F)) return 1;
        return 2;
    }

    private static int loadStoreOpcode(int op, boolean load) {
        switch (op) {
            case Opcodes.ILOAD: return VmpOpV3.ILOAD;
            case Opcodes.LLOAD: return VmpOpV3.LLOAD;
            case Opcodes.FLOAD: return VmpOpV3.FLOAD;
            case Opcodes.DLOAD: return VmpOpV3.DLOAD;
            case Opcodes.ALOAD: return VmpOpV3.ALOAD;
            case Opcodes.ISTORE: return VmpOpV3.ISTORE;
            case Opcodes.LSTORE: return VmpOpV3.LSTORE;
            case Opcodes.FSTORE: return VmpOpV3.FSTORE;
            case Opcodes.DSTORE: return VmpOpV3.DSTORE;
            case Opcodes.ASTORE: return VmpOpV3.ASTORE;
            default: return -1;
        }
    }

    private static int primitiveArrayCode(char c) {
        switch (c) {
            case 'Z': return Opcodes.T_BOOLEAN;
            case 'B': return Opcodes.T_BYTE;
            case 'C': return Opcodes.T_CHAR;
            case 'S': return Opcodes.T_SHORT;
            case 'I': return Opcodes.T_INT;
            case 'J': return Opcodes.T_LONG;
            case 'F': return Opcodes.T_FLOAT;
            case 'D': return Opcodes.T_DOUBLE;
            default: return -1;
        }
    }

    private static List<Rec> one(int op, int dst, int srcA, int srcB, int imm, int aux) {
        List<Rec> list = new ArrayList<>(1);
        list.add(new Rec(op, dst, srcA, srcB, imm, aux));
        return list;
    }
    private static List<Rec> one(Rec r) { List<Rec> list = new ArrayList<>(1); list.add(r); return list; }

    private static int opcode(int op) {
        switch (op) {
            case Opcodes.NOP: return VmpOpV3.NOP;
            case Opcodes.ACONST_NULL: return VmpOpV3.ACONST_NULL;
            case Opcodes.ICONST_M1: return VmpOpV3.ICONST;
            case Opcodes.ICONST_0: case Opcodes.ICONST_1: case Opcodes.ICONST_2:
            case Opcodes.ICONST_3: case Opcodes.ICONST_4: case Opcodes.ICONST_5: return VmpOpV3.ICONST;
            case Opcodes.LCONST_0: case Opcodes.LCONST_1: return VmpOpV3.LCONST;
            case Opcodes.FCONST_0: case Opcodes.FCONST_1: case Opcodes.FCONST_2: return VmpOpV3.FCONST;
            case Opcodes.DCONST_0: case Opcodes.DCONST_1: return VmpOpV3.DCONST;
            case Opcodes.IADD: return VmpOpV3.IADD; case Opcodes.ISUB: return VmpOpV3.ISUB;
            case Opcodes.IMUL: return VmpOpV3.IMUL; case Opcodes.IDIV: return VmpOpV3.IDIV;
            case Opcodes.IREM: return VmpOpV3.IREM; case Opcodes.INEG: return VmpOpV3.INEG;
            case Opcodes.ISHL: return VmpOpV3.ISHL; case Opcodes.ISHR: return VmpOpV3.ISHR;
            case Opcodes.IUSHR: return VmpOpV3.IUSHR; case Opcodes.IAND: return VmpOpV3.IAND;
            case Opcodes.IOR: return VmpOpV3.IOR; case Opcodes.IXOR: return VmpOpV3.IXOR;
            case Opcodes.LADD: return VmpOpV3.LADD; case Opcodes.LSUB: return VmpOpV3.LSUB;
            case Opcodes.LMUL: return VmpOpV3.LMUL; case Opcodes.LDIV: return VmpOpV3.LDIV;
            case Opcodes.LREM: return VmpOpV3.LREM; case Opcodes.LNEG: return VmpOpV3.LNEG;
            case Opcodes.LSHL: return VmpOpV3.LSHL; case Opcodes.LSHR: return VmpOpV3.LSHR;
            case Opcodes.LUSHR: return VmpOpV3.LUSHR; case Opcodes.LAND: return VmpOpV3.LAND;
            case Opcodes.LOR: return VmpOpV3.LOR; case Opcodes.LXOR: return VmpOpV3.LXOR;
            case Opcodes.LCMP: return VmpOpV3.LCMP;
            case Opcodes.FADD: return VmpOpV3.FADD; case Opcodes.FSUB: return VmpOpV3.FSUB;
            case Opcodes.FMUL: return VmpOpV3.FMUL; case Opcodes.FDIV: return VmpOpV3.FDIV;
            case Opcodes.FREM: return VmpOpV3.FREM; case Opcodes.FNEG: return VmpOpV3.FNEG;
            case Opcodes.DADD: return VmpOpV3.DADD; case Opcodes.DSUB: return VmpOpV3.DSUB;
            case Opcodes.DMUL: return VmpOpV3.DMUL; case Opcodes.DDIV: return VmpOpV3.DDIV;
            case Opcodes.DREM: return VmpOpV3.DREM; case Opcodes.DNEG: return VmpOpV3.DNEG;
            case Opcodes.FCMPL: return VmpOpV3.FCMPL; case Opcodes.FCMPG: return VmpOpV3.FCMPG;
            case Opcodes.DCMPL: return VmpOpV3.DCMPL; case Opcodes.DCMPG: return VmpOpV3.DCMPG;
            case Opcodes.I2L: return VmpOpV3.I2L; case Opcodes.I2F: return VmpOpV3.I2F;
            case Opcodes.I2D: return VmpOpV3.I2D; case Opcodes.L2I: return VmpOpV3.L2I;
            case Opcodes.L2F: return VmpOpV3.L2F; case Opcodes.L2D: return VmpOpV3.L2D;
            case Opcodes.F2I: return VmpOpV3.F2I; case Opcodes.F2L: return VmpOpV3.F2L;
            case Opcodes.F2D: return VmpOpV3.F2D; case Opcodes.D2I: return VmpOpV3.D2I;
            case Opcodes.D2L: return VmpOpV3.D2L; case Opcodes.D2F: return VmpOpV3.D2F;
            case Opcodes.I2B: return VmpOpV3.I2B; case Opcodes.I2C: return VmpOpV3.I2C;
            case Opcodes.I2S: return VmpOpV3.I2S;
            case Opcodes.GETSTATIC: return VmpOpV3.GETSTATIC; case Opcodes.PUTSTATIC: return VmpOpV3.PUTSTATIC;
            case Opcodes.GETFIELD: return VmpOpV3.GETFIELD; case Opcodes.PUTFIELD: return VmpOpV3.PUTFIELD;
            case Opcodes.INVOKEVIRTUAL: return VmpOpV3.INVOKEVIRTUAL;
            case Opcodes.INVOKESPECIAL: return VmpOpV3.INVOKESPECIAL;
            case Opcodes.INVOKESTATIC: return VmpOpV3.INVOKESTATIC;
            case Opcodes.INVOKEINTERFACE: return VmpOpV3.INVOKEINTERFACE;
            case Opcodes.INVOKEDYNAMIC: return VmpOpV3.INVOKEDYNAMIC;
            case Opcodes.NEWARRAY: return VmpOpV3.NEWARRAY; case Opcodes.ANEWARRAY: return VmpOpV3.ANEWARRAY;
            case Opcodes.ARRAYLENGTH: return VmpOpV3.ARRAYLENGTH;
            case Opcodes.CHECKCAST: return VmpOpV3.CHECKCAST; case Opcodes.INSTANCEOF: return VmpOpV3.INSTANCEOF;
            case Opcodes.AALOAD: return VmpOpV3.AALOAD; case Opcodes.AASTORE: return VmpOpV3.AASTORE;
            case Opcodes.BALOAD: return VmpOpV3.BALOAD; case Opcodes.BASTORE: return VmpOpV3.BASTORE;
            case Opcodes.CALOAD: return VmpOpV3.CALOAD; case Opcodes.CASTORE: return VmpOpV3.CASTORE;
            case Opcodes.SALOAD: return VmpOpV3.SALOAD; case Opcodes.SASTORE: return VmpOpV3.SASTORE;
            case Opcodes.IALOAD: return VmpOpV3.IALOAD; case Opcodes.IASTORE: return VmpOpV3.IASTORE;
            case Opcodes.LALOAD: return VmpOpV3.LALOAD; case Opcodes.LASTORE: return VmpOpV3.LASTORE;
            case Opcodes.FALOAD: return VmpOpV3.FALOAD; case Opcodes.FASTORE: return VmpOpV3.FASTORE;
            case Opcodes.DALOAD: return VmpOpV3.DALOAD; case Opcodes.DASTORE: return VmpOpV3.DASTORE;
            case Opcodes.IFEQ: return VmpOpV3.IFEQ; case Opcodes.IFNE: return VmpOpV3.IFNE;
            case Opcodes.IFLT: return VmpOpV3.IFLT; case Opcodes.IFGE: return VmpOpV3.IFGE;
            case Opcodes.IFGT: return VmpOpV3.IFGT; case Opcodes.IFLE: return VmpOpV3.IFLE;
            case Opcodes.IF_ICMPEQ: return VmpOpV3.IF_ICMPEQ; case Opcodes.IF_ICMPNE: return VmpOpV3.IF_ICMPNE;
            case Opcodes.IF_ICMPLT: return VmpOpV3.IF_ICMPLT; case Opcodes.IF_ICMPGE: return VmpOpV3.IF_ICMPGE;
            case Opcodes.IF_ICMPGT: return VmpOpV3.IF_ICMPGT; case Opcodes.IF_ICMPLE: return VmpOpV3.IF_ICMPLE;
            case Opcodes.IF_ACMPEQ: return VmpOpV3.IF_ACMPEQ; case Opcodes.IF_ACMPNE: return VmpOpV3.IF_ACMPNE;
            case Opcodes.IFNULL: return VmpOpV3.IFNULL; case Opcodes.IFNONNULL: return VmpOpV3.IFNONNULL;
            case Opcodes.GOTO: return VmpOpV3.GOTO;
            case Opcodes.ATHROW: return VmpOpV3.ATHROW;
            case Opcodes.IRETURN: return VmpOpV3.IRETURN; case Opcodes.LRETURN: return VmpOpV3.LRETURN;
            case Opcodes.FRETURN: return VmpOpV3.FRETURN; case Opcodes.DRETURN: return VmpOpV3.DRETURN;
            case Opcodes.ARETURN: return VmpOpV3.ARETURN; case Opcodes.RETURN: return VmpOpV3.RETURN;
            default: return -1;
        }
    }

    private static List<Rec> encodeStackOp(int op, Frame<BasicValue> before, Frame<BasicValue> after,
                                           int maxLocals, int scratchBase) {
        int stackSize = before.getStackSize();
        if (stackSize <= 0) {
            throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "operand-stack underflow in stack manipulation");
        }
        int[] regs = new int[stackSize];
        int[] sizes = new int[stackSize];
        int offset = 0;
        for (int i = 0; i < stackSize; i++) {
            BasicValue value = before.getStack(i);
            if (value == null) throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "null operand-stack value in stack manipulation");
            sizes[i] = value.getSize();
            if (sizes[i] != 1 && sizes[i] != 2) throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "invalid operand-stack value size");
            regs[i] = Math.addExact(maxLocals, offset);
            offset += sizes[i];
        }

        // JVMS stack permutations are described in logical values, while the
        // X variants are specified in physical words. Resolve the two groups
        // independently so all four DUP2_X2 forms (and both DUP_X2 forms)
        // share one exact model: prefix + copyGroup + belowGroup + copyGroup.
        int copyWords;
        int belowWords;
        boolean swap = false;
        boolean pop = false;
        switch (op) {
            case Opcodes.POP:
                copyWords = 1; belowWords = 0; pop = true; break;
            case Opcodes.POP2:
                copyWords = 2; belowWords = 0; pop = true; break;
            case Opcodes.DUP:
                copyWords = 1; belowWords = 0; break;
            case Opcodes.DUP_X1:
                copyWords = 1; belowWords = 1; break;
            case Opcodes.DUP_X2:
                copyWords = 1; belowWords = 2; break;
            case Opcodes.DUP2:
                copyWords = 2; belowWords = 0; break;
            case Opcodes.DUP2_X1:
                copyWords = 2; belowWords = 1; break;
            case Opcodes.DUP2_X2:
                copyWords = 2; belowWords = 2; break;
            case Opcodes.SWAP:
                copyWords = 0; belowWords = 0; swap = true; break;
            default:
                throw new VmpTranslator.UnsupportedOpcodeException(op);
        }

        int copyStart = stackSize;
        int prefixStart = stackSize;
        List<Integer> out = new ArrayList<>();
        if (swap) {
            requireCat1Sizes(op, sizes, stackSize, 2);
            copyStart = stackSize - 2;
            prefixStart = copyStart;
            for (int i = 0; i < copyStart; i++) out.add(i);
            out.add(stackSize - 1);
            out.add(stackSize - 2);
        } else {
            int words = 0;
            while (copyStart > 0 && words < copyWords) {
                copyStart--;
                words += sizes[copyStart];
            }
            if (words != copyWords) {
                throw new VmpTranslator.UnsupportedOpcodeException(op,
                        "invalid category shape for DUP/POP group");
            }
            int belowStart = copyStart;
            int belowCount = 0;
            boolean hasX = belowWords > 0;
            if (!hasX && copyStart > 0 && copyWords == 1 && sizes[copyStart - 1] == 2) {
                // JVMS DUP2 form 2 duplicates one category-2 value: both words
                // come from the same logical value, so there is no below group.
                copyStart--;
            }
            while (hasX && belowStart > 0 && belowCount < belowWords) {
                belowStart--;
                belowCount += sizes[belowStart];
            }
            if (hasX && belowCount != belowWords) {
                throw new VmpTranslator.UnsupportedOpcodeException(op,
                        "invalid category shape for X group");
            }
            prefixStart = belowStart;
            for (int i = 0; i < belowStart; i++) out.add(i);
            if (!pop) {
                int copyLogical = copyStart;
                for (int i = copyLogical; i < stackSize; i++) out.add(i);
                for (int i = belowStart; i < copyLogical; i++) out.add(i);
                for (int i = copyLogical; i < stackSize; i++) out.add(i);
            }
        }

        if (after == null || after.getStackSize() != out.size()) {
            throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "stack manipulation output shape disagrees with verifier frame");
        }
        for (int i = 0; i < out.size(); i++) {
            BasicValue expected = after.getStack(i);
            if (expected == null || expected.getSize() != sizes[out.get(i)]) {
                throw new VmpTranslator.UnsupportedOpcodeException(op,
                        "stack manipulation output category disagrees with verifier frame");
            }
        }

        if (pop) {
            // The verifier has already proved the dropped slots dead. A NOP is
            // sufficient and keeps jump/exception label-record mapping stable.
            return one(VmpOpV3.NOP, 0, 0, 0, 0, 0);
        }

        List<Rec> result = new ArrayList<>();
        int scratchOffset = 0;
        int[] scratchOf = new int[stackSize];
        for (int i = 0; i < stackSize; i++) scratchOf[i] = -1;
        for (int i = prefixStart; i < stackSize; i++) {
            scratchOf[i] = scratchOffset;
            int dstScratch = Math.addExact(scratchBase, scratchOffset);
            if (sizes[i] == 2) {
                if (scratchOffset + 2 > SCRATCH_REGISTERS) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "stack manipulation exceeds V3 scratch registers");
                }
                result.add(new Rec(VmpOpV3.MOVE_WIDE, dstScratch, regs[i], 0, 0, 0));
                scratchOffset += 2;
            } else {
                if (scratchOffset + 1 > SCRATCH_REGISTERS) {
                    throw new VmpTranslator.UnsupportedOpcodeException(op,
                            "stack manipulation exceeds V3 scratch registers");
                }
                result.add(new Rec(VmpOpV3.MOVE, dstScratch, regs[i], 0, 0, 0));
                scratchOffset += 1;
            }
        }

        int destOffset = 0;
        for (int i = 0; i < prefixStart; i++) destOffset += sizes[i];
        for (int j = prefixStart; j < out.size(); j++) {
            int source = out.get(j);
            int dst = Math.addExact(maxLocals, destOffset);
            int sourceReg = scratchOf[source] >= 0
                    ? Math.addExact(scratchBase, scratchOf[source]) : regs[source];
            result.add(new Rec(sizes[source] == 2 ? VmpOpV3.MOVE_WIDE : VmpOpV3.MOVE,
                    dst, sourceReg, 0, 0, 0));
            destOffset += sizes[source];
        }
        return result;
    }

    private static void requireCat1Sizes(int op, int[] sizes, int stackSize, int count) {
        if (stackSize < count) throw new VmpTranslator.UnsupportedOpcodeException(op,
                "operand-stack underflow in stack manipulation");
        for (int i = stackSize - count; i < stackSize; i++) {
            if (sizes[i] != 1) throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "stack manipulation requires category-1 values");
        }
    }

    private static int requireStackWords(int op, int[] sizes, int stackSize, int words) {
        if (stackSize <= 0) throw new VmpTranslator.UnsupportedOpcodeException(op,
                "operand-stack underflow in stack manipulation");
        if (sizes[stackSize - 1] == 2) {
            if (words != 2) throw new VmpTranslator.UnsupportedOpcodeException(op,
                    "category-2 stack shape mismatch");
            return 1;
        }
        requireCat1Sizes(op, sizes, stackSize, words);
        return words;
    }

    private static final class Pending {
        final Rec record;
        final int opcode;
        final LabelNode target;
        Pending(Rec record, int opcode, LabelNode target) {
            this.record = record; this.opcode = opcode; this.target = target;
        }
    }

    private static final class Rec {
        final int op, dst, srcA, srcB, imm;
        int aux;
        Rec(int op, int dst, int srcA, int srcB, int imm, int aux) {
            this.op = op; this.dst = dst; this.srcA = srcA;
            this.srcB = srcB; this.imm = imm; this.aux = aux;
        }
    }

    private static boolean isRealInstruction(AbstractInsnNode n) {
        return !(n instanceof LabelNode)
                && !(n instanceof org.objectweb.asm.tree.LineNumberNode)
                && !(n instanceof org.objectweb.asm.tree.FrameNode)
                && n.getOpcode() >= 0;
    }

    private static int stackSlots(Frame<BasicValue> f) {
        int slots = 0;
        for (int i = 0; i < f.getStackSize(); i++) {
            BasicValue v = f.getStack(i);
            if (v == null) throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "null operand-stack value in V3 frame");
            slots += v.getSize();
        }
        return slots;
    }

    private static int stackReg(Frame<BasicValue> f, int maxLocals, int fromTop) {
        int size = f.getStackSize();
        int index = size - 1 - fromTop;
        if (index < 0) throw new VmpTranslator.UnsupportedOpcodeException(-1,
                "operand-stack underflow in V3 translation");
        int offset = 0;
        for (int i = 0; i < index; i++) offset += f.getStack(i).getSize();
        return Math.addExact(maxLocals, offset);
    }

    private static int sizeOf(Frame<BasicValue> f, int fromTop) {
        int index = f.getStackSize() - 1 - fromTop;
        if (index < 0) throw new VmpTranslator.UnsupportedOpcodeException(-1,
                "operand-stack underflow in V3 translation");
        BasicValue v = f.getStack(index);
        if (v == null) throw new VmpTranslator.UnsupportedOpcodeException(-1,
                "null operand-stack value");
        return v.getSize();
    }

    private static byte[] writeProgram(List<Rec> records, int registerCount,
                                       int maxLocals, int maxStack) {
        long size = (long) VmpOpV3.HEADER_BYTES
                + (long) records.size() * VmpOpV3.RECORD_BYTES;
        if (size > Integer.MAX_VALUE - 8) {
            throw new VmpTranslator.UnsupportedOpcodeException(-1,
                    "V3 program size overflows int");
        }
        ByteBuffer b = ByteBuffer.allocate((int) size).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(VmpOpV3.MAGIC);
        b.putInt(VmpOpV3.VERSION);
        b.putInt(records.size());
        b.putInt(0);
        b.putInt(0);
        b.putInt(registerCount);
        b.putInt(maxLocals);
        b.putInt(maxStack);
        for (Rec r : records) {
            b.putInt(r.op); b.putInt(r.dst); b.putInt(r.srcA);
            b.putInt(r.srcB); b.putInt(r.imm); b.putInt(r.aux);
        }
        byte[] out = b.array();
        CRC32 crc = new CRC32();
        crc.update(out, VmpOpV3.HEADER_BYTES, out.length - VmpOpV3.HEADER_BYTES);
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(16, (int) crc.getValue());
        return out;
    }

    private static int fillerNops(long seq, int strength) {
        long h = seq * 0x9E3779B97F4A7C15L + 0x51ED270B + strength;
        h ^= h >>> 33; h *= 0xFF51AFD7ED558CCDL;
        h ^= h >>> 33; h *= 0xC4CEB9FE1A85EC53L;
        h ^= h >>> 33;
        return (int) Math.floorMod(h, strength + 1L);
    }

    private static final class ConstantPool {
        private final Map<String, Integer> index = new LinkedHashMap<>();
        private final List<Object> items = new ArrayList<>();
        int stringRef(String value) { return intern("S:" + value); }
        int classRef(String name) {
            String descriptor;
            if (name.startsWith("[")) {
                descriptor = name;
            } else if (name.length() == 1 && "ZBCSIJFD".indexOf(name.charAt(0)) >= 0) {
                descriptor = name;
            } else if (name.startsWith("L") && name.endsWith(";")) {
                descriptor = name;
            } else {
                descriptor = "L" + name + ";";
            }
            return intern("C:" + descriptor);
        }
        int invokeDynamicRef(String meta) { return intern("I:" + meta); }
        int memberRef(String owner, String name, String desc) {
            return intern("M:" + owner + "\u0000" + name + "\u0000" + desc);
        }
        private int intern(String key) {
            Integer existing = index.get(key);
            if (existing != null) return existing;
            int next = items.size();
            items.add(key);
            index.put(key, next);
            return next;
        }
        Object[] toArray() { return items.toArray(); }
    }
}


