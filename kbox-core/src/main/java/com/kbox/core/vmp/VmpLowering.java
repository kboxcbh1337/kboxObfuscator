package com.kbox.core.vmp;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;

import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.List;

/**
 * NextGen1219: lowers JVM instructions that have no direct {@link VmpOp}
 * encoding into sequences the existing VMP ISA already executes.
 *
 * <p>Lowered forms (all representable with the pre-existing opcode set, so the
 * Java interpreter, the native interpreter and the validation matrix stay in
 * sync):
 * <ul>
 *   <li>{@code TABLESWITCH} / {@code LOOKUPSWITCH} -> {@code ISTORE scratch}
 *       followed by one {@code ILOAD; const; IF_ICMPEQ label} chain and a final
 *       {@code GOTO default}. At most one key can match, so key order is
 *       irrelevant to JVM semantics and the original default edge is kept.</li>
 *   <li>{@code MULTIANEWARRAY} with 1 or 2 dimensions: V1 lowers the 2-D form
 *       to an explicit allocation loop (because V1 has no dedicated record),
 *       while V2 keeps the dedicated {@code NEWARRAY_DIM2} record so the
 *       allocation order stays one interpreter step.</li>
 * </ul>
 *
 * <p>Anything else that is not representable (3+ dimensional arrays) is
 * rejected with {@link Unsupported}, so the caller keeps the original
 * bytecode and the coverage report records the method as unsupported. The
 * lowering never changes observable stack shape: every sequence consumes and
 * produces exactly what the original instruction did.
 */
final class VmpLowering {

    /** Upper bound on flattened switch keys; above this the method falls back. */
    static final int MAX_SWITCH_KEYS = 1024;

    private VmpLowering() {}

    static final class Unsupported extends RuntimeException {
        Unsupported(String message) { super(message); }
    }

    /** True when the method contains an instruction this pass must rewrite. */
    static boolean needsLowering(MethodNode mn) {
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof TableSwitchInsnNode
                    || insn instanceof LookupSwitchInsnNode
                    || insn instanceof MultiANewArrayInsnNode) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns a translation-only copy of {@code src} whose instruction list has
     * switches and 1-2 dimensional multi-array allocation lowered, and whose
     * {@code maxLocals} accounts for the scratch slots the lowering uses.
     * The input node is never modified; labels are cloned and the clone maps
     * try/catch, local-variable and branch references onto the cloned list.
     */
    static MethodNode lowerV1(MethodNode src) {
        return lower(src, false);
    }

    static MethodNode lowerV2(MethodNode src) {
        return lower(src, true);
    }

    private static MethodNode lower(MethodNode src, boolean v2) {
        MethodNode mn = new MethodNode(Opcodes.ASM9, src.access, src.name, src.desc,
                src.signature, src.exceptions == null ? null
                        : (String[]) src.exceptions.toArray(new String[0]));
        mn.maxStack = src.maxStack + 4;
        mn.maxLocals = src.maxLocals;

        // Two-pass label clone: all forward branch targets must resolve to the
        // destination LabelNode before nodes are cloned into the new list.
        java.util.Map<LabelNode, LabelNode> labels = new java.util.HashMap<>();
        for (AbstractInsnNode n = src.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n instanceof LabelNode) labels.put((LabelNode) n, new LabelNode());
        }
        java.util.function.Function<LabelNode, LabelNode> mapLabel =
                l -> l == null ? null : labels.computeIfAbsent(l, x -> new LabelNode());

        if (src.tryCatchBlocks != null) {
            mn.tryCatchBlocks = new java.util.ArrayList<>();
            for (org.objectweb.asm.tree.TryCatchBlockNode t : src.tryCatchBlocks) {
                org.objectweb.asm.tree.TryCatchBlockNode copy =
                        new org.objectweb.asm.tree.TryCatchBlockNode(
                                mapLabel.apply(t.start), mapLabel.apply(t.end),
                                mapLabel.apply(t.handler), t.type);
                if (t.visibleTypeAnnotations != null) {
                    copy.visibleTypeAnnotations =
                            new java.util.ArrayList<>(t.visibleTypeAnnotations);
                }
                if (t.invisibleTypeAnnotations != null) {
                    copy.invisibleTypeAnnotations =
                            new java.util.ArrayList<>(t.invisibleTypeAnnotations);
                }
                mn.tryCatchBlocks.add(copy);
            }
        }
        if (src.localVariables != null) {
            mn.localVariables = new java.util.ArrayList<>();
            for (org.objectweb.asm.tree.LocalVariableNode lv : src.localVariables) {
                mn.localVariables.add(new org.objectweb.asm.tree.LocalVariableNode(
                        lv.name, lv.desc, lv.signature,
                        mapLabel.apply(lv.start), mapLabel.apply(lv.end), lv.index));
            }
        }

        int scratch = src.maxLocals;
        InsnList out = new InsnList();
        for (AbstractInsnNode insn = src.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            if (insn instanceof TableSwitchInsnNode) {
                TableSwitchInsnNode ts = (TableSwitchInsnNode) insn;
                long span = (long) ts.max - (long) ts.min + 1L;
                if (span <= 0 || span > MAX_SWITCH_KEYS) {
                    throw new Unsupported("tableswitch key span " + span
                            + " exceeds " + MAX_SWITCH_KEYS);
                }
                List<LabelNode> mapped = new java.util.ArrayList<>(ts.labels.size());
                for (LabelNode l : ts.labels) mapped.add(mapLabel.apply(l));
                emitSwitch(out, scratch, ts.min, mapped, mapLabel.apply(ts.dflt));
                scratch++;
                mn.maxLocals = Math.max(mn.maxLocals, scratch);
            } else if (insn instanceof LookupSwitchInsnNode) {
                LookupSwitchInsnNode ls = (LookupSwitchInsnNode) insn;
                if (ls.keys.size() > MAX_SWITCH_KEYS) {
                    throw new Unsupported("lookupswitch key count " + ls.keys.size()
                            + " exceeds " + MAX_SWITCH_KEYS);
                }
                List<LabelNode> mapped = new java.util.ArrayList<>(ls.labels.size());
                for (LabelNode l : ls.labels) mapped.add(mapLabel.apply(l));
                emitSwitch(out, scratch, ls.keys, mapped, mapLabel.apply(ls.dflt));
                scratch++;
                mn.maxLocals = Math.max(mn.maxLocals, scratch);
            } else if (insn instanceof MultiANewArrayInsnNode) {
                MultiANewArrayInsnNode m = (MultiANewArrayInsnNode) insn;
                if (m.dims < 1 || m.dims > 2) {
                    throw new Unsupported("multianewarray dims " + m.dims);
                }
                scratch = v2
                        ? emitMultiArrayV2(out, scratch, m.desc, m.dims)
                        : emitMultiArrayV1(out, scratch, m.desc, m.dims);
                mn.maxLocals = Math.max(mn.maxLocals, scratch);
            } else {
                // Clone every ordinary node and remap branch/local-variable
                // labels. Unknown attributes are intentionally dropped on
                // the translation-only copy; they are not needed by VMP.
                java.util.Map<LabelNode, LabelNode> one = new java.util.IdentityHashMap<>();
                for (java.util.Map.Entry<LabelNode, LabelNode> e : labels.entrySet()) one.put(e.getKey(), e.getValue());
                out.add(insn.clone(one));
            }
        }
        mn.instructions = out;
        return mn;
    }
    // ---------------------------------------------------------------- switch

    private static void emitSwitch(InsnList out, int keySlot,
                                   int min, List<LabelNode> labels, LabelNode dflt) {
        int[] keys = new int[labels.size()];
        for (int i = 0; i < keys.length; i++) keys[i] = min + i;
        emitSwitchKeys(out, keySlot, keys, labels, dflt);
    }

    private static void emitSwitch(InsnList out, int keySlot,
                                   List<Integer> keys, List<LabelNode> labels, LabelNode dflt) {
        int[] ks = new int[keys.size()];
        for (int i = 0; i < ks.length; i++) ks[i] = keys.get(i);
        emitSwitchKeys(out, keySlot, ks, labels, dflt);
    }

    private static void emitSwitchKeys(InsnList out, int keySlot,
                                       int[] keys, List<LabelNode> labels, LabelNode dflt) {
        out.add(new VarInsnNode(Opcodes.ISTORE, keySlot));
        for (int i = 0; i < keys.length; i++) {
            out.add(new VarInsnNode(Opcodes.ILOAD, keySlot));
            pushInt(out, keys[i]);
            out.add(new JumpInsnNode(Opcodes.IF_ICMPEQ, labels.get(i)));
        }
        out.add(new JumpInsnNode(Opcodes.GOTO, dflt));
    }

    // ------------------------------------------------------- multi-anewarray

    private static int emitMultiArrayV2(InsnList out, int scratch, String desc, int dims) {
        if (!desc.startsWith("[")) {
            throw new Unsupported("multianewarray descriptor " + desc);
        }
        if (dims == 1) {
            // Stack: ..., count. JVMS: only count1 is consumed; trailing uncounted
            // dimensions stay null rows, which is exactly what NEWARRAY/ANEWARRAY
            // of the outer type produces.
            emitNewArray(out, desc);
            return scratch;
        }
        if (dims != 2) {
            throw new Unsupported("multianewarray dims " + dims);
        }
        // Stack: ..., count1, count2 (count2 = inner length, on top).
        // The V2 ISA has one dedicated NEWARRAY_DIM2 record that receives both
        // counts and performs the exact JVMS allocation and exception ordering
        // in one interpreter step.  We never emulate the nested allocation with
        // a Java loop because that would alter the order of NegativeArraySize-
        // Exception and could out-of-memory a non-zero outer count when the
        // inner length is negative.
        int count1Slot = scratch;
        int count2Slot = scratch + 1;
        out.add(new VarInsnNode(Opcodes.ISTORE, count2Slot));
        out.add(new VarInsnNode(Opcodes.ISTORE, count1Slot));
        out.add(new VarInsnNode(Opcodes.ILOAD, count1Slot));
        out.add(new VarInsnNode(Opcodes.ILOAD, count2Slot));
        out.add(new MultiANewArrayInsnNode(desc, 2));
        return scratch + 2;
    }

    /**
     * V1 lowering for MULTIANEWARRAY. The 2-D form is expanded into a real
     * allocation loop. Both length checks happen before any allocation so the
     * NegativeArraySizeException ordering matches JVMS 6.5 multianewarray
     * (including outer length zero with a negative inner length).
     */
    private static int emitMultiArrayV1(InsnList out, int scratch, String desc, int dims) {
        if (!desc.startsWith("[")) {
            throw new Unsupported("multianewarray descriptor " + desc);
        }
        if (dims == 1) {
            emitNewArray(out, desc);
            return scratch;
        }
        if (dims != 2) {
            throw new Unsupported("multianewarray dims " + dims);
        }
        org.objectweb.asm.Type type = org.objectweb.asm.Type.getType(desc);
        if (type.getSort() != org.objectweb.asm.Type.ARRAY || type.getDimensions() != 2) {
            throw new Unsupported("multianewarray descriptor " + desc + " dims=" + dims);
        }
        // desc = [[<component> (for example [[I or [[Ljava/lang/String;).
        // rowDesc is the descriptor of each row (the inner array type), and
        // the outer allocation is an array of rowDesc.
        String rowDesc = desc.substring(1);
        if (!rowDesc.startsWith("[") || rowDesc.length() < 2) {
            throw new Unsupported("multianewarray descriptor " + desc);
        }
        String outerComponent = rowDesc.substring(1);
        if (!(outerComponent.startsWith("[") || outerComponent.startsWith("L")
                || outerComponent.length() == 1)) {
            throw new Unsupported("array component " + outerComponent);
        }
        int count1Slot = scratch;
        int count2Slot = scratch + 1;
        int arrSlot = scratch + 2;
        int idxSlot = scratch + 3;
        LabelNode throwLabel = new LabelNode();
        LabelNode loopLabel = new LabelNode();
        LabelNode doneLabel = new LabelNode();
        LabelNode endLabel = new LabelNode();
        out.add(new VarInsnNode(Opcodes.ISTORE, count2Slot));
        out.add(new VarInsnNode(Opcodes.ISTORE, count1Slot));
        out.add(new VarInsnNode(Opcodes.ILOAD, count2Slot));
        out.add(new JumpInsnNode(Opcodes.IFLT, throwLabel));
        out.add(new VarInsnNode(Opcodes.ILOAD, count1Slot));
        out.add(new JumpInsnNode(Opcodes.IFLT, throwLabel));
        out.add(new VarInsnNode(Opcodes.ILOAD, count1Slot));
        emitNewArray(out, desc);
        out.add(new VarInsnNode(Opcodes.ASTORE, arrSlot));
        out.add(new InsnNode(Opcodes.ICONST_0));
        out.add(new VarInsnNode(Opcodes.ISTORE, idxSlot));
        out.add(loopLabel);
        out.add(new VarInsnNode(Opcodes.ILOAD, idxSlot));
        out.add(new VarInsnNode(Opcodes.ILOAD, count1Slot));
        out.add(new JumpInsnNode(Opcodes.IF_ICMPGE, doneLabel));
        out.add(new VarInsnNode(Opcodes.ALOAD, arrSlot));
        out.add(new VarInsnNode(Opcodes.ILOAD, idxSlot));
        out.add(new VarInsnNode(Opcodes.ILOAD, count2Slot));
        emitNewArray(out, rowDesc);
        out.add(new InsnNode(Opcodes.AASTORE));
        out.add(new IincInsnNode(idxSlot, 1));
        out.add(new JumpInsnNode(Opcodes.GOTO, loopLabel));
        out.add(doneLabel);
        out.add(new VarInsnNode(Opcodes.ALOAD, arrSlot));
        out.add(new JumpInsnNode(Opcodes.GOTO, endLabel));
        out.add(throwLabel);
        out.add(new TypeInsnNode(Opcodes.NEW, "java/lang/NegativeArraySizeException"));
        out.add(new InsnNode(Opcodes.DUP));
        out.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKESPECIAL,
                "java/lang/NegativeArraySizeException", "<init>", "()V", false));
        out.add(new InsnNode(Opcodes.ATHROW));
        out.add(endLabel);
        return scratch + 4;
    }

    /** Allocates an array of {@code arrayDesc} with the length currently on the stack. */
    private static void emitNewArray(InsnList out, String arrayDesc) {
        if (!arrayDesc.startsWith("[")) {
            throw new Unsupported("array descriptor " + arrayDesc);
        }
        String component = arrayDesc.substring(1);
        if (component.startsWith("[")) {
            out.add(new TypeInsnNode(Opcodes.ANEWARRAY, component));
        } else if (component.startsWith("L")) {
            out.add(new TypeInsnNode(Opcodes.ANEWARRAY,
                    component.substring(1, component.length() - 1)));
        } else if (component.length() == 1) {
            out.add(new IntInsnNode(Opcodes.NEWARRAY, primitiveType(component.charAt(0))));
        } else {
            throw new Unsupported("array component " + component);
        }
    }

    private static int primitiveType(char c) {
        switch (c) {
            case 'Z': return Opcodes.T_BOOLEAN;
            case 'B': return Opcodes.T_BYTE;
            case 'C': return Opcodes.T_CHAR;
            case 'S': return Opcodes.T_SHORT;
            case 'I': return Opcodes.T_INT;
            case 'J': return Opcodes.T_LONG;
            case 'F': return Opcodes.T_FLOAT;
            case 'D': return Opcodes.T_DOUBLE;
            default: throw new Unsupported("primitive descriptor " + c);
        }
    }

    private static void pushInt(InsnList out, int v) {
        if (v >= -1 && v <= 5) out.add(new InsnNode(Opcodes.ICONST_0 + v));
        else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE) out.add(new IntInsnNode(Opcodes.BIPUSH, v));
        else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE) out.add(new IntInsnNode(Opcodes.SIPUSH, v));
        else out.add(new LdcInsnNode(v));
    }
}
