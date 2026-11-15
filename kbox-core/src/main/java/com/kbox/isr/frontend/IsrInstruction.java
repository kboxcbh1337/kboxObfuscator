package com.kbox.isr.frontend;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.util.Printer;

import java.util.Map;

/**
 * Unified instruction model: one entry per real (non-label, non-frame,
 * non-line-number) JVM instruction.
 *
 * <p>Every instruction carries its opcode, mnemonic, bytecode offset, operand
 * data, stack depth before/after, control-flow category, implicit exception
 * set and source line. This is the only instruction representation later
 * ISR-X layers consume; they never read ASM nodes directly.</p>
 */
public final class IsrInstruction {

    /** Control-flow category of an instruction. */
    public enum Kind {
        /** Falls through to the next instruction. */
        SEQUENTIAL,
        /** Conditional branch (if*, ifnull, ifnonnull). */
        CONDITIONAL,
        /** Unconditional branch (goto, jsr). */
        GOTO,
        /** tableswitch / lookupswitch. */
        SWITCH,
        /** ireturn..return. */
        RETURN,
        /** athrow. */
        THROW
    }

    private final int index;
    private final int opcode;
    private final String mnemonic;
    private final int bci;
    private final Kind kind;
    private final int stackBefore;
    private final int stackAfter;
    private final boolean stackKnown;
    private final int sourceLine;
    private final String[] implicitExceptions;

    private final int intOperand;
    private final int varIndex;
    private final int increment;
    private final String owner;
    private final String name;
    private final String desc;
    private final Object constant;
    private final boolean interfaceCall;
    private final int jumpTarget;
    private final int[] switchKeys;
    private final int[] switchTargets;
    private final int arrayDimensions;
    private final String indyBootstrap;

    private IsrInstruction(int index, int opcode, int bci, Kind kind,
                           int stackBefore, int stackAfter, boolean stackKnown,
                           int sourceLine, int intOperand, int varIndex, int increment,
                           String owner, String name, String desc, Object constant,
                           boolean interfaceCall, int jumpTarget, int[] switchKeys,
                           int[] switchTargets, int arrayDimensions, String indyBootstrap) {
        this.index = index;
        this.opcode = opcode;
        this.mnemonic = mnemonic(opcode);
        this.bci = bci;
        this.kind = kind;
        this.stackBefore = stackBefore;
        this.stackAfter = stackAfter;
        this.stackKnown = stackKnown;
        this.sourceLine = sourceLine;
        this.implicitExceptions = implicitExceptions(opcode);
        this.intOperand = intOperand;
        this.varIndex = varIndex;
        this.increment = increment;
        this.owner = owner;
        this.name = name;
        this.desc = desc;
        this.constant = constant;
        this.interfaceCall = interfaceCall;
        this.jumpTarget = jumpTarget;
        this.switchKeys = switchKeys;
        this.switchTargets = switchTargets;
        this.arrayDimensions = arrayDimensions;
        this.indyBootstrap = indyBootstrap;
    }

    /**
     * Build one model entry from an ASM node. Package-private: only the
     * frontend may depend on ASM node types.
     */
    static IsrInstruction from(AbstractInsnNode node, int index, int bci,
                               int stackBefore, int stackAfter, boolean stackKnown,
                               int sourceLine, Map<LabelNode, Integer> labelBci) {
        int op = node.getOpcode();
        int intOperand = 0;
        int varIndex = -1;
        int increment = 0;
        String owner = null;
        String name = null;
        String desc = null;
        Object constant = null;
        boolean interfaceCall = false;
        int jumpTarget = -1;
        int[] switchKeys = null;
        int[] switchTargets = null;
        int arrayDimensions = 0;
        String indyBootstrap = null;

        if (node instanceof IntInsnNode) {
            intOperand = ((IntInsnNode) node).operand;
        } else if (node instanceof VarInsnNode) {
            varIndex = ((VarInsnNode) node).var;
        } else if (node instanceof IincInsnNode) {
            IincInsnNode iinc = (IincInsnNode) node;
            varIndex = iinc.var;
            increment = iinc.incr;
        } else if (node instanceof TypeInsnNode) {
            desc = ((TypeInsnNode) node).desc;
        } else if (node instanceof FieldInsnNode) {
            FieldInsnNode f = (FieldInsnNode) node;
            owner = f.owner;
            name = f.name;
            desc = f.desc;
        } else if (node instanceof MethodInsnNode) {
            MethodInsnNode m = (MethodInsnNode) node;
            owner = m.owner;
            name = m.name;
            desc = m.desc;
            interfaceCall = m.itf;
        } else if (node instanceof InvokeDynamicInsnNode) {
            InvokeDynamicInsnNode indy = (InvokeDynamicInsnNode) node;
            name = indy.name;
            desc = indy.desc;
            indyBootstrap = indy.bsm == null ? null : indy.bsm.toString();
        } else if (node instanceof JumpInsnNode) {
            Integer target = labelBci.get(((JumpInsnNode) node).label);
            jumpTarget = target == null ? -1 : target.intValue();
        } else if (node instanceof LdcInsnNode) {
            constant = ((LdcInsnNode) node).cst;
        } else if (node instanceof TableSwitchInsnNode) {
            TableSwitchInsnNode ts = (TableSwitchInsnNode) node;
            Integer def = labelBci.get(ts.dflt);
            jumpTarget = def == null ? -1 : def.intValue();
            switchKeys = new int[ts.labels.size()];
            switchTargets = new int[ts.labels.size()];
            for (int i = 0; i < switchKeys.length; i++) {
                switchKeys[i] = ts.min + i;
                Integer t = labelBci.get(ts.labels.get(i));
                switchTargets[i] = t == null ? -1 : t.intValue();
            }
        } else if (node instanceof LookupSwitchInsnNode) {
            LookupSwitchInsnNode ls = (LookupSwitchInsnNode) node;
            Integer def = labelBci.get(ls.dflt);
            jumpTarget = def == null ? -1 : def.intValue();
            switchKeys = new int[ls.keys.size()];
            switchTargets = new int[ls.labels.size()];
            for (int i = 0; i < switchKeys.length; i++) {
                switchKeys[i] = ls.keys.get(i).intValue();
                Integer t = labelBci.get(ls.labels.get(i));
                switchTargets[i] = t == null ? -1 : t.intValue();
            }
        } else if (node instanceof MultiANewArrayInsnNode) {
            MultiANewArrayInsnNode m = (MultiANewArrayInsnNode) node;
            desc = m.desc;
            arrayDimensions = m.dims;
        }

        return new IsrInstruction(index, op, bci, kindOf(op), stackBefore,
                stackAfter, stackKnown, sourceLine, intOperand, varIndex, increment,
                owner, name, desc, constant, interfaceCall, jumpTarget,
                switchKeys, switchTargets, arrayDimensions, indyBootstrap);
    }

    public int getIndex() {
        return index;
    }

    public int getOpcode() {
        return opcode;
    }

    public String getMnemonic() {
        return mnemonic;
    }

    public int getBci() {
        return bci;
    }

    public Kind getKind() {
        return kind;
    }

    /** True when the data-flow pass produced a real stack depth. */
    public boolean hasStackInfo() {
        return stackKnown;
    }

    public int getStackBefore() {
        return stackBefore;
    }

    public int getStackAfter() {
        return stackAfter;
    }

    /**
     * Net slot delta along the fall-through / primary successor, or 0 when the
     * instruction has no successor (return/throw) or the depth is unknown.
     */
    public int getStackDelta() {
        return stackKnown && stackAfter >= 0 ? stackAfter - stackBefore : 0;
    }

    /** Source line, or -1 when no LineNumberTable covers this instruction. */
    public int getSourceLine() {
        return sourceLine;
    }

    public String[] getImplicitExceptions() {
        String[] copy = new String[implicitExceptions.length];
        System.arraycopy(implicitExceptions, 0, copy, 0, implicitExceptions.length);
        return copy;
    }

    /** True when this opcode can throw without an explicit athrow. */
    public boolean mayThrow() {
        return implicitExceptions.length > 0 || opcode == Opcodes.ATHROW;
    }

    public int getIntOperand() {
        return intOperand;
    }

    public int getVarIndex() {
        return varIndex;
    }

    public int getIncrement() {
        return increment;
    }

    public String getOwner() {
        return owner;
    }

    public String getName() {
        return name;
    }

    public String getDesc() {
        return desc;
    }

    public Object getConstant() {
        return constant;
    }

    public boolean isInterfaceCall() {
        return interfaceCall;
    }

    /** Jump/switch default target BCI, or -1. */
    public int getJumpTarget() {
        return jumpTarget;
    }

    public int[] getSwitchKeys() {
        return switchKeys == null ? null : switchKeys.clone();
    }

    public int[] getSwitchTargets() {
        return switchTargets == null ? null : switchTargets.clone();
    }

    public int getArrayDimensions() {
        return arrayDimensions;
    }

    public String getIndyBootstrap() {
        return indyBootstrap;
    }

    /** Human-readable operand summary (no side effects). */
    public String describe() {
        StringBuilder sb = new StringBuilder();
        sb.append(bci).append(": ").append(mnemonic);
        if (owner != null) {
            sb.append(' ').append(owner).append('.').append(name)
                    .append(desc == null ? "" : desc);
        } else if (name != null) {
            sb.append(' ').append(name).append(desc == null ? "" : desc);
        } else if (desc != null) {
            sb.append(' ').append(desc);
        }
        if (varIndex >= 0) {
            sb.append(" v").append(varIndex);
        }
        if (constant != null) {
            sb.append(' ').append(constant);
        }
        if (intOperand != 0) {
            sb.append(' ').append(intOperand);
        }
        if (jumpTarget >= 0) {
            sb.append(" -> ").append(jumpTarget);
        }
        if (stackKnown) {
            sb.append(" [").append(stackBefore).append("->")
                    .append(stackAfter < 0 ? "exit" : Integer.toString(stackAfter))
                    .append(']');
        }
        return sb.toString();
    }

    @Override
    public String toString() {
        return describe();
    }

    // ------------------------------------------------------------------
    // Classification tables
    // ------------------------------------------------------------------

    private static String mnemonic(int opcode) {
        if (opcode >= 0 && opcode < Printer.OPCODES.length) {
            return Printer.OPCODES[opcode];
        }
        return "opcode_" + opcode;
    }

    /** Control-flow category of an opcode (shared with the frontend parser). */
    static Kind kindOf(int op) {
        if (op == Opcodes.GOTO || op == Opcodes.JSR) {
            return Kind.GOTO;
        }
        // 200/201 are goto_w / jsr_w; ASM exposes no constants for them.
        if (op == 200 || op == 201) {
            return Kind.GOTO;
        }
        if ((op >= Opcodes.IFEQ && op <= Opcodes.IF_ACMPNE)
                || op == Opcodes.IFNULL || op == Opcodes.IFNONNULL) {
            return Kind.CONDITIONAL;
        }
        if (op == Opcodes.TABLESWITCH || op == Opcodes.LOOKUPSWITCH) {
            return Kind.SWITCH;
        }
        if (op >= Opcodes.IRETURN && op <= Opcodes.RETURN) {
            return Kind.RETURN;
        }
        if (op == Opcodes.ATHROW) {
            return Kind.THROW;
        }
        return Kind.SEQUENTIAL;
    }

    private static String[] implicitExceptions(int op) {
        if (op >= Opcodes.IALOAD && op <= Opcodes.SALOAD) {
            return new String[]{"NullPointerException", "ArrayIndexOutOfBoundsException"};
        }
        if (op == Opcodes.IASTORE || op == Opcodes.LASTORE || op == Opcodes.FASTORE
                || op == Opcodes.DASTORE || op == Opcodes.BASTORE
                || op == Opcodes.CASTORE) {
            return new String[]{"NullPointerException",
                    "ArrayIndexOutOfBoundsException"};
        }
        if (op == Opcodes.AASTORE) {
            return new String[]{"NullPointerException",
                    "ArrayIndexOutOfBoundsException", "ArrayStoreException"};
        }
        if (op == Opcodes.ARRAYLENGTH) {
            return new String[]{"NullPointerException"};
        }
        if (op == Opcodes.GETFIELD || op == Opcodes.PUTFIELD) {
            return new String[]{"NullPointerException"};
        }
        if (op == Opcodes.GETSTATIC || op == Opcodes.PUTSTATIC
                || op == Opcodes.INVOKESTATIC) {
            return new String[]{"ExceptionInInitializerError",
                    "NoClassDefFoundError"};
        }
        if (op == Opcodes.INVOKEVIRTUAL || op == Opcodes.INVOKESPECIAL
                || op == Opcodes.INVOKEINTERFACE || op == Opcodes.INVOKEDYNAMIC) {
            return new String[]{"NullPointerException", "IncompatibleClassChangeError"};
        }
        if (op == Opcodes.NEW || op == Opcodes.NEWARRAY
                || op == Opcodes.ANEWARRAY || op == Opcodes.MULTIANEWARRAY) {
            return new String[]{"OutOfMemoryError", "NegativeArraySizeException"};
        }
        if (op == Opcodes.IDIV || op == Opcodes.IREM
                || op == Opcodes.LDIV || op == Opcodes.LREM) {
            return new String[]{"ArithmeticException"};
        }
        if (op == Opcodes.CHECKCAST) {
            return new String[]{"ClassCastException"};
        }
        if (op == Opcodes.MONITORENTER) {
            return new String[]{"NullPointerException", "IllegalMonitorStateException"};
        }
        if (op == Opcodes.MONITOREXIT) {
            return new String[]{"NullPointerException", "IllegalMonitorStateException"};
        }
        return new String[0];
    }
}
