package com.kbox.kx.ir;

import org.objectweb.asm.Opcodes;

import java.util.Arrays;

/**
 * KX IR 的单条节点。
 *
 * <p>设计要点：</p>
 * <ul>
 *   <li>标签用<b>整数下标</b>引用（对应 {@link KxIr#labels()} 中的顺序），
 *       而不是持有 ASM 的 {@code LabelNode}。这样 IR 可以被结构化比较，
 *       也能让语义分析在纯数据上进行。</li>
 *   <li>行号信息保留但被往返等价比较忽略（调试信息不属于语义）。</li>
 *   <li>{@code invokedynamic} 有独立的 Kind，但翻译器遇到它会直接判定不支持，
 *       因此 IR 中不会出现半成品。</li>
 * </ul>
 */
public final class KxOp {

    public enum Kind {
        /** 无操作数的指令。 */
        INSN,
        /** BIPUSH / SIPUSH / NEWARRAY。 */
        INT_INSN,
        /** 局部变量读写 / RET。 */
        VAR_INSN,
        /** NEW / ANEWARRAY / CHECKCAST / INSTANCEOF。 */
        TYPE_INSN,
        /** 字段访问。 */
        FIELD_INSN,
        /** 方法调用（含接口/静态/特殊）。 */
        METHOD_INSN,
        /** 动态调用标记（翻译器在构造前就会拒绝）。 */
        INVOKEDYNAMIC,
        /** 条件/无条件跳转。 */
        JUMP_INSN,
        /** 常量加载。 */
        LDC,
        /** 局部变量自增。 */
        IINC,
        /** 多维数组。 */
        MULTIANEWARRAY,
        /** tableswitch / lookupswitch。 */
        SWITCH,
        /** 标签定义。 */
        LABEL,
        /** 行号（等价比较时忽略）。 */
        LINE,
        /** 栈映射帧（保留原样以保证往返字节码可直接校验）。 */
        FRAME
    }

    /** 帧条目中出现的“未初始化对象所对应的标签”引用。 */
    public static final class LabelRef {
        private final int index;

        public LabelRef(int index) {
            this.index = index;
        }

        public int getIndex() {
            return index;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof LabelRef)) {
                return false;
            }
            return ((LabelRef) o).index == index;
        }

        @Override
        public int hashCode() {
            return index * 31 + 7;
        }

        @Override
        public String toString() {
            return "L" + index;
        }
    }

    private final Kind kind;
    private final int opcode;
    private final int varIndex;
    private final int increment;
    private final int intOperand;
    private final String owner;
    private final String name;
    private final String desc;
    private final boolean interfaceCall;
    private final Object constant;
    private final int labelIndex;
    private final int defaultLabel;
    private final int[] switchLabels;
    private final int[] switchKeys;
    private final int switchMin;
    private final int switchMax;
    private final int frameType;
    private final Object[] frameLocal;
    private final Object[] frameStack;

    private KxOp(Kind kind, int opcode, int varIndex, int increment, int intOperand,
                 String owner, String name, String desc, boolean interfaceCall,
                 Object constant, int labelIndex, int defaultLabel,
                 int[] switchLabels, int[] switchKeys, int switchMin, int switchMax,
                 int frameType, Object[] frameLocal, Object[] frameStack) {
        this.kind = kind;
        this.opcode = opcode;
        this.varIndex = varIndex;
        this.increment = increment;
        this.intOperand = intOperand;
        this.owner = owner;
        this.name = name;
        this.desc = desc;
        this.interfaceCall = interfaceCall;
        this.constant = constant;
        this.labelIndex = labelIndex;
        this.defaultLabel = defaultLabel;
        this.switchLabels = switchLabels;
        this.switchKeys = switchKeys;
        this.switchMin = switchMin;
        this.switchMax = switchMax;
        this.frameType = frameType;
        this.frameLocal = frameLocal;
        this.frameStack = frameStack;
    }

    // ------------------------------------------------------------------
    // 工厂
    // ------------------------------------------------------------------

    public static KxOp insn(int opcode) {
        return new KxOp(Kind.INSN, opcode, -1, 0, 0, null, null, null, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp intInsn(int opcode, int operand) {
        return new KxOp(Kind.INT_INSN, opcode, -1, 0, operand, null, null, null, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp varInsn(int opcode, int var) {
        return new KxOp(Kind.VAR_INSN, opcode, var, 0, 0, null, null, null, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp typeInsn(int opcode, String desc) {
        return new KxOp(Kind.TYPE_INSN, opcode, -1, 0, 0, null, null, desc, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp fieldInsn(int opcode, String owner, String name, String desc) {
        return new KxOp(Kind.FIELD_INSN, opcode, -1, 0, 0, owner, name, desc, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp methodInsn(int opcode, String owner, String name, String desc,
                                  boolean itf) {
        return new KxOp(Kind.METHOD_INSN, opcode, -1, 0, 0, owner, name, desc, itf,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp invokedynamic(String name, String desc, Object bootstrap) {
        return new KxOp(Kind.INVOKEDYNAMIC, Opcodes.INVOKEDYNAMIC, -1, 0, 0, null,
                name, desc, false, bootstrap, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp jumpInsn(int opcode, int targetLabel) {
        return new KxOp(Kind.JUMP_INSN, opcode, -1, 0, 0, null, null, null, false,
                null, targetLabel, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp ldc(Object constant) {
        return new KxOp(Kind.LDC, Opcodes.LDC, -1, 0, 0, null, null, null, false,
                constant, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp iinc(int var, int increment) {
        return new KxOp(Kind.IINC, Opcodes.IINC, var, increment, 0, null, null, null,
                false, null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp multiANewArray(String desc, int dims) {
        return new KxOp(Kind.MULTIANEWARRAY, Opcodes.MULTIANEWARRAY, -1, 0, dims,
                null, null, desc, false, null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp tableSwitch(int min, int max, int defaultLabel, int[] labels) {
        return new KxOp(Kind.SWITCH, Opcodes.TABLESWITCH, -1, 0, 0, null, null, null,
                false, null, -1, defaultLabel, labels, null, min, max, -1, null, null);
    }

    public static KxOp lookupSwitch(int[] keys, int defaultLabel, int[] labels) {
        return new KxOp(Kind.SWITCH, Opcodes.LOOKUPSWITCH, -1, 0, 0, null, null, null,
                false, null, -1, defaultLabel, labels, keys, 0, 0, -1, null, null);
    }

    public static KxOp label(int index) {
        return new KxOp(Kind.LABEL, -1, -1, 0, 0, null, null, null, false,
                null, index, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp line(int line) {
        return new KxOp(Kind.LINE, -1, -1, 0, line, null, null, null, false,
                null, -1, -1, null, null, 0, 0, -1, null, null);
    }

    public static KxOp frame(int type, Object[] local, Object[] stack) {
        return new KxOp(Kind.FRAME, -1, -1, 0, type, null, null, null, false,
                null, -1, -1, null, null, 0, 0, type,
                local == null ? new Object[0] : local,
                stack == null ? new Object[0] : stack);
    }

    // ------------------------------------------------------------------
    // 访问器
    // ------------------------------------------------------------------

    public Kind getKind() {
        return kind;
    }

    public int getOpcode() {
        return opcode;
    }

    public int getVarIndex() {
        return varIndex;
    }

    public int getIncrement() {
        return increment;
    }

    public int getIntOperand() {
        return intOperand;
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

    public boolean isInterfaceCall() {
        return interfaceCall;
    }

    public Object getConstant() {
        return constant;
    }

    public int getLabelIndex() {
        return labelIndex;
    }

    public int getDefaultLabel() {
        return defaultLabel;
    }

    public int[] getSwitchLabels() {
        return switchLabels;
    }

    public int[] getSwitchKeys() {
        return switchKeys;
    }

    public int getSwitchMin() {
        return switchMin;
    }

    public int getSwitchMax() {
        return switchMax;
    }

    public int getFrameType() {
        return frameType;
    }

    public Object[] getFrameLocal() {
        return frameLocal;
    }

    public Object[] getFrameStack() {
        return frameStack;
    }

    public boolean isLabel() {
        return kind == Kind.LABEL;
    }

    public boolean isLine() {
        return kind == Kind.LINE;
    }

    public boolean isFrame() {
        return kind == Kind.FRAME;
    }

    /** 无条件终止当前基本块（不含条件跳转）。 */
    public boolean endsBlock() {
        if (kind == Kind.JUMP_INSN) {
            return opcode == Opcodes.GOTO;
        }
        if (kind == Kind.SWITCH) {
            return true;
        }
        if (kind == Kind.VAR_INSN) {
            return opcode == Opcodes.RET;
        }
        if (kind == Kind.INSN) {
            return opcode == Opcodes.ATHROW
                    || (opcode >= Opcodes.IRETURN && opcode <= Opcodes.RETURN);
        }
        return false;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof KxOp)) {
            return false;
        }
        KxOp o2 = (KxOp) o;
        return kind == o2.kind
                && opcode == o2.opcode
                && varIndex == o2.varIndex
                && increment == o2.increment
                && intOperand == o2.intOperand
                && equalsObj(owner, o2.owner)
                && equalsObj(name, o2.name)
                && equalsObj(desc, o2.desc)
                && interfaceCall == o2.interfaceCall
                && equalsObj(constant, o2.constant)
                && labelIndex == o2.labelIndex
                && defaultLabel == o2.defaultLabel
                && Arrays.equals(switchLabels, o2.switchLabels)
                && Arrays.equals(switchKeys, o2.switchKeys)
                && switchMin == o2.switchMin
                && switchMax == o2.switchMax
                && frameType == o2.frameType
                && Arrays.equals(frameLocal, o2.frameLocal)
                && Arrays.equals(frameStack, o2.frameStack);
    }

    @Override
    public int hashCode() {
        int h = kind.ordinal() * 31 + opcode;
        h = h * 31 + varIndex;
        h = h * 31 + increment;
        h = h * 31 + intOperand;
        h = h * 31 + (owner == null ? 0 : owner.hashCode());
        h = h * 31 + (name == null ? 0 : name.hashCode());
        h = h * 31 + (desc == null ? 0 : desc.hashCode());
        h = h * 31 + (constant == null ? 0 : constant.hashCode());
        h = h * 31 + labelIndex;
        h = h * 31 + defaultLabel;
        h = h * 31 + Arrays.hashCode(switchLabels);
        h = h * 31 + Arrays.hashCode(switchKeys);
        h = h * 31 + frameType;
        h = h * 31 + Arrays.hashCode(frameLocal);
        h = h * 31 + Arrays.hashCode(frameStack);
        return h;
    }

    /** 便于日志与差异定位的短描述（不含行号/帧细节）。 */
    public String describe() {
        switch (kind) {
            case LABEL:
                return "L" + labelIndex + ":";
            case LINE:
                return "LINE " + intOperand;
            case FRAME:
                return "FRAME type=" + frameType + " locals=" + frameLocal.length
                        + " stack=" + frameStack.length;
            case LDC:
                return "LDC " + constant;
            case FIELD_INSN:
                return "FIELD " + opcode + " " + owner + "." + name + " " + desc;
            case METHOD_INSN:
                return "CALL " + opcode + " " + owner + "." + name + desc;
            case INVOKEDYNAMIC:
                return "INDY " + name + desc;
            case SWITCH:
                return "SWITCH " + opcode + " dflt=L" + defaultLabel
                        + " labels=" + Arrays.toString(switchLabels);
            case JUMP_INSN:
                return "JUMP " + opcode + " -> L" + labelIndex;
            case VAR_INSN:
                return "VAR " + opcode + " " + varIndex;
            case IINC:
                return "IINC " + varIndex + " " + increment;
            case INT_INSN:
                return "INT " + opcode + " " + intOperand;
            case TYPE_INSN:
                return "TYPE " + opcode + " " + desc;
            case MULTIANEWARRAY:
                return "MULTIANEWARRAY " + desc + " dims=" + intOperand;
            case INSN:
            default:
                return "INSN " + opcode;
        }
    }

    private static boolean equalsObj(Object a, Object b) {
        return a == null ? b == null : a.equals(b);
    }

    @Override
    public String toString() {
        return describe();
    }
}
