package com.kbox.kx.ir;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.IincInsnNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.InsnNode;
import org.objectweb.asm.tree.IntInsnNode;
import org.objectweb.asm.tree.InvokeDynamicInsnNode;
import org.objectweb.asm.tree.JumpInsnNode;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LookupSwitchInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.MultiANewArrayInsnNode;
import org.objectweb.asm.tree.TableSwitchInsnNode;
import org.objectweb.asm.tree.TryCatchBlockNode;
import org.objectweb.asm.tree.TypeInsnNode;
import org.objectweb.asm.tree.VarInsnNode;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * ASM tree ↔ KX IR 的双向翻译器。
 *
 * <p>支持：字段访问、方法调用（接口/静态/特殊）、数组操作、跳转（含
 * tableswitch/lookupswitch）、异常表、同步块（monitorenter/monitorexit）、
 * 宽类型（long/double）。栈映射帧被原样保留，因此还原出的字节码无需
 * 重新计算帧即可通过 {@code CheckClassAdapter} 校验。</p>
 *
 * <p>不支持：{@code invokedynamic}。遇到时立即抛
 * {@link UnsupportedException}，调用方必须整类回滚，绝不产出半成品 IR。</p>
 */
public final class KxTranslator {

    /** 翻译失败（能力不支持或输入畸形）。 */
    public static final class UnsupportedException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public UnsupportedException(String message) {
            super(message);
        }
    }

    private KxTranslator() {
    }

    // ------------------------------------------------------------------
    // ClassNode → KxIr
    // ------------------------------------------------------------------

    public static KxIr translate(String owner, MethodNode mn) {
        Map<LabelNode, Integer> labelMap = new IdentityHashMap<LabelNode, Integer>();
        int labelCount = 0;
        for (AbstractInsnNode node = mn.instructions.getFirst(); node != null;
             node = node.getNext()) {
            if (node instanceof LabelNode) {
                if (!labelMap.containsKey(node)) {
                    labelMap.put((LabelNode) node, labelCount++);
                }
            }
        }

        KxIr ir = new KxIr(owner, mn.name, mn.desc, mn.signature, mn.access,
                mn.exceptions, mn.maxStack, mn.maxLocals, labelCount);
        ir.setVisibleAnnotations(mn.visibleAnnotations);
        ir.setInvisibleAnnotations(mn.invisibleAnnotations);
        ir.setVisibleTypeAnnotations(mn.visibleTypeAnnotations);
        ir.setInvisibleTypeAnnotations(mn.invisibleTypeAnnotations);
        ir.setVisibleParameterAnnotations(mn.visibleParameterAnnotations);
        ir.setInvisibleParameterAnnotations(mn.invisibleParameterAnnotations);
        ir.setAnnotationDefault(mn.annotationDefault);
        ir.setParameters(mn.parameters);
        ir.setAttrs(mn.attrs);

        for (AbstractInsnNode node = mn.instructions.getFirst(); node != null;
             node = node.getNext()) {
            ir.getOps().add(translateNode(node, labelMap, owner, mn));
        }

        if (mn.tryCatchBlocks != null) {
            for (TryCatchBlockNode tcb : mn.tryCatchBlocks) {
                ir.getTryCatchBlocks().add(new KxIr.TryCatch(tcb.type,
                        requireLabel(labelMap, tcb.start, "异常表 start"),
                        requireLabel(labelMap, tcb.end, "异常表 end"),
                        requireLabel(labelMap, tcb.handler, "异常表 handler")));
            }
        }
        if (mn.localVariables != null) {
            for (org.objectweb.asm.tree.LocalVariableNode lv : mn.localVariables) {
                ir.getLocalVariables().add(new KxIr.LocalVariable(lv.name, lv.desc,
                        lv.signature,
                        requireLabel(labelMap, lv.start, "局部变量 start"),
                        requireLabel(labelMap, lv.end, "局部变量 end"),
                        lv.index));
            }
        }
        return ir;
    }

    /** 对整类做翻译，任一方法不支持即整类失败（抛出异常由上层回滚）。 */
    public static Map<MethodNode, KxIr> translateClass(ClassNode cn) {
        Map<MethodNode, KxIr> out = new IdentityHashMap<MethodNode, KxIr>();
        for (MethodNode mn : cn.methods) {
            out.put(mn, translate(cn.name, mn));
        }
        return out;
    }

    private static KxOp translateNode(AbstractInsnNode node,
                                      Map<LabelNode, Integer> labelMap,
                                      String owner, MethodNode mn) {
        int opcode = node.getOpcode();
        if (node instanceof LabelNode) {
            return KxOp.label(labelMap.get(node));
        }
        if (node instanceof LineNumberNode) {
            return KxOp.line(((LineNumberNode) node).line);
        }
        if (node instanceof FrameNode) {
            FrameNode fn = (FrameNode) node;
            return KxOp.frame(fn.type,
                    normalizeFrame(fn.local, labelMap),
                    normalizeFrame(fn.stack, labelMap));
        }
        if (node instanceof InsnNode) {
            return KxOp.insn(opcode);
        }
        if (node instanceof IntInsnNode) {
            return KxOp.intInsn(opcode, ((IntInsnNode) node).operand);
        }
        if (node instanceof VarInsnNode) {
            return KxOp.varInsn(opcode, ((VarInsnNode) node).var);
        }
        if (node instanceof TypeInsnNode) {
            return KxOp.typeInsn(opcode, ((TypeInsnNode) node).desc);
        }
        if (node instanceof FieldInsnNode) {
            FieldInsnNode f = (FieldInsnNode) node;
            return KxOp.fieldInsn(opcode, f.owner, f.name, f.desc);
        }
        if (node instanceof MethodInsnNode) {
            MethodInsnNode m = (MethodInsnNode) node;
            return KxOp.methodInsn(opcode, m.owner, m.name, m.desc, m.itf);
        }
        if (node instanceof InvokeDynamicInsnNode) {
            throw new UnsupportedException("invokedynamic 不在 KX 已验证子集中: "
                    + owner + "." + mn.name + mn.desc);
        }
        if (node instanceof JumpInsnNode) {
            return KxOp.jumpInsn(opcode,
                    requireLabel(labelMap, ((JumpInsnNode) node).label, "跳转目标"));
        }
        if (node instanceof LdcInsnNode) {
            return KxOp.ldc(((LdcInsnNode) node).cst);
        }
        if (node instanceof IincInsnNode) {
            IincInsnNode i = (IincInsnNode) node;
            return KxOp.iinc(i.var, i.incr);
        }
        if (node instanceof MultiANewArrayInsnNode) {
            MultiANewArrayInsnNode m = (MultiANewArrayInsnNode) node;
            return KxOp.multiANewArray(m.desc, m.dims);
        }
        if (node instanceof TableSwitchInsnNode) {
            TableSwitchInsnNode t = (TableSwitchInsnNode) node;
            int size = t.labels.size();
            int[] labels = new int[size];
            for (int i = 0; i < size; i++) {
                labels[i] = requireLabel(labelMap, t.labels.get(i), "tableswitch 分支");
            }
            return KxOp.tableSwitch(t.min, t.max,
                    requireLabel(labelMap, t.dflt, "tableswitch default"), labels);
        }
        if (node instanceof LookupSwitchInsnNode) {
            LookupSwitchInsnNode l = (LookupSwitchInsnNode) node;
            int size = l.labels.size();
            int[] labels = new int[size];
            int[] keys = new int[size];
            for (int i = 0; i < size; i++) {
                labels[i] = requireLabel(labelMap, l.labels.get(i), "lookupswitch 分支");
                keys[i] = l.keys.get(i);
            }
            return KxOp.lookupSwitch(keys,
                    requireLabel(labelMap, l.dflt, "lookupswitch default"), labels);
        }
        throw new UnsupportedException("不支持的指令节点: " + node.getClass().getName()
                + " opcode=" + opcode + " in " + owner + "." + mn.name + mn.desc);
    }

    private static Object[] normalizeFrame(List<Object> entries,
                                           Map<LabelNode, Integer> labelMap) {
        if (entries == null) {
            return new Object[0];
        }
        Object[] out = new Object[entries.size()];
        for (int i = 0; i < entries.size(); i++) {
            Object e = entries.get(i);
            if (e instanceof LabelNode) {
                Integer idx = labelMap.get(e);
                if (idx == null) {
                    throw new UnsupportedException("帧中的未初始化标签不在指令流内");
                }
                out[i] = new KxOp.LabelRef(idx);
            } else {
                out[i] = e;
            }
        }
        return out;
    }

    private static int requireLabel(Map<LabelNode, Integer> labelMap, LabelNode label,
                                    String what) {
        Integer idx = label == null ? null : labelMap.get(label);
        if (idx == null) {
            throw new UnsupportedException(what + " 引用了不在指令流中的标签");
        }
        return idx;
    }

    // ------------------------------------------------------------------
    // KxIr → MethodNode
    // ------------------------------------------------------------------

    public static MethodNode toMethodNode(KxIr ir) {
        String[] exceptions = ir.getExceptions().toArray(new String[0]);
        MethodNode mn = new MethodNode(ir.getAccess(), ir.getName(), ir.getDesc(),
                ir.getSignature(), exceptions);
        mn.maxStack = ir.getMaxStack();
        mn.maxLocals = ir.getMaxLocals();
        mn.visibleAnnotations = ir.getVisibleAnnotations();
        mn.invisibleAnnotations = ir.getInvisibleAnnotations();
        mn.visibleTypeAnnotations = ir.getVisibleTypeAnnotations();
        mn.invisibleTypeAnnotations = ir.getInvisibleTypeAnnotations();
        mn.visibleParameterAnnotations = ir.getVisibleParameterAnnotations();
        mn.invisibleParameterAnnotations = ir.getInvisibleParameterAnnotations();
        mn.annotationDefault = ir.getAnnotationDefault();
        mn.parameters = ir.getParameters();
        mn.attrs = ir.getAttrs();

        LabelNode[] labels = new LabelNode[ir.getLabelCount()];
        InsnList list = mn.instructions;
        LabelNode lastLabel = null;

        for (KxOp op : ir.getOps()) {
            switch (op.getKind()) {
                case LABEL: {
                    LabelNode label = labelAt(labels, op.getLabelIndex());
                    list.add(label);
                    lastLabel = label;
                    break;
                }
                case LINE: {
                    if (lastLabel != null) {
                        list.add(new LineNumberNode(op.getIntOperand(), lastLabel));
                    }
                    break;
                }
                case FRAME: {
                    Object[] local = denormalizeFrame(op.getFrameLocal(), labels);
                    Object[] stack = denormalizeFrame(op.getFrameStack(), labels);
                    list.add(new FrameNode(op.getFrameType(), local.length, local,
                            stack.length, stack));
                    break;
                }
                case INSN:
                    list.add(new InsnNode(op.getOpcode()));
                    break;
                case INT_INSN:
                    list.add(new IntInsnNode(op.getOpcode(), op.getIntOperand()));
                    break;
                case VAR_INSN:
                    list.add(new VarInsnNode(op.getOpcode(), op.getVarIndex()));
                    break;
                case TYPE_INSN:
                    list.add(new TypeInsnNode(op.getOpcode(), op.getDesc()));
                    break;
                case FIELD_INSN:
                    list.add(new FieldInsnNode(op.getOpcode(), op.getOwner(),
                            op.getName(), op.getDesc()));
                    break;
                case METHOD_INSN:
                    list.add(new MethodInsnNode(op.getOpcode(), op.getOwner(),
                            op.getName(), op.getDesc(), op.isInterfaceCall()));
                    break;
                case INVOKEDYNAMIC:
                    throw new IllegalStateException(
                            "KX IR 不应包含 invokedynamic（翻译阶段即应拒绝）");
                case JUMP_INSN:
                    list.add(new JumpInsnNode(op.getOpcode(),
                            labelAt(labels, op.getLabelIndex())));
                    break;
                case LDC:
                    list.add(new LdcInsnNode(op.getConstant()));
                    break;
                case IINC:
                    list.add(new IincInsnNode(op.getVarIndex(), op.getIncrement()));
                    break;
                case MULTIANEWARRAY:
                    list.add(new MultiANewArrayInsnNode(op.getDesc(),
                            op.getIntOperand()));
                    break;
                case SWITCH: {
                    LabelNode dflt = labelAt(labels, op.getDefaultLabel());
                    int[] idx = op.getSwitchLabels();
                    List<LabelNode> targets = new ArrayList<LabelNode>(idx.length);
                    for (int i : idx) {
                        targets.add(labelAt(labels, i));
                    }
                    if (op.getOpcode() == Opcodes.TABLESWITCH) {
                        list.add(new TableSwitchInsnNode(op.getSwitchMin(),
                                op.getSwitchMax(), dflt,
                                targets.toArray(new LabelNode[targets.size()])));
                    } else {
                        int[] keys = op.getSwitchKeys();
                        list.add(new LookupSwitchInsnNode(dflt, keys,
                                targets.toArray(new LabelNode[targets.size()])));
                    }
                    break;
                }
                default:
                    throw new IllegalStateException("未知的 KxOp: " + op);
            }
        }

        mn.tryCatchBlocks = new ArrayList<TryCatchBlockNode>();
        for (KxIr.TryCatch tc : ir.getTryCatchBlocks()) {
            mn.tryCatchBlocks.add(new TryCatchBlockNode(
                    labelAt(labels, tc.getStart()),
                    labelAt(labels, tc.getEnd()),
                    labelAt(labels, tc.getHandler()), tc.getType()));
        }
        mn.localVariables = new ArrayList<org.objectweb.asm.tree.LocalVariableNode>();
        for (KxIr.LocalVariable lv : ir.getLocalVariables()) {
            mn.localVariables.add(new org.objectweb.asm.tree.LocalVariableNode(
                    lv.getName(), lv.getDesc(), lv.getSignature(),
                    labelAt(labels, lv.getStart()), labelAt(labels, lv.getEnd()),
                    lv.getIndex()));
        }
        return mn;
    }

    private static LabelNode labelAt(LabelNode[] labels, int index) {
        if (index < 0 || index >= labels.length) {
            throw new IllegalStateException("标签下标越界: " + index
                    + " (labelCount=" + labels.length + ")");
        }
        if (labels[index] == null) {
            labels[index] = new LabelNode();
        }
        return labels[index];
    }

    private static Object[] denormalizeFrame(Object[] entries, LabelNode[] labels) {
        Object[] out = new Object[entries.length];
        for (int i = 0; i < entries.length; i++) {
            Object e = entries[i];
            if (e instanceof KxOp.LabelRef) {
                out[i] = labelAt(labels, ((KxOp.LabelRef) e).getIndex());
            } else {
                out[i] = e;
            }
        }
        return out;
    }

    // ------------------------------------------------------------------
    // 往返等价
    // ------------------------------------------------------------------

    /**
     * 往返等价：原 IR → MethodNode → 再翻译 → 与自身比较（忽略行号）。
     *
     * @param diff 非 null 时写入第一处差异描述
     */
    public static boolean roundTripEquals(KxIr ir, StringBuilder diff) {
        MethodNode mn;
        try {
            mn = toMethodNode(ir);
        } catch (RuntimeException e) {
            if (diff != null) {
                diff.append("还原失败: ").append(e);
            }
            return false;
        }
        KxIr again;
        try {
            again = translate(ir.getOwner(), mn);
        } catch (RuntimeException e) {
            if (diff != null) {
                diff.append("二次翻译失败: ").append(e);
            }
            return false;
        }
        return ir.semanticEquals(again, diff);
    }

    /** 便捷方法：判断两种类型描述是否为宽类型。 */
    public static boolean isWide(String descriptor) {
        return Type.LONG_TYPE.getDescriptor().equals(descriptor)
                || Type.DOUBLE_TYPE.getDescriptor().equals(descriptor);
    }

    /** 空方法表工具：供上层判断。 */
    public static boolean hasInstructions(ClassNode cn) {
        for (MethodNode mn : cn.methods) {
            if (mn.instructions != null && mn.instructions.size() > 0) {
                return true;
            }
        }
        return false;
    }

    /** 统计类中方法数量（含空方法）。 */
    public static int countMethods(ClassNode cn) {
        return cn.methods == null ? 0 : cn.methods.size();
    }

    /** 由字符串构造标签映射（测试/工具用）。 */
    static Map<String, Integer> emptyLabelMap() {
        return new HashMap<String, Integer>();
    }
}
