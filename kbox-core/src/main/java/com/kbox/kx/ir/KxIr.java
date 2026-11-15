package com.kbox.kx.ir;

import org.objectweb.asm.Attribute;
import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ParameterNode;
import org.objectweb.asm.tree.TypeAnnotationNode;

import java.util.ArrayList;
import java.util.List;

/**
 * 方法粒度的 KX 中间表示：栈式指令序列 + 标签表 + 异常表 + 局部变量表 +
 * maxStack/maxLocals + 方法元数据。
 *
 * <p>IR 本身只做“规范化搬运”，不做语义改写；语义转换由
 * {@code com.kbox.kx.semantic.KxSemanticTransformer} 在 IR 上进行。</p>
 */
public final class KxIr {

    /** 异常表项（标签用整数下标引用）。 */
    public static final class TryCatch {
        private final String type;
        private final int start;
        private final int end;
        private final int handler;

        public TryCatch(String type, int start, int end, int handler) {
            this.type = type;
            this.start = start;
            this.end = end;
            this.handler = handler;
        }

        public String getType() {
            return type;
        }

        public int getStart() {
            return start;
        }

        public int getEnd() {
            return end;
        }

        public int getHandler() {
            return handler;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof TryCatch)) {
                return false;
            }
            TryCatch t = (TryCatch) o;
            return eq(type, t.type) && start == t.start && end == t.end
                    && handler == t.handler;
        }

        @Override
        public int hashCode() {
            int h = type == null ? 0 : type.hashCode();
            h = h * 31 + start;
            h = h * 31 + end;
            h = h * 31 + handler;
            return h;
        }

        @Override
        public String toString() {
            return "[" + start + "," + end + ") -> L" + handler
                    + (type == null ? " any" : " " + type);
        }
    }

    /** 局部变量表项。 */
    public static final class LocalVariable {
        private final String name;
        private final String desc;
        private final String signature;
        private final int start;
        private final int end;
        private final int index;

        public LocalVariable(String name, String desc, String signature,
                             int start, int end, int index) {
            this.name = name;
            this.desc = desc;
            this.signature = signature;
            this.start = start;
            this.end = end;
            this.index = index;
        }

        public String getName() {
            return name;
        }

        public String getDesc() {
            return desc;
        }

        public String getSignature() {
            return signature;
        }

        public int getStart() {
            return start;
        }

        public int getEnd() {
            return end;
        }

        public int getIndex() {
            return index;
        }

        @Override
        public boolean equals(Object o) {
            if (!(o instanceof LocalVariable)) {
                return false;
            }
            LocalVariable v = (LocalVariable) o;
            return eq(name, v.name) && eq(desc, v.desc) && eq(signature, v.signature)
                    && start == v.start && end == v.end && index == v.index;
        }

        @Override
        public int hashCode() {
            int h = name == null ? 0 : name.hashCode();
            h = h * 31 + (desc == null ? 0 : desc.hashCode());
            h = h * 31 + start;
            h = h * 31 + end;
            h = h * 31 + index;
            return h;
        }
    }

    private final String owner;
    private final String name;
    private final String desc;
    private final String signature;
    private final int access;
    private final List<String> exceptions;
    private final int labelCount;
    private int maxStack;
    private int maxLocals;

    private final List<KxOp> ops = new ArrayList<KxOp>();
    private final List<TryCatch> tryCatchBlocks = new ArrayList<TryCatch>();
    private final List<LocalVariable> localVariables = new ArrayList<LocalVariable>();

    // 方法级元数据：按引用复用原 MethodNode 的注解对象，避免深拷贝带来的信息丢失。
    private List<AnnotationNode> visibleAnnotations;
    private List<AnnotationNode> invisibleAnnotations;
    private List<TypeAnnotationNode> visibleTypeAnnotations;
    private List<TypeAnnotationNode> invisibleTypeAnnotations;
    @SuppressWarnings("unchecked")
    private List<AnnotationNode>[] visibleParameterAnnotations;
    @SuppressWarnings("unchecked")
    private List<AnnotationNode>[] invisibleParameterAnnotations;
    private Object annotationDefault;
    private List<ParameterNode> parameters;
    private List<Attribute> attrs;

    public KxIr(String owner, String name, String desc, String signature, int access,
                List<String> exceptions, int maxStack, int maxLocals, int labelCount) {
        this.owner = owner;
        this.name = name;
        this.desc = desc;
        this.signature = signature;
        this.access = access;
        this.exceptions = exceptions == null
                ? new ArrayList<String>() : new ArrayList<String>(exceptions);
        this.maxStack = maxStack;
        this.maxLocals = maxLocals;
        this.labelCount = labelCount;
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

    public String getSignature() {
        return signature;
    }

    public int getAccess() {
        return access;
    }

    public List<String> getExceptions() {
        return exceptions;
    }

    public int getLabelCount() {
        return labelCount;
    }

    public int getMaxStack() {
        return maxStack;
    }

    public void setMaxStack(int maxStack) {
        this.maxStack = maxStack;
    }

    public int getMaxLocals() {
        return maxLocals;
    }

    public void setMaxLocals(int maxLocals) {
        this.maxLocals = maxLocals;
    }

    public List<KxOp> getOps() {
        return ops;
    }

    public List<TryCatch> getTryCatchBlocks() {
        return tryCatchBlocks;
    }

    public List<LocalVariable> getLocalVariables() {
        return localVariables;
    }

    public boolean isAbstractOrNative() {
        return (access & (org.objectweb.asm.Opcodes.ACC_ABSTRACT
                | org.objectweb.asm.Opcodes.ACC_NATIVE)) != 0;
    }

    public List<AnnotationNode> getVisibleAnnotations() {
        return visibleAnnotations;
    }

    public void setVisibleAnnotations(List<AnnotationNode> v) {
        this.visibleAnnotations = v;
    }

    public List<AnnotationNode> getInvisibleAnnotations() {
        return invisibleAnnotations;
    }

    public void setInvisibleAnnotations(List<AnnotationNode> v) {
        this.invisibleAnnotations = v;
    }

    public List<TypeAnnotationNode> getVisibleTypeAnnotations() {
        return visibleTypeAnnotations;
    }

    public void setVisibleTypeAnnotations(List<TypeAnnotationNode> v) {
        this.visibleTypeAnnotations = v;
    }

    public List<TypeAnnotationNode> getInvisibleTypeAnnotations() {
        return invisibleTypeAnnotations;
    }

    public void setInvisibleTypeAnnotations(List<TypeAnnotationNode> v) {
        this.invisibleTypeAnnotations = v;
    }

    public List<AnnotationNode>[] getVisibleParameterAnnotations() {
        return visibleParameterAnnotations;
    }

    public void setVisibleParameterAnnotations(List<AnnotationNode>[] v) {
        this.visibleParameterAnnotations = v;
    }

    public List<AnnotationNode>[] getInvisibleParameterAnnotations() {
        return invisibleParameterAnnotations;
    }

    public void setInvisibleParameterAnnotations(List<AnnotationNode>[] v) {
        this.invisibleParameterAnnotations = v;
    }

    public Object getAnnotationDefault() {
        return annotationDefault;
    }

    public void setAnnotationDefault(Object v) {
        this.annotationDefault = v;
    }

    public List<ParameterNode> getParameters() {
        return parameters;
    }

    public void setParameters(List<ParameterNode> v) {
        this.parameters = v;
    }

    public List<Attribute> getAttrs() {
        return attrs;
    }

    public void setAttrs(List<Attribute> v) {
        this.attrs = v;
    }

    /** 不含行号的指令条数（语义比较口径）。 */
    public int semanticOpCount() {
        int n = 0;
        for (KxOp op : ops) {
            if (!op.isLine()) {
                n++;
            }
        }
        return n;
    }

    /**
     * 语义等价比较：忽略 LINE 节点，其余按顺序逐条比较，
     * 并比较异常表、局部变量表、maxStack/maxLocals 与方法签名。
     */
    public boolean semanticEquals(KxIr other, StringBuilder diff) {
        if (other == null) {
            if (diff != null) {
                diff.append("对方为 null");
            }
            return false;
        }
        if (!eq(owner, other.owner) || !eq(name, other.name)
                || !eq(desc, other.desc) || !eq(signature, other.signature)
                || access != other.access) {
            if (diff != null) {
                diff.append("方法签名/访问标志不一致: ")
                        .append(owner).append('.').append(name).append(desc)
                        .append(" vs ").append(other.owner).append('.')
                        .append(other.name).append(other.desc);
            }
            return false;
        }
        if (maxStack != other.maxStack || maxLocals != other.maxLocals) {
            if (diff != null) {
                diff.append("maxStack/maxLocals 不一致: ")
                        .append(maxStack).append('/').append(maxLocals).append(" vs ")
                        .append(other.maxStack).append('/').append(other.maxLocals);
            }
            return false;
        }
        if (!exceptions.equals(other.exceptions)) {
            if (diff != null) {
                diff.append("throws 列表不一致");
            }
            return false;
        }
        List<KxOp> a = filterLines(ops);
        List<KxOp> b = filterLines(other.ops);
        if (a.size() != b.size()) {
            if (diff != null) {
                diff.append("语义指令数不一致: ").append(a.size())
                        .append(" vs ").append(b.size());
            }
            return false;
        }
        for (int i = 0; i < a.size(); i++) {
            if (!a.get(i).equals(b.get(i))) {
                if (diff != null) {
                    diff.append("第 ").append(i).append(" 条指令不一致: ")
                            .append(a.get(i).describe()).append(" vs ")
                            .append(b.get(i).describe());
                }
                return false;
            }
        }
        if (!tryCatchBlocks.equals(other.tryCatchBlocks)) {
            if (diff != null) {
                diff.append("异常表不一致: ").append(tryCatchBlocks)
                        .append(" vs ").append(other.tryCatchBlocks);
            }
            return false;
        }
        if (!localVariables.equals(other.localVariables)) {
            if (diff != null) {
                diff.append("局部变量表不一致");
            }
            return false;
        }
        return true;
    }

    private static List<KxOp> filterLines(List<KxOp> src) {
        List<KxOp> out = new ArrayList<KxOp>(src.size());
        for (KxOp op : src) {
            if (!op.isLine()) {
                out.add(op);
            }
        }
        return out;
    }

    private static boolean eq(Object a, Object b) {
        return a == null ? b == null : a.equals(b);
    }

    @Override
    public String toString() {
        return owner + "." + name + desc + " ops=" + ops.size()
                + " labels=" + labelCount + " try=" + tryCatchBlocks.size()
                + " maxStack=" + maxStack + " maxLocals=" + maxLocals;
    }
}
