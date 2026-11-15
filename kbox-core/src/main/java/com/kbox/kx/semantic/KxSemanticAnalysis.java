package com.kbox.kx.semantic;

import com.kbox.kx.ir.KxIr;
import com.kbox.kx.ir.KxOp;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * KX IR 的语义校验（不依赖运行期）。
 *
 * <p>检查项：</p>
 * <ul>
 *   <li>栈深度一致性（按槽位计算，含分支汇合与异常处理入口）；</li>
 *   <li>标签可达性（悬空跳转、重复标签、未被任何路径到达的标签）；</li>
 *   <li>异常表覆盖区间合法（start/end/handler 存在且 end &gt; start）；</li>
 *   <li>局部变量索引在 maxLocals 范围内（含宽类型占 2 槽）；</li>
 *   <li>maxStack/maxLocals 与指令流不矛盾。</li>
 * </ul>
 *
 * <p>限制：本校验不建立精确的类型格（不解析类层次），因此只能保证
 * “栈槽位深度一致”，不能替代 JVM 的字节码验证器。返回值仍用于生产
 * 前置门禁：出现 ERROR 即整类回滚。</p>
 */
public final class KxSemanticAnalysis {

    public enum Severity {
        ERROR,
        WARNING
    }

    /** 单条问题。 */
    public static final class Issue {
        private final Severity severity;
        private final String code;
        private final String message;
        private final int opIndex;

        Issue(Severity severity, String code, String message, int opIndex) {
            this.severity = severity;
            this.code = code;
            this.message = message;
            this.opIndex = opIndex;
        }

        public Severity getSeverity() {
            return severity;
        }

        public String getCode() {
            return code;
        }

        public String getMessage() {
            return message;
        }

        public int getOpIndex() {
            return opIndex;
        }

        @Override
        public String toString() {
            return severity + " " + code + " @" + opIndex + " " + message;
        }
    }

    /** 校验结果。 */
    public static final class Report {
        private final List<Issue> issues;

        Report(List<Issue> issues) {
            this.issues = issues;
        }

        public List<Issue> getIssues() {
            return issues;
        }

        public int errorCount() {
            int n = 0;
            for (Issue i : issues) {
                if (i.getSeverity() == Severity.ERROR) {
                    n++;
                }
            }
            return n;
        }

        public int warningCount() {
            int n = 0;
            for (Issue i : issues) {
                if (i.getSeverity() == Severity.WARNING) {
                    n++;
                }
            }
            return n;
        }

        public boolean hasErrors() {
            return errorCount() > 0;
        }

        public String summary() {
            StringBuilder sb = new StringBuilder();
            sb.append("errors=").append(errorCount())
                    .append(",warnings=").append(warningCount());
            if (!issues.isEmpty()) {
                sb.append(" | ");
                for (int i = 0; i < issues.size(); i++) {
                    if (i > 0) {
                        sb.append("; ");
                    }
                    sb.append(issues.get(i));
                }
            }
            return sb.toString();
        }
    }

    private KxSemanticAnalysis() {
    }

    // JVM 规范中的隐含局部变量下标指令（ASM 9.10 未导出这些常量，故用字面值）
    private static final int ILOAD_0 = 26;
    private static final int LLOAD_0 = 30;
    private static final int DLOAD_3 = 41;
    private static final int ALOAD_0 = 42;
    private static final int ALOAD_3 = 45;
    private static final int ISTORE_0 = 59;
    private static final int LSTORE_0 = 63;
    private static final int DSTORE_3 = 74;
    private static final int ASTORE_3 = 78;

    public static Report analyze(KxIr ir) {
        List<Issue> issues = new ArrayList<Issue>();
        if (ir == null) {
            issues.add(new Issue(Severity.ERROR, "NULL_IR", "IR 为 null", -1));
            return new Report(issues);
        }
        List<KxOp> ops = ir.getOps();

        if (ir.getMaxStack() < 0 || ir.getMaxLocals() < 0) {
            issues.add(new Issue(Severity.ERROR, "INVALID_MAX",
                    "maxStack/maxLocals 不能为负: " + ir.getMaxStack() + "/"
                            + ir.getMaxLocals(), -1));
        }
        if (ops.isEmpty()) {
            if (!ir.isAbstractOrNative()) {
                issues.add(new Issue(Severity.ERROR, "EMPTY_BODY",
                        "非 abstract/native 方法却无指令", -1));
            }
            return new Report(issues);
        }

        Map<Integer, Integer> labelPositions = new HashMap<Integer, Integer>();
        for (int i = 0; i < ops.size(); i++) {
            KxOp op = ops.get(i);
            if (op.isLabel()) {
                Integer prev = labelPositions.put(op.getLabelIndex(), i);
                if (prev != null) {
                    issues.add(new Issue(Severity.ERROR, "DUPLICATE_LABEL",
                            "标签 L" + op.getLabelIndex() + " 重复定义", i));
                }
                if (op.getLabelIndex() < 0 || op.getLabelIndex() >= ir.getLabelCount()) {
                    issues.add(new Issue(Severity.ERROR, "LABEL_OUT_OF_RANGE",
                            "标签下标越界: " + op.getLabelIndex(), i));
                }
            }
        }

        validateLabelRefs(ir, ops, labelPositions, issues);
        validateExceptionTable(ir, ops, labelPositions, issues);
        validateLocals(ir, ops, labelPositions, issues);

        int n = ops.size();
        int[] depth = new int[n];
        for (int i = 0; i < n; i++) {
            depth[i] = -1;
        }
        List<List<Integer>> successors = new ArrayList<List<Integer>>(n);
        for (int i = 0; i < n; i++) {
            successors.add(new ArrayList<Integer>());
        }

        // 普通控制流边
        for (int i = 0; i < n; i++) {
            KxOp op = ops.get(i);
            int fallthrough = (i + 1 < n) ? i + 1 : -1;
            switch (op.getKind()) {
                case JUMP_INSN: {
                    int target = posOf(labelPositions, op.getLabelIndex());
                    if (op.getOpcode() != Opcodes.GOTO && target >= 0) {
                        successors.get(i).add(target);
                    } else if (op.getOpcode() == Opcodes.GOTO && target >= 0) {
                        successors.get(i).add(target);
                    }
                    if (op.getOpcode() != Opcodes.GOTO && fallthrough >= 0) {
                        successors.get(i).add(fallthrough);
                    }
                    break;
                }
                case SWITCH: {
                    int dflt = posOf(labelPositions, op.getDefaultLabel());
                    if (dflt >= 0) {
                        successors.get(i).add(dflt);
                    }
                    int[] labels = op.getSwitchLabels();
                    if (labels != null) {
                        for (int l : labels) {
                            int p = posOf(labelPositions, l);
                            if (p >= 0 && !successors.get(i).contains(p)) {
                                successors.get(i).add(p);
                            }
                        }
                    }
                    break;
                }
                default:
                    if (!op.endsBlock() && fallthrough >= 0) {
                        successors.get(i).add(fallthrough);
                    }
                    break;
            }
        }
        // 异常表不加入普通后继：受保护区间内任一指令抛出时，handler 入口栈深
        // 恒为 1（异常对象），与正常路径的栈深无关。若把 handler 当作普通后继，
        // 会把正常路径的栈深传播到 handler，产生误报的 STACK_DEPTH_MISMATCH。
        // handler 仅用于栈深种子与可达性根（异常边不传播普通栈深）。
        Set<Integer> exceptionHandlers = new HashSet<Integer>();
        for (KxIr.TryCatch tc : ir.getTryCatchBlocks()) {
            int handler = posOf(labelPositions, tc.getHandler());
            if (handler >= 0) {
                exceptionHandlers.add(Integer.valueOf(handler));
            }
        }

        Deque<Integer> work = new ArrayDeque<Integer>();
        int entryDepth = initialDepth(ir);
        if (entryDepth > ir.getMaxStack()) {
            issues.add(new Issue(Severity.ERROR, "STACK_EXCEEDS_MAX",
                    "入口栈深 " + entryDepth + " 超过 maxStack " + ir.getMaxStack(), 0));
        }
        depth[0] = entryDepth;
        work.add(0);
        for (Integer handler : exceptionHandlers) {
            int h = handler.intValue();
            if (depth[h] < 0) {
                depth[h] = 1;
                work.add(h);
            }
        }

        boolean unknownOpReported = false;
        while (!work.isEmpty()) {
            int pos = work.poll();
            KxOp op = ops.get(pos);
            int[] effect = stackEffect(op);
            if (effect == null) {
                if (!unknownOpReported) {
                    issues.add(new Issue(Severity.WARNING, "UNKNOWN_OPCODE",
                            "未登记栈效应的指令: " + op.describe(), pos));
                    unknownOpReported = true;
                }
                effect = new int[]{0, 0};
            }
            int d = depth[pos];
            if (d - effect[0] < 0) {
                issues.add(new Issue(Severity.ERROR, "STACK_UNDERFLOW",
                        "栈下溢: 深度 " + d + " 不足以弹出 " + effect[0]
                                + " 槽 (" + op.describe() + ")", pos));
                continue;
            }
            int newDepth = d - effect[0] + effect[1];
            if (newDepth > ir.getMaxStack()) {
                issues.add(new Issue(Severity.ERROR, "STACK_EXCEEDS_MAX",
                        "栈深 " + newDepth + " 超过 maxStack " + ir.getMaxStack()
                                + " (" + op.describe() + ")", pos));
            }
            for (int succ : successors.get(pos)) {
                if (depth[succ] < 0) {
                    depth[succ] = newDepth;
                    work.add(succ);
                } else if (depth[succ] != newDepth) {
                    issues.add(new Issue(Severity.ERROR, "STACK_DEPTH_MISMATCH",
                            "汇合点 L/" + succ + " 栈深冲突: 已有 " + depth[succ]
                                    + "，新到 " + newDepth, pos));
                }
            }
        }

        // 可达性
        boolean[] reachable = new boolean[n];
        Deque<Integer> bfs = new ArrayDeque<Integer>();
        reachable[0] = true;
        bfs.add(0);
        for (Integer handler : exceptionHandlers) {
            int h = handler.intValue();
            if (!reachable[h]) {
                reachable[h] = true;
                bfs.add(h);
            }
        }
        while (!bfs.isEmpty()) {
            int pos = bfs.poll();
            for (int succ : successors.get(pos)) {
                if (!reachable[succ]) {
                    reachable[succ] = true;
                    bfs.add(succ);
                }
            }
        }
        for (int i = 0; i < n; i++) {
            KxOp op = ops.get(i);
            if (op.isLabel() && !reachable[i]) {
                issues.add(new Issue(Severity.WARNING, "UNREACHABLE_LABEL",
                        "标签 L" + op.getLabelIndex() + " 不可达", i));
            }
            if (op.isLabel() && depth[i] < 0) {
                // 入口栈深未知的可达标签意味着数据流没有覆盖到它
                if (reachable[i]) {
                    issues.add(new Issue(Severity.WARNING, "DEPTH_UNKNOWN",
                            "标签 L" + op.getLabelIndex() + " 可达但栈深未知", i));
                }
            }
        }

        return new Report(issues);
    }

    /** 便捷判断：无 ERROR 即视为通过。 */
    public static boolean isValid(KxIr ir) {
        return !analyze(ir).hasErrors();
    }

    // ------------------------------------------------------------------
    // 子检查
    // ------------------------------------------------------------------

    private static void validateLabelRefs(KxIr ir, List<KxOp> ops,
                                          Map<Integer, Integer> labels,
                                          List<Issue> issues) {
        for (int i = 0; i < ops.size(); i++) {
            KxOp op = ops.get(i);
            if (op.getKind() == KxOp.Kind.JUMP_INSN) {
                checkLabel(ir, labels, op.getLabelIndex(), "跳转", i, issues);
            } else if (op.getKind() == KxOp.Kind.SWITCH) {
                checkLabel(ir, labels, op.getDefaultLabel(), "switch default", i, issues);
                int[] targets = op.getSwitchLabels();
                if (targets == null || targets.length == 0) {
                    issues.add(new Issue(Severity.ERROR, "INVALID_SWITCH",
                            "switch 缺少分支标签", i));
                } else {
                    for (int t : targets) {
                        checkLabel(ir, labels, t, "switch 分支", i, issues);
                    }
                }
            } else if (op.isFrame()) {
                Object[] locals = op.getFrameLocal();
                Object[] stack = op.getFrameStack();
                for (Object e : locals) {
                    checkFrameEntry(ir, labels, e, i, issues);
                }
                for (Object e : stack) {
                    checkFrameEntry(ir, labels, e, i, issues);
                }
            }
        }
    }

    private static void checkFrameEntry(KxIr ir, Map<Integer, Integer> labels,
                                        Object entry, int pos, List<Issue> issues) {
        if (entry instanceof KxOp.LabelRef) {
            checkLabel(ir, labels, ((KxOp.LabelRef) entry).getIndex(),
                    "帧未初始化标签", pos, issues);
        }
    }

    private static void checkLabel(KxIr ir, Map<Integer, Integer> labels, int index,
                                   String what, int pos, List<Issue> issues) {
        if (index < 0 || index >= ir.getLabelCount()) {
            issues.add(new Issue(Severity.ERROR, "DANGLING_JUMP",
                    what + " 引用越界标签 L" + index + " (labelCount="
                            + ir.getLabelCount() + ")", pos));
            return;
        }
        if (!labels.containsKey(index)) {
            issues.add(new Issue(Severity.ERROR, "DANGLING_JUMP",
                    what + " 引用未定义标签 L" + index, pos));
        }
    }

    private static void validateExceptionTable(KxIr ir, List<KxOp> ops,
                                               Map<Integer, Integer> labels,
                                               List<Issue> issues) {
        for (KxIr.TryCatch tc : ir.getTryCatchBlocks()) {
            int start = posOf(labels, tc.getStart());
            int end = posOf(labels, tc.getEnd());
            int handler = posOf(labels, tc.getHandler());
            if (start < 0) {
                issues.add(new Issue(Severity.ERROR, "INVALID_TRY_RANGE",
                        "异常表 start 标签未定义 L" + tc.getStart(), -1));
            }
            if (end < 0) {
                issues.add(new Issue(Severity.ERROR, "INVALID_TRY_RANGE",
                        "异常表 end 标签未定义 L" + tc.getEnd(), -1));
            }
            if (handler < 0) {
                issues.add(new Issue(Severity.ERROR, "INVALID_TRY_RANGE",
                        "异常表 handler 标签未定义 L" + tc.getHandler(), -1));
            }
            if (start >= 0 && end >= 0 && end <= start) {
                issues.add(new Issue(Severity.ERROR, "INVALID_TRY_RANGE",
                        "异常表区间非法 [" + start + "," + end + ")", start));
            }
            if (end >= 0 && end > ops.size()) {
                issues.add(new Issue(Severity.ERROR, "INVALID_TRY_RANGE",
                        "异常表 end 超出指令流", end));
            }
        }
    }

    private static void validateLocals(KxIr ir, List<KxOp> ops,
                                       Map<Integer, Integer> labels,
                                       List<Issue> issues) {
        int maxLocals = ir.getMaxLocals();
        for (int i = 0; i < ops.size(); i++) {
            KxOp op = ops.get(i);
            if (op.getKind() == KxOp.Kind.VAR_INSN) {
                int size = varSlotSize(op.getOpcode());
                if (op.getVarIndex() < 0 || op.getVarIndex() + size > maxLocals) {
                    issues.add(new Issue(Severity.ERROR, "LOCAL_OUT_OF_RANGE",
                            "局部变量下标 " + op.getVarIndex() + " (size " + size
                                    + ") 超出 maxLocals " + maxLocals
                                    + " (" + op.describe() + ")", i));
                }
            } else if (op.getKind() == KxOp.Kind.IINC) {
                if (op.getVarIndex() < 0 || op.getVarIndex() + 1 > maxLocals) {
                    issues.add(new Issue(Severity.ERROR, "LOCAL_OUT_OF_RANGE",
                            "iinc 下标 " + op.getVarIndex() + " 超出 maxLocals "
                                    + maxLocals, i));
                }
            }
        }
        for (KxIr.LocalVariable lv : ir.getLocalVariables()) {
            int size = Type.getType(lv.getDesc()).getSize();
            if (lv.getIndex() < 0 || lv.getIndex() + size > maxLocals) {
                issues.add(new Issue(Severity.ERROR, "LOCAL_OUT_OF_RANGE",
                        "局部变量表项 " + lv.getName() + " 下标 " + lv.getIndex()
                                + " 超出 maxLocals " + maxLocals, -1));
            }
            int start = posOf(labels, lv.getStart());
            int end = posOf(labels, lv.getEnd());
            if (start < 0 || end < 0) {
                issues.add(new Issue(Severity.ERROR, "INVALID_LOCAL_RANGE",
                        "局部变量表项 " + lv.getName() + " 的标签未定义", -1));
            } else if (end <= start) {
                issues.add(new Issue(Severity.ERROR, "INVALID_LOCAL_RANGE",
                        "局部变量表项 " + lv.getName() + " 区间非法", start));
            }
        }
    }

    private static int posOf(Map<Integer, Integer> labels, int labelIndex) {
        Integer p = labels.get(labelIndex);
        return p == null ? -1 : p;
    }

    private static int initialDepth(KxIr ir) {
        // 方法入口的操作数栈恒为空；参数位于局部变量槽，不占操作数栈。
        return 0;
    }

    private static int varSlotSize(int opcode) {
        if ((opcode >= Opcodes.LLOAD && opcode <= Opcodes.DLOAD)
                || (opcode >= Opcodes.LSTORE && opcode <= Opcodes.DSTORE)
                || (opcode >= LLOAD_0 && opcode <= DLOAD_3)
                || (opcode >= LSTORE_0 && opcode <= DSTORE_3)) {
            return 2;
        }
        return 1;
    }

    // ------------------------------------------------------------------
    // 栈效应表（按槽位）
 // ------------------------------------------------------------------

    /**
     * @return {pop, push}，未知指令返回 null
     */
    public static int[] stackEffect(KxOp op) {
        switch (op.getKind()) {
            case LABEL:
            case LINE:
            case FRAME:
                return new int[]{0, 0};
            case INVOKEDYNAMIC:
                return null;
            case INT_INSN: {
                if (op.getOpcode() == Opcodes.NEWARRAY) {
                    return new int[]{1, 1};
                }
                return new int[]{0, 1};
            }
            case TYPE_INSN: {
                if (op.getOpcode() == Opcodes.NEW) {
                    return new int[]{0, 1};
                }
                if (op.getOpcode() == Opcodes.ANEWARRAY) {
                    return new int[]{1, 1};
                }
                return new int[]{1, 1};
            }
            case FIELD_INSN: {
                int size = Type.getType(op.getDesc()).getSize();
                switch (op.getOpcode()) {
                    case Opcodes.GETSTATIC:
                        return new int[]{0, size};
                    case Opcodes.PUTSTATIC:
                        return new int[]{size, 0};
                    case Opcodes.GETFIELD:
                        return new int[]{1, size};
                    case Opcodes.PUTFIELD:
                        return new int[]{1 + size, 0};
                    default:
                        return null;
                }
            }
            case METHOD_INSN: {
                int args = 0;
                for (Type t : Type.getArgumentTypes(op.getDesc())) {
                    args += t.getSize();
                }
                int receiver = (op.getOpcode() == Opcodes.INVOKESTATIC) ? 0 : 1;
                int ret = Type.getReturnType(op.getDesc()).getSize();
                return new int[]{receiver + args, ret};
            }
            case JUMP_INSN:
                return jumpEffect(op.getOpcode());
            case LDC:
                return new int[]{0, constantSize(op.getConstant())};
            case IINC:
                return new int[]{0, 0};
            case MULTIANEWARRAY:
                return new int[]{op.getIntOperand(), 1};
            case SWITCH:
                return new int[]{1, 0};
            case VAR_INSN:
                return varInsnEffect(op.getOpcode());
            case INSN:
                return insnEffect(op.getOpcode());
            default:
                return null;
        }
    }

    private static int[] jumpEffect(int opcode) {
        if (opcode >= Opcodes.IFEQ && opcode <= Opcodes.IFLE) {
            return new int[]{1, 0};
        }
        if (opcode >= Opcodes.IF_ICMPEQ && opcode <= Opcodes.IF_ACMPNE) {
            return new int[]{2, 0};
        }
        if (opcode == Opcodes.GOTO) {
            return new int[]{0, 0};
        }
        if (opcode == Opcodes.JSR) {
            return new int[]{0, 1};
        }
        if (opcode == Opcodes.RET) {
            return new int[]{0, 0};
        }
        if (opcode == Opcodes.IFNULL || opcode == Opcodes.IFNONNULL) {
            return new int[]{1, 0};
        }
        return null;
    }

    private static int[] varInsnEffect(int opcode) {
        if (opcode >= Opcodes.ILOAD && opcode <= Opcodes.ALOAD) {
            return new int[]{0, varSlotSize(opcode)};
        }
        if (opcode >= ILOAD_0 && opcode <= ALOAD_3) {
            int slot = opcode >= LLOAD_0 && opcode <= DLOAD_3 ? 2 : 1;
            return new int[]{0, slot};
        }
        if (opcode >= Opcodes.ISTORE && opcode <= Opcodes.ASTORE) {
            return new int[]{varSlotSize(opcode), 0};
        }
        if (opcode >= ISTORE_0 && opcode <= ASTORE_3) {
            int slot = opcode >= LSTORE_0 && opcode <= DSTORE_3 ? 2 : 1;
            return new int[]{slot, 0};
        }
        if (opcode == Opcodes.RET) {
            return new int[]{0, 0};
        }
        return null;
    }

    private static int[] insnEffect(int opcode) {
        switch (opcode) {
            case Opcodes.NOP:
                return new int[]{0, 0};
            case Opcodes.ACONST_NULL:
                return new int[]{0, 1};
            case Opcodes.ICONST_M1:
            case Opcodes.ICONST_0:
            case Opcodes.ICONST_1:
            case Opcodes.ICONST_2:
            case Opcodes.ICONST_3:
            case Opcodes.ICONST_4:
            case Opcodes.ICONST_5:
                return new int[]{0, 1};
            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
                return new int[]{0, 2};
            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
                return new int[]{0, 1};
            case Opcodes.IALOAD:
            case Opcodes.FALOAD:
            case Opcodes.AALOAD:
            case Opcodes.BALOAD:
            case Opcodes.CALOAD:
            case Opcodes.SALOAD:
                return new int[]{2, 1};
            case Opcodes.LALOAD:
            case Opcodes.DALOAD:
                return new int[]{2, 2};
            case Opcodes.IASTORE:
            case Opcodes.FASTORE:
            case Opcodes.AASTORE:
            case Opcodes.BASTORE:
            case Opcodes.CASTORE:
            case Opcodes.SASTORE:
                return new int[]{3, 0};
            case Opcodes.LASTORE:
            case Opcodes.DASTORE:
                return new int[]{4, 0};
            case Opcodes.POP:
                return new int[]{1, 0};
            case Opcodes.POP2:
                return new int[]{2, 0};
            case Opcodes.DUP:
                return new int[]{1, 2};
            case Opcodes.DUP_X1:
                return new int[]{2, 3};
            case Opcodes.DUP_X2:
                return new int[]{3, 4};
            case Opcodes.DUP2:
                return new int[]{2, 4};
            case Opcodes.DUP2_X1:
                return new int[]{3, 5};
            case Opcodes.DUP2_X2:
                return new int[]{4, 6};
            case Opcodes.SWAP:
                return new int[]{2, 2};
            default:
                break;
        }
        // 算术/位运算/比较
        if (opcode >= Opcodes.IADD && opcode <= Opcodes.DREM) {
            int top = ((opcode - Opcodes.IADD) % 4) >= 1 ? 2 : 1;
            int slots = top == 2 ? 4 : 2;
            return new int[]{slots, top};
        }
        if (opcode == Opcodes.INEG || opcode == Opcodes.FNEG
                || opcode == Opcodes.I2B || opcode == Opcodes.I2C
                || opcode == Opcodes.I2S || opcode == Opcodes.I2F
                || opcode == Opcodes.F2I) {
            return new int[]{1, 1};
        }
        if (opcode == Opcodes.LNEG || opcode == Opcodes.DNEG
                || opcode == Opcodes.L2D || opcode == Opcodes.D2L) {
            return new int[]{2, 2};
        }
        if (opcode == Opcodes.I2L || opcode == Opcodes.I2D
                || opcode == Opcodes.F2L || opcode == Opcodes.F2D) {
            return new int[]{1, 2};
        }
        if (opcode == Opcodes.L2I || opcode == Opcodes.L2F
                || opcode == Opcodes.D2I || opcode == Opcodes.D2F) {
            return new int[]{2, 1};
        }
        if (opcode >= Opcodes.ISHL && opcode <= Opcodes.LUSHR) {
            int shiftTop = (opcode == Opcodes.LSHL || opcode == Opcodes.LSHR
                    || opcode == Opcodes.LUSHR) ? 2 : 1;
            return new int[]{shiftTop + 1, shiftTop};
        }
        if (opcode >= Opcodes.IAND && opcode <= Opcodes.LXOR) {
            int top = (opcode == Opcodes.LAND || opcode == Opcodes.LOR
                    || opcode == Opcodes.LXOR) ? 2 : 1;
            return new int[]{top * 2, top};
        }
        if (opcode == Opcodes.LCMP || opcode == Opcodes.DCMPL
                || opcode == Opcodes.DCMPG) {
            return new int[]{4, 1};
        }
        if (opcode == Opcodes.FCMPL || opcode == Opcodes.FCMPG) {
            return new int[]{2, 1};
        }
        if (opcode == Opcodes.IRETURN || opcode == Opcodes.FRETURN
                || opcode == Opcodes.ARETURN) {
            return new int[]{1, 0};
        }
        if (opcode == Opcodes.LRETURN || opcode == Opcodes.DRETURN) {
            return new int[]{2, 0};
        }
        if (opcode == Opcodes.RETURN) {
            return new int[]{0, 0};
        }
        if (opcode == Opcodes.ARRAYLENGTH || opcode == Opcodes.CHECKCAST
                || opcode == Opcodes.INSTANCEOF) {
            return new int[]{1, 1};
        }
        if (opcode == Opcodes.ATHROW || opcode == Opcodes.MONITORENTER
                || opcode == Opcodes.MONITOREXIT) {
            return new int[]{1, 0};
        }
        return null;
    }

    private static int constantSize(Object cst) {
        if (cst instanceof Long || cst instanceof Double) {
            return 2;
        }
        if (cst instanceof org.objectweb.asm.ConstantDynamic) {
            return Type.getType(((org.objectweb.asm.ConstantDynamic) cst)
                    .getDescriptor()).getSize();
        }
        return 1;
    }
}
