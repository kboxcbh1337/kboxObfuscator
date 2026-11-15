package com.kbox.isr.graph;

import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.List;

/**
 * Executes a {@link GraphLoader.Graph} with real JVM semantics for a documented
 * subset of opcodes.
 *
 * <p>Control flow is driven by the P2 CFG through the {@link Scheduler}; the SDG
 * is only recorded as evidence by {@code GraphLoader}, never evaluated.</p>
 *
 * <p>Anything outside the supported subset returns {@link
 * ExecutionState.Status#UNSUPPORTED} together with the opcode and BCI instead of
 * guessing. This is the fail-closed input the P8 JVM Bridge needs to decide
 * whether a method must stay on the JVM.</p>
 *
 * <p>Supported: constants, local load/store, iinc, operand stack operations,
 * int/long/float/double arithmetic, conversions and comparisons, all
 * conditional/goto branches, tableswitch/lookupswitch, all return opcodes,
 * athrow (with exception dispatch), and integer/long division/remainder by zero
 * as an implicit {@code ArithmeticException}. Unsupported: fields, arrays,
 * object creation, method invocation, monitors, checkcast/instanceof, JSR/RET,
 * invokedynamic and every other opcode.</p>
 */
public final class GraphEvaluator {

    /** Default step budget of one evaluation. */
    public static final int DEFAULT_MAX_STEPS = 100000;

    private static final int FLOW_CONTINUE = -1;
    private static final int FLOW_TERMINATED = -2;

    private static final Object THIS_TOKEN = new Object();

    private GraphEvaluator() {
    }

    /** Outcome of one evaluation. */
    public static final class Result {
        private final ExecutionState.Status status;
        private final ExecutionState.Value returnValue;
        private final String exceptionType;
        private final int steps;
        private final int pc;
        private final String failureReason;
        private final int failureBci;
        private final List<String> trace;
        private final List<Integer> blockOrder;
        private final GraphLoader.Status graphStatus;
        private final int sdgNodeCount;

        private Result(ExecutionState state, GraphLoader.Graph graph) {
            this.status = state.getStatus();
            this.returnValue = state.getReturnValue();
            this.exceptionType = state.getExceptionType();
            this.steps = state.getSteps();
            this.pc = state.getPc();
            this.failureReason = state.getFailureReason();
            this.failureBci = state.getFailureBci();
            this.trace = state.getTrace();
            this.blockOrder = state.getBlockOrder();
            this.graphStatus = graph == null ? null : graph.getStatus();
            this.sdgNodeCount = graph == null ? -1 : graph.getSdgNodeCount();
        }

        public ExecutionState.Status getStatus() {
            return status;
        }

        public boolean isReturned() {
            return status == ExecutionState.Status.RETURNED;
        }

        public boolean isThrew() {
            return status == ExecutionState.Status.THREW;
        }

        public boolean isUnsupported() {
            return status == ExecutionState.Status.UNSUPPORTED;
        }

        public boolean isBudgetExhausted() {
            return status == ExecutionState.Status.BUDGET_EXHAUSTED;
        }

        public boolean isFailed() {
            return status == ExecutionState.Status.FAILED;
        }

        /** Returned value, or {@code null} for void methods and non-return runs. */
        public ExecutionState.Value getReturnValue() {
            return returnValue;
        }

        /** Internal type name of the escaping exception, or {@code null}. */
        public String getExceptionType() {
            return exceptionType;
        }

        public int getSteps() {
            return steps;
        }

        /** BCI of the last executed instruction, or -1. */
        public int getPc() {
            return pc;
        }

        public String getFailureReason() {
            return failureReason;
        }

        public int getFailureBci() {
            return failureBci;
        }

        public List<String> getTrace() {
            return trace;
        }

        public String getTraceText() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < trace.size(); i++) {
                if (i > 0) {
                    sb.append('\n');
                }
                sb.append(trace.get(i));
            }
            return sb.toString();
        }

        public List<Integer> getBlockOrder() {
            return blockOrder;
        }

        public GraphLoader.Status getGraphStatus() {
            return graphStatus;
        }

        public int getSdgNodeCount() {
            return sdgNodeCount;
        }

        /** Stable one-line summary used by tests and reports. */
        public String describe() {
            StringBuilder sb = new StringBuilder(status.name());
            if (status == ExecutionState.Status.RETURNED) {
                sb.append(" value=").append(returnValue == null ? "void" : returnValue);
            } else if (status == ExecutionState.Status.THREW) {
                sb.append(" threw=").append(exceptionType);
            } else if (failureReason != null) {
                sb.append(" reason=").append(failureReason)
                        .append(" @").append(failureBci);
            }
            sb.append(" steps=").append(steps)
                    .append(" blocks=").append(blockOrder.size());
            return sb.toString();
        }
    }

    public static Result evaluate(IsrMethod method, ExecutionState.Value... args) {
        return evaluate(GraphLoader.load(method), DEFAULT_MAX_STEPS, args);
    }

    public static Result evaluate(GraphLoader.Graph graph,
                                  ExecutionState.Value... args) {
        return evaluate(graph, DEFAULT_MAX_STEPS, args);
    }

    /**
     * Executes {@code graph}.
     *
     * @param maxSteps positive step budget; {@code <= 0} means unlimited
     * @param args     arguments excluding {@code this}; must match the descriptor
     * @throws IllegalArgumentException for a null graph or mismatched arguments
     */
    public static Result evaluate(GraphLoader.Graph graph, int maxSteps,
                                  ExecutionState.Value... args) {
        if (graph == null) {
            throw new IllegalArgumentException("graph must not be null");
        }
        IsrMethod method = graph.getMethod();
        if (graph.getStatus() == GraphLoader.Status.NO_CODE) {
            return terminal(graph, "method has no code", -1);
        }
        if (!graph.isUsable()) {
            return terminal(graph, "graph is not usable: " + graph.getProblems(), -1);
        }
        GraphLoader.Block entry = graph.getEntryBlock();
        if (entry == null) {
            return terminal(graph, "graph has no entry block at BCI 0", -1);
        }

        ExecutionState state = new ExecutionState(method.getMaxLocals(), maxSteps);
        bindArguments(method, state, args);
        state.markRunning();

        Scheduler scheduler = new Scheduler(entry.getId());
        while (!state.isTerminated() && scheduler.hasNext()) {
            int blockId = scheduler.next();
            GraphLoader.Block block = graph.getBlock(blockId);
            if (block == null) {
                state.markFailed("block B" + blockId + " does not exist", state.getPc());
                break;
            }
            state.enterBlock(blockId);
            int next = executeBlock(graph, state, block);
            if (next >= 0) {
                scheduler.schedule(next);
            }
        }
        if (!state.isTerminated()) {
            state.markFailed("execution stopped without a terminal state", state.getPc());
        }
        return new Result(state, graph);
    }

    // ------------------------------------------------------------------
    // Block execution
    // ------------------------------------------------------------------

    private static int executeBlock(GraphLoader.Graph graph, ExecutionState state,
                                    GraphLoader.Block block) {
        List<IsrInstruction> instructions = block.getInstructions();
        for (int i = 0; i < instructions.size(); i++) {
            IsrInstruction instruction = instructions.get(i);
            if (!state.beginInstruction(instruction)) {
                return -1;
            }
            int flow;
            try {
                flow = execute(graph, state, instruction);
            } catch (ExecutionState.EvaluationError e) {
                state.markFailed(e.getMessage(), instruction.getBci());
                return -1;
            }
            if (flow == FLOW_TERMINATED) {
                return -1;
            }
            if (flow >= 0) {
                return blockAt(graph, state, flow);
            }
        }
        return blockAt(graph, state, block.getEndBci());
    }

    private static int blockAt(GraphLoader.Graph graph, ExecutionState state, int bci) {
        GraphLoader.Block target = graph.getBlockAtBci(bci);
        if (target == null) {
            state.markFailed("no block starts at bci " + bci, bci);
            return -1;
        }
        return target.getId();
    }

    // ------------------------------------------------------------------
    // Instruction semantics
    // ------------------------------------------------------------------

    private static int execute(GraphLoader.Graph graph, ExecutionState state,
                               IsrInstruction instruction) {
        int op = instruction.getOpcode();
        switch (op) {
            case Opcodes.NOP:
                return FLOW_CONTINUE;

            case Opcodes.ACONST_NULL:
                state.push(ExecutionState.Value.nullValue());
                return FLOW_CONTINUE;

            case Opcodes.ICONST_M1:
                state.pushInt(-1);
                return FLOW_CONTINUE;
            case Opcodes.ICONST_0:
            case Opcodes.ICONST_1:
            case Opcodes.ICONST_2:
            case Opcodes.ICONST_3:
            case Opcodes.ICONST_4:
            case Opcodes.ICONST_5:
                state.pushInt(op - Opcodes.ICONST_0);
                return FLOW_CONTINUE;

            case Opcodes.LCONST_0:
            case Opcodes.LCONST_1:
                state.pushLong(op - Opcodes.LCONST_0);
                return FLOW_CONTINUE;

            case Opcodes.FCONST_0:
            case Opcodes.FCONST_1:
            case Opcodes.FCONST_2:
                state.pushFloat(op - Opcodes.FCONST_0);
                return FLOW_CONTINUE;

            case Opcodes.DCONST_0:
            case Opcodes.DCONST_1:
                state.pushDouble(op - Opcodes.DCONST_0);
                return FLOW_CONTINUE;

            case Opcodes.BIPUSH:
            case Opcodes.SIPUSH:
                state.pushInt(instruction.getIntOperand());
                return FLOW_CONTINUE;

            case Opcodes.LDC:
                return loadConstant(state, instruction);

            case Opcodes.ILOAD:
                state.pushInt(state.intLocal(instruction.getVarIndex()));
                return FLOW_CONTINUE;
            case Opcodes.LLOAD:
                state.pushLong(state.longLocal(instruction.getVarIndex()));
                return FLOW_CONTINUE;
            case Opcodes.FLOAD:
                state.pushFloat(state.floatLocal(instruction.getVarIndex()));
                return FLOW_CONTINUE;
            case Opcodes.DLOAD:
                state.pushDouble(state.doubleLocal(instruction.getVarIndex()));
                return FLOW_CONTINUE;
            case Opcodes.ALOAD:
                state.push(state.referenceLocal(instruction.getVarIndex()));
                return FLOW_CONTINUE;

            case Opcodes.ISTORE:
                state.setLocal(instruction.getVarIndex(),
                        ExecutionState.Value.ofInt(state.popInt()));
                return FLOW_CONTINUE;
            case Opcodes.LSTORE:
                state.setLocal(instruction.getVarIndex(),
                        ExecutionState.Value.ofLong(state.popLong()));
                return FLOW_CONTINUE;
            case Opcodes.FSTORE:
                state.setLocal(instruction.getVarIndex(),
                        ExecutionState.Value.ofFloat(state.popFloat()));
                return FLOW_CONTINUE;
            case Opcodes.DSTORE:
                state.setLocal(instruction.getVarIndex(),
                        ExecutionState.Value.ofDouble(state.popDouble()));
                return FLOW_CONTINUE;
            case Opcodes.ASTORE:
                state.setLocal(instruction.getVarIndex(), state.popReference());
                return FLOW_CONTINUE;

            case Opcodes.IINC: {
                int value = state.intLocal(instruction.getVarIndex());
                state.setLocal(instruction.getVarIndex(), ExecutionState.Value.ofInt(
                        value + instruction.getIncrement()));
                return FLOW_CONTINUE;
            }

            case Opcodes.POP:
                state.popValue();
                return FLOW_CONTINUE;
            case Opcodes.POP2:
                pop2(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP:
                dup(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP_X1:
                dupX1(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP_X2:
                dupX2(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP2:
                dup2(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP2_X1:
                dup2X1(state);
                return FLOW_CONTINUE;
            case Opcodes.DUP2_X2:
                dup2X2(state);
                return FLOW_CONTINUE;
            case Opcodes.SWAP:
                swap(state);
                return FLOW_CONTINUE;

            case Opcodes.IADD: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a + b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LADD: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a + b);
                return FLOW_CONTINUE;
            }
            case Opcodes.FADD: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushFloat(a + b);
                return FLOW_CONTINUE;
            }
            case Opcodes.DADD: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushDouble(a + b);
                return FLOW_CONTINUE;
            }
            case Opcodes.ISUB: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a - b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LSUB: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a - b);
                return FLOW_CONTINUE;
            }
            case Opcodes.FSUB: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushFloat(a - b);
                return FLOW_CONTINUE;
            }
            case Opcodes.DSUB: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushDouble(a - b);
                return FLOW_CONTINUE;
            }
            case Opcodes.IMUL: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a * b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LMUL: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a * b);
                return FLOW_CONTINUE;
            }
            case Opcodes.FMUL: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushFloat(a * b);
                return FLOW_CONTINUE;
            }
            case Opcodes.DMUL: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushDouble(a * b);
                return FLOW_CONTINUE;
            }
            case Opcodes.IDIV: {
                int b = state.popInt();
                int a = state.popInt();
                if (b == 0) {
                    return throwArithmetic(graph, state, instruction);
                }
                state.pushInt(a / b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LDIV: {
                long b = state.popLong();
                long a = state.popLong();
                if (b == 0L) {
                    return throwArithmetic(graph, state, instruction);
                }
                state.pushLong(a / b);
                return FLOW_CONTINUE;
            }
            case Opcodes.FDIV: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushFloat(a / b);
                return FLOW_CONTINUE;
            }
            case Opcodes.DDIV: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushDouble(a / b);
                return FLOW_CONTINUE;
            }
            case Opcodes.IREM: {
                int b = state.popInt();
                int a = state.popInt();
                if (b == 0) {
                    return throwArithmetic(graph, state, instruction);
                }
                state.pushInt(a % b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LREM: {
                long b = state.popLong();
                long a = state.popLong();
                if (b == 0L) {
                    return throwArithmetic(graph, state, instruction);
                }
                state.pushLong(a % b);
                return FLOW_CONTINUE;
            }
            case Opcodes.FREM: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushFloat(a % b);
                return FLOW_CONTINUE;
            }
            case Opcodes.DREM: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushDouble(a % b);
                return FLOW_CONTINUE;
            }
            case Opcodes.INEG:
                state.pushInt(-state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.LNEG:
                state.pushLong(-state.popLong());
                return FLOW_CONTINUE;
            case Opcodes.FNEG:
                state.pushFloat(-state.popFloat());
                return FLOW_CONTINUE;
            case Opcodes.DNEG:
                state.pushDouble(-state.popDouble());
                return FLOW_CONTINUE;
            case Opcodes.ISHL: {
                int shift = state.popInt();
                int value = state.popInt();
                state.pushInt(value << shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.LSHL: {
                int shift = state.popInt();
                long value = state.popLong();
                state.pushLong(value << shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.ISHR: {
                int shift = state.popInt();
                int value = state.popInt();
                state.pushInt(value >> shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.LSHR: {
                int shift = state.popInt();
                long value = state.popLong();
                state.pushLong(value >> shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.IUSHR: {
                int shift = state.popInt();
                int value = state.popInt();
                state.pushInt(value >>> shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.LUSHR: {
                int shift = state.popInt();
                long value = state.popLong();
                state.pushLong(value >>> shift);
                return FLOW_CONTINUE;
            }
            case Opcodes.IAND: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a & b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LAND: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a & b);
                return FLOW_CONTINUE;
            }
            case Opcodes.IOR: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a | b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LOR: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a | b);
                return FLOW_CONTINUE;
            }
            case Opcodes.IXOR: {
                int b = state.popInt();
                int a = state.popInt();
                state.pushInt(a ^ b);
                return FLOW_CONTINUE;
            }
            case Opcodes.LXOR: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushLong(a ^ b);
                return FLOW_CONTINUE;
            }

            case Opcodes.I2L:
                state.pushLong(state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.I2F:
                state.pushFloat(state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.I2D:
                state.pushDouble(state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.L2I:
                state.pushInt((int) state.popLong());
                return FLOW_CONTINUE;
            case Opcodes.L2F:
                state.pushFloat((float) state.popLong());
                return FLOW_CONTINUE;
            case Opcodes.L2D:
                state.pushDouble((double) state.popLong());
                return FLOW_CONTINUE;
            case Opcodes.F2I:
                state.pushInt((int) state.popFloat());
                return FLOW_CONTINUE;
            case Opcodes.F2L:
                state.pushLong((long) state.popFloat());
                return FLOW_CONTINUE;
            case Opcodes.F2D:
                state.pushDouble((double) state.popFloat());
                return FLOW_CONTINUE;
            case Opcodes.D2I:
                state.pushInt((int) state.popDouble());
                return FLOW_CONTINUE;
            case Opcodes.D2L:
                state.pushLong((long) state.popDouble());
                return FLOW_CONTINUE;
            case Opcodes.D2F:
                state.pushFloat((float) state.popDouble());
                return FLOW_CONTINUE;
            case Opcodes.I2B:
                state.pushInt((byte) state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.I2C:
                state.pushInt((char) state.popInt());
                return FLOW_CONTINUE;
            case Opcodes.I2S:
                state.pushInt((short) state.popInt());
                return FLOW_CONTINUE;

            case Opcodes.LCMP: {
                long b = state.popLong();
                long a = state.popLong();
                state.pushInt(a < b ? -1 : (a > b ? 1 : 0));
                return FLOW_CONTINUE;
            }
            case Opcodes.FCMPL:
            case Opcodes.FCMPG: {
                float b = state.popFloat();
                float a = state.popFloat();
                state.pushInt(compareFloat(a, b, op == Opcodes.FCMPG));
                return FLOW_CONTINUE;
            }
            case Opcodes.DCMPL:
            case Opcodes.DCMPG: {
                double b = state.popDouble();
                double a = state.popDouble();
                state.pushInt(compareDouble(a, b, op == Opcodes.DCMPG));
                return FLOW_CONTINUE;
            }

            case Opcodes.IFEQ: {
                int value = state.popInt();
                return branch(state, instruction, value == 0);
            }
            case Opcodes.IFNE: {
                int value = state.popInt();
                return branch(state, instruction, value != 0);
            }
            case Opcodes.IFLT: {
                int value = state.popInt();
                return branch(state, instruction, value < 0);
            }
            case Opcodes.IFGE: {
                int value = state.popInt();
                return branch(state, instruction, value >= 0);
            }
            case Opcodes.IFGT: {
                int value = state.popInt();
                return branch(state, instruction, value > 0);
            }
            case Opcodes.IFLE: {
                int value = state.popInt();
                return branch(state, instruction, value <= 0);
            }
            case Opcodes.IF_ICMPEQ:
            case Opcodes.IF_ICMPNE:
            case Opcodes.IF_ICMPLT:
            case Opcodes.IF_ICMPGE:
            case Opcodes.IF_ICMPGT:
            case Opcodes.IF_ICMPLE: {
                int b = state.popInt();
                int a = state.popInt();
                return branch(state, instruction, compareBranch(a, b, op));
            }
            case Opcodes.IF_ACMPEQ:
            case Opcodes.IF_ACMPNE: {
                ExecutionState.Value b = state.popReference();
                ExecutionState.Value a = state.popReference();
                boolean equal = a.sameReference(b);
                return branch(state, instruction, equal == (op == Opcodes.IF_ACMPEQ));
            }
            case Opcodes.IFNULL: {
                ExecutionState.Value value = state.popReference();
                return branch(state, instruction, value.isNull());
            }
            case Opcodes.IFNONNULL: {
                ExecutionState.Value value = state.popReference();
                return branch(state, instruction, !value.isNull());
            }
            case Opcodes.GOTO:
                return branch(state, instruction, true);

            case Opcodes.TABLESWITCH:
            case Opcodes.LOOKUPSWITCH:
                return switchTarget(state, instruction);

            case Opcodes.IRETURN:
                state.markReturned(ExecutionState.Value.ofInt(state.popInt()));
                return FLOW_TERMINATED;
            case Opcodes.LRETURN:
                state.markReturned(ExecutionState.Value.ofLong(state.popLong()));
                return FLOW_TERMINATED;
            case Opcodes.FRETURN:
                state.markReturned(ExecutionState.Value.ofFloat(state.popFloat()));
                return FLOW_TERMINATED;
            case Opcodes.DRETURN:
                state.markReturned(ExecutionState.Value.ofDouble(state.popDouble()));
                return FLOW_TERMINATED;
            case Opcodes.ARETURN:
                state.markReturned(state.popReference());
                return FLOW_TERMINATED;
            case Opcodes.RETURN:
                state.markReturned(null);
                return FLOW_TERMINATED;

            case Opcodes.ATHROW:
                return athrow(graph, state, instruction);

            default:
                state.markUnsupported("unsupported opcode " + instruction.getMnemonic(),
                        instruction.getBci());
                return FLOW_TERMINATED;
        }
    }

    private static int loadConstant(ExecutionState state, IsrInstruction instruction) {
        Object constant = instruction.getConstant();
        if (constant instanceof Integer) {
            state.pushInt(((Integer) constant).intValue());
            return FLOW_CONTINUE;
        }
        if (constant instanceof Long) {
            state.pushLong(((Long) constant).longValue());
            return FLOW_CONTINUE;
        }
        if (constant instanceof Float) {
            state.pushFloat(((Float) constant).floatValue());
            return FLOW_CONTINUE;
        }
        if (constant instanceof Double) {
            state.pushDouble(((Double) constant).doubleValue());
            return FLOW_CONTINUE;
        }
        if (constant instanceof String) {
            state.push(ExecutionState.Value.ofRef(constant, "java/lang/String"));
            return FLOW_CONTINUE;
        }
        state.markUnsupported("unsupported constant "
                + (constant == null ? "null" : constant.getClass().getName()),
                instruction.getBci());
        return FLOW_TERMINATED;
    }

    private static int switchTarget(ExecutionState state, IsrInstruction instruction) {
        int key = state.popInt();
        int[] keys = instruction.getSwitchKeys();
        int[] targets = instruction.getSwitchTargets();
        if (keys != null && targets != null) {
            for (int i = 0; i < keys.length; i++) {
                if (keys[i] == key) {
                    if (targets[i] < 0) {
                        state.markFailed("switch case without a resolved target",
                                instruction.getBci());
                        return FLOW_TERMINATED;
                    }
                    return targets[i];
                }
            }
        }
        int defaultTarget = instruction.getJumpTarget();
        if (defaultTarget < 0) {
            state.markFailed("switch default without a resolved target",
                    instruction.getBci());
            return FLOW_TERMINATED;
        }
        return defaultTarget;
    }

    /** Returns the taken branch target, or reports an unresolved target. */
    private static int branch(ExecutionState state, IsrInstruction instruction,
                              boolean taken) {
        if (!taken) {
            return FLOW_CONTINUE;
        }
        int target = instruction.getJumpTarget();
        if (target < 0) {
            state.markFailed("branch without a resolved target",
                    instruction.getBci());
            return FLOW_TERMINATED;
        }
        return target;
    }

    private static boolean compareBranch(int a, int b, int op) {
        switch (op) {
            case Opcodes.IF_ICMPEQ:
                return a == b;
            case Opcodes.IF_ICMPNE:
                return a != b;
            case Opcodes.IF_ICMPLT:
                return a < b;
            case Opcodes.IF_ICMPGE:
                return a >= b;
            case Opcodes.IF_ICMPGT:
                return a > b;
            default:
                return a <= b;
        }
    }

    private static int compareFloat(float a, float b, boolean nanIsGreater) {
        if (Float.isNaN(a) || Float.isNaN(b)) {
            return nanIsGreater ? 1 : -1;
        }
        return a < b ? -1 : (a > b ? 1 : 0);
    }

    private static int compareDouble(double a, double b, boolean nanIsGreater) {
        if (Double.isNaN(a) || Double.isNaN(b)) {
            return nanIsGreater ? 1 : -1;
        }
        return a < b ? -1 : (a > b ? 1 : 0);
    }

    // ------------------------------------------------------------------
    // Exceptions
    // ------------------------------------------------------------------

    private static int throwArithmetic(GraphLoader.Graph graph, ExecutionState state,
                                       IsrInstruction instruction) {
        return transferToHandler(graph, state, instruction,
                "java/lang/ArithmeticException",
                ExecutionState.Value.ofThrowable("java/lang/ArithmeticException"));
    }

    private static int athrow(GraphLoader.Graph graph, ExecutionState state,
                              IsrInstruction instruction) {
        ExecutionState.Value value = state.popReference();
        String type;
        if (value.isNull()) {
            type = "java/lang/NullPointerException";
        } else if (value.getRefType() != null) {
            type = value.getRefType();
        } else {
            state.markUnsupported(
                    "athrow of a reference whose exception type is unknown",
                    instruction.getBci());
            return FLOW_TERMINATED;
        }
        ExecutionState.Value exception = value.isNull()
                ? ExecutionState.Value.ofThrowable(type) : value;
        return transferToHandler(graph, state, instruction, type, exception);
    }

    private static int transferToHandler(GraphLoader.Graph graph, ExecutionState state,
                                         IsrInstruction instruction, String type,
                                         ExecutionState.Value exception) {
        ExceptionDispatcher.Result result = ExceptionDispatcher.dispatch(
                graph.getMethod(), instruction.getBci(), type);
        if (result.isHandled()) {
            state.clearStack();
            state.push(exception);
            return result.getHandlerBci();
        }
        state.markThrew(type);
        return FLOW_TERMINATED;
    }

    // ------------------------------------------------------------------
    // Operand stack helpers
    // ------------------------------------------------------------------

    private static void pop2(ExecutionState state) {
        ExecutionState.Value first = state.popValue();
        if (first.isCategory2()) {
            return;
        }
        state.popValue();
    }

    private static void dup(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        if (v1.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup requires a category-1 value");
        }
        state.push(v1);
        state.push(v1);
    }

    private static void dupX1(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        ExecutionState.Value v2 = state.popValue();
        if (v1.isCategory2() || v2.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup_x1 requires category-1 values");
        }
        state.push(v1);
        state.push(v2);
        state.push(v1);
    }

    private static void dupX2(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        if (v1.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup_x2 requires a category-1 top value");
        }
        ExecutionState.Value v2 = state.popValue();
        if (v2.isCategory2()) {
            state.push(v1);
            state.push(v2);
            state.push(v1);
            return;
        }
        ExecutionState.Value v3 = state.popValue();
        if (v3.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup_x2 slot layout is invalid");
        }
        state.push(v1);
        state.push(v3);
        state.push(v2);
        state.push(v1);
    }

    private static void dup2(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        if (v1.isCategory2()) {
            state.push(v1);
            state.push(v1);
            return;
        }
        ExecutionState.Value v2 = state.popValue();
        if (v2.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup2 slot layout is invalid");
        }
        state.push(v2);
        state.push(v1);
        state.push(v2);
        state.push(v1);
    }

    private static void dup2X1(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        if (v1.isCategory2()) {
            ExecutionState.Value v2 = state.popValue();
            if (v2.isCategory2()) {
                throw new ExecutionState.EvaluationError("dup2_x1 slot layout is invalid");
            }
            state.push(v1);
            state.push(v2);
            state.push(v1);
            return;
        }
        ExecutionState.Value v2 = state.popValue();
        if (v2.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup2_x1 slot layout is invalid");
        }
        ExecutionState.Value v3 = state.popValue();
        if (v3.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup2_x1 slot layout is invalid");
        }
        state.push(v2);
        state.push(v1);
        state.push(v3);
        state.push(v2);
        state.push(v1);
    }

    private static void dup2X2(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        if (v1.isCategory2()) {
            ExecutionState.Value v2 = state.popValue();
            if (v2.isCategory2()) {
                state.push(v1);
                state.push(v2);
                state.push(v1);
                return;
            }
            ExecutionState.Value v3 = state.popValue();
            if (v3.isCategory2()) {
                throw new ExecutionState.EvaluationError("dup2_x2 slot layout is invalid");
            }
            state.push(v1);
            state.push(v3);
            state.push(v2);
            state.push(v1);
            return;
        }
        ExecutionState.Value v2 = state.popValue();
        if (v2.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup2_x2 slot layout is invalid");
        }
        ExecutionState.Value v3 = state.popValue();
        if (v3.isCategory2()) {
            state.push(v2);
            state.push(v1);
            state.push(v3);
            state.push(v2);
            state.push(v1);
            return;
        }
        ExecutionState.Value v4 = state.popValue();
        if (v4.isCategory2()) {
            throw new ExecutionState.EvaluationError("dup2_x2 slot layout is invalid");
        }
        state.push(v2);
        state.push(v1);
        state.push(v4);
        state.push(v3);
        state.push(v2);
        state.push(v1);
    }

    private static void swap(ExecutionState state) {
        ExecutionState.Value v1 = state.popValue();
        ExecutionState.Value v2 = state.popValue();
        if (v1.isCategory2() || v2.isCategory2()) {
            throw new ExecutionState.EvaluationError("swap requires category-1 values");
        }
        state.push(v1);
        state.push(v2);
    }

    // ------------------------------------------------------------------
    // Argument binding
    // ------------------------------------------------------------------

    private static void bindArguments(IsrMethod method, ExecutionState state,
                                      ExecutionState.Value[] args) {
        ExecutionState.Value[] values = args == null
                ? new ExecutionState.Value[0] : args;
        int slot = 0;
        if ((method.getAccess() & Opcodes.ACC_STATIC) == 0) {
            if (state.getLocalCount() < 1) {
                throw new IllegalArgumentException(
                        "instance method has no local slot for 'this'");
            }
            state.setLocal(slot++, ExecutionState.Value.ofRef(THIS_TOKEN, null));
        }
        String descriptor = method.getDescriptor();
        int argIndex = 0;
        int i = 1;
        try {
            while (i < descriptor.length() && descriptor.charAt(i) != ')') {
                char c = descriptor.charAt(i);
                if (c == '[') {
                    int j = i;
                    while (j < descriptor.length() && descriptor.charAt(j) == '[') {
                        j++;
                    }
                    if (j >= descriptor.length()) {
                        throw new IllegalArgumentException(
                                "malformed descriptor " + descriptor);
                    }
                    if (descriptor.charAt(j) == 'L') {
                        j = descriptor.indexOf(';', j);
                        if (j < 0) {
                            throw new IllegalArgumentException(
                                    "malformed descriptor " + descriptor);
                        }
                    }
                    String type = descriptor.substring(i, j + 1);
                    state.setLocal(slot++, referenceArgument(values, argIndex, type));
                    argIndex++;
                    i = j + 1;
                } else if (c == 'L') {
                    int j = descriptor.indexOf(';', i);
                    if (j < 0) {
                        throw new IllegalArgumentException(
                                "malformed descriptor " + descriptor);
                    }
                    String type = descriptor.substring(i, j + 1);
                    state.setLocal(slot++, referenceArgument(values, argIndex, type));
                    argIndex++;
                    i = j + 1;
                } else {
                    state.setLocal(slot, primitiveArgument(values, argIndex, c));
                    slot += (c == 'J' || c == 'D') ? 2 : 1;
                    argIndex++;
                    i++;
                }
            }
        } catch (ExecutionState.EvaluationError e) {
            throw new IllegalArgumentException("argument binding failed: "
                    + e.getMessage());
        }
        if (argIndex != values.length) {
            throw new IllegalArgumentException("method expects " + argIndex
                    + " arguments but got " + values.length);
        }
    }

    private static ExecutionState.Value primitiveArgument(ExecutionState.Value[] args,
                                                          int index, char type) {
        ExecutionState.Value value = argument(args, index);
        ExecutionState.Value.Kind expected;
        if (type == 'I') {
            expected = ExecutionState.Value.Kind.INT;
        } else if (type == 'J') {
            expected = ExecutionState.Value.Kind.LONG;
        } else if (type == 'F') {
            expected = ExecutionState.Value.Kind.FLOAT;
        } else if (type == 'D') {
            expected = ExecutionState.Value.Kind.DOUBLE;
        } else {
            throw new IllegalArgumentException("unsupported argument type '" + type + "'");
        }
        if (value.getKind() != expected) {
            throw new IllegalArgumentException("argument " + index + " is "
                    + value.getKind() + " but the descriptor requires " + expected);
        }
        return value;
    }

    private static ExecutionState.Value referenceArgument(ExecutionState.Value[] args,
                                                          int index, String type) {
        ExecutionState.Value value = argument(args, index);
        if (!value.isReference()) {
            throw new IllegalArgumentException("argument " + index + " is "
                    + value.getKind() + " but the descriptor requires " + type);
        }
        return value;
    }

    private static ExecutionState.Value argument(ExecutionState.Value[] args, int index) {
        if (index >= args.length) {
            throw new IllegalArgumentException("missing argument " + index);
        }
        ExecutionState.Value value = args[index];
        if (value == null) {
            throw new IllegalArgumentException("argument " + index + " is null");
        }
        return value;
    }

    // ------------------------------------------------------------------
    // Terminal results without execution
    // ------------------------------------------------------------------

    private static Result terminal(GraphLoader.Graph graph, String reason, int bci) {
        ExecutionState state = new ExecutionState(0, 1, false);
        state.markUnsupported(reason, bci);
        return new Result(state, graph);
    }
}
