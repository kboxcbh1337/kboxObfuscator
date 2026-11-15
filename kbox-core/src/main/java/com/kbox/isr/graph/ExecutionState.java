package com.kbox.isr.graph;

import com.kbox.isr.frontend.IsrInstruction;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Mutable execution state of one {@link GraphEvaluator} run.
 *
 * <p>The state owns the operand stack, the local variable slots, the current
 * program counter, the step budget and the terminal status. Values are typed
 * (int/long/float/double/reference/null); references are opaque tokens because
 * P5 never dereferences objects.</p>
 */
public final class ExecutionState {

    /** Lifecycle of one evaluation. */
    public enum Status {
        /** Created but not started. */
        CREATED,
        /** Instructions are being executed. */
        RUNNING,
        /** A return instruction completed normally. */
        RETURNED,
        /** An exception escaped the method. */
        THREW,
        /** The step budget ran out before a terminal state was reached. */
        BUDGET_EXHAUSTED,
        /** An opcode or operand is outside the supported subset. */
        UNSUPPORTED,
        /** The interpreter's own model was inconsistent (underflow, mistyped slot). */
        FAILED
    }

    /** Raised when the interpreter's own model is violated. */
    public static final class EvaluationError extends RuntimeException {
        private static final long serialVersionUID = 1L;

        public EvaluationError(String message) {
            super(message);
        }
    }

    /** Typed JVM value used by the evaluator. */
    public static final class Value {

        /** Value category. */
        public enum Kind {
            INT, LONG, FLOAT, DOUBLE, REF, NULL
        }

        private final Kind kind;
        private final int intValue;
        private final long longValue;
        private final float floatValue;
        private final double doubleValue;
        private final Object ref;
        private final String refType;

        private Value(Kind kind, int intValue, long longValue, float floatValue,
                      double doubleValue, Object ref, String refType) {
            this.kind = kind;
            this.intValue = intValue;
            this.longValue = longValue;
            this.floatValue = floatValue;
            this.doubleValue = doubleValue;
            this.ref = ref;
            this.refType = refType;
        }

        public static Value ofInt(int value) {
            return new Value(Kind.INT, value, 0L, 0f, 0d, null, null);
        }

        public static Value ofLong(long value) {
            return new Value(Kind.LONG, 0, value, 0f, 0d, null, null);
        }

        public static Value ofFloat(float value) {
            return new Value(Kind.FLOAT, 0, 0L, value, 0d, null, null);
        }

        public static Value ofDouble(double value) {
            return new Value(Kind.DOUBLE, 0, 0L, 0f, value, null, null);
        }

        /** Opaque reference token; {@code typeName} is optional metadata. */
        public static Value ofRef(Object token, String typeName) {
            return new Value(Kind.REF, 0, 0L, 0f, 0d, token, typeName);
        }

        /**
         * Synthetic throwable carried from an exception dispatch into a
         * handler. The type name is the internal JVM name.
         */
        public static Value ofThrowable(String typeName) {
            if (typeName == null) {
                throw new IllegalArgumentException("throwable type must not be null");
            }
            return new Value(Kind.REF, 0, 0L, 0f, 0d,
                    new ThrowableToken(typeName), typeName);
        }

        public static Value nullValue() {
            return new Value(Kind.NULL, 0, 0L, 0f, 0d, null, null);
        }

        public Kind getKind() {
            return kind;
        }

        public boolean isNull() {
            return kind == Kind.NULL;
        }

        /** True for {@link Kind#REF} and {@link Kind#NULL}. */
        public boolean isReference() {
            return kind == Kind.REF || kind == Kind.NULL;
        }

        /** True when the value occupies two operand stack slots. */
        public boolean isCategory2() {
            return kind == Kind.LONG || kind == Kind.DOUBLE;
        }

        public int getSlotCount() {
            return isCategory2() ? 2 : 1;
        }

        public int getIntValue() {
            if (kind != Kind.INT) {
                throw new EvaluationError("expected int, found " + kind);
            }
            return intValue;
        }

        public long getLongValue() {
            if (kind != Kind.LONG) {
                throw new EvaluationError("expected long, found " + kind);
            }
            return longValue;
        }

        public float getFloatValue() {
            if (kind != Kind.FLOAT) {
                throw new EvaluationError("expected float, found " + kind);
            }
            return floatValue;
        }

        public double getDoubleValue() {
            if (kind != Kind.DOUBLE) {
                throw new EvaluationError("expected double, found " + kind);
            }
            return doubleValue;
        }

        /** Opaque token of a reference value; {@code null} for the null value. */
        public Object getRefToken() {
            if (!isReference()) {
                throw new EvaluationError("expected reference, found " + kind);
            }
            return ref;
        }

        /** Internal type name of a synthetic throwable or typed reference. */
        public String getRefType() {
            return kind == Kind.REF ? refType : null;
        }

        /** Reference identity as defined by the JVM ({@code if_acmpeq}). */
        public boolean sameReference(Value other) {
            if (other == null) {
                return false;
            }
            boolean thisNull = kind == Kind.NULL;
            boolean otherNull = other.kind == Kind.NULL;
            if (thisNull || otherNull) {
                return thisNull && otherNull;
            }
            return kind == Kind.REF && other.kind == Kind.REF && ref == other.ref;
        }

        @Override
        public String toString() {
            switch (kind) {
                case INT:
                    return Integer.toString(intValue);
                case LONG:
                    return longValue + "L";
                case FLOAT:
                    return floatValue + "f";
                case DOUBLE:
                    return Double.toString(doubleValue);
                case NULL:
                    return "null";
                default:
                    return "ref(" + (refType == null ? "object" : refType) + ")";
            }
        }

        @Override
        public boolean equals(Object obj) {
            if (this == obj) {
                return true;
            }
            if (!(obj instanceof Value)) {
                return false;
            }
            Value other = (Value) obj;
            if (kind != other.kind) {
                return false;
            }
            switch (kind) {
                case INT:
                    return intValue == other.intValue;
                case LONG:
                    return longValue == other.longValue;
                case FLOAT:
                    return Float.floatToIntBits(floatValue)
                            == Float.floatToIntBits(other.floatValue);
                case DOUBLE:
                    return Double.doubleToLongBits(doubleValue)
                            == Double.doubleToLongBits(other.doubleValue);
                case NULL:
                    return true;
                default:
                    if (refType == null ? other.refType != null
                            : !refType.equals(other.refType)) {
                        return false;
                    }
                    return ref == other.ref;
            }
        }

        @Override
        public int hashCode() {
            int result = kind.hashCode();
            switch (kind) {
                case INT:
                    return result * 31 + intValue;
                case LONG:
                    return result * 31 + (int) (longValue ^ (longValue >>> 32));
                case FLOAT:
                    return result * 31 + Float.floatToIntBits(floatValue);
                case DOUBLE:
                    long bits = Double.doubleToLongBits(doubleValue);
                    return result * 31 + (int) (bits ^ (bits >>> 32));
                case NULL:
                    return result;
                default:
                    return result * 31 + (refType == null ? 0 : refType.hashCode());
            }
        }

        private static final class ThrowableToken {
            private final String typeName;

            private ThrowableToken(String typeName) {
                this.typeName = typeName;
            }

            @Override
            public String toString() {
                return "throwable:" + typeName;
            }
        }
    }

    private final Value[] locals;
    private final List<Value> stack = new ArrayList<Value>();
    private final List<String> trace = new ArrayList<String>();
    private final List<Integer> blockOrder = new ArrayList<Integer>();
    private final int maxSteps;
    private final boolean traceEnabled;

    private Status status = Status.CREATED;
    private int pc = -1;
    private int currentBlockId = -1;
    private int steps;
    private Value returnValue;
    private String exceptionType;
    private String failureReason;
    private int failureBci = -1;

    public ExecutionState(int maxLocals, int maxSteps) {
        this(maxLocals, maxSteps, true);
    }

    public ExecutionState(int maxLocals, int maxSteps, boolean traceEnabled) {
        this.locals = new Value[Math.max(0, maxLocals)];
        this.maxSteps = maxSteps;
        this.traceEnabled = traceEnabled;
    }

    // ------------------------------------------------------------------
    // Lifecycle
    // ------------------------------------------------------------------

    public void markRunning() {
        if (status == Status.CREATED) {
            status = Status.RUNNING;
        }
    }

    public Status getStatus() {
        return status;
    }

    public boolean isTerminated() {
        return status != Status.CREATED && status != Status.RUNNING;
    }

    public void markReturned(Value value) {
        status = Status.RETURNED;
        returnValue = value;
    }

    public void markThrew(String type) {
        status = Status.THREW;
        exceptionType = type;
    }

    public void markUnsupported(String reason, int bci) {
        status = Status.UNSUPPORTED;
        failureReason = reason;
        failureBci = bci;
    }

    public void markFailed(String reason, int bci) {
        status = Status.FAILED;
        failureReason = reason;
        failureBci = bci;
    }

    public void markBudgetExhausted() {
        status = Status.BUDGET_EXHAUSTED;
        failureReason = "step budget " + maxSteps + " exhausted";
    }

    // ------------------------------------------------------------------
    // Program counter / stepping
    // ------------------------------------------------------------------

    public int getPc() {
        return pc;
    }

    public int getCurrentBlockId() {
        return currentBlockId;
    }

    public int getSteps() {
        return steps;
    }

    public int getMaxSteps() {
        return maxSteps;
    }

    public void enterBlock(int blockId) {
        currentBlockId = blockId;
        blockOrder.add(Integer.valueOf(blockId));
        if (traceEnabled) {
            trace.add("B" + blockId);
        }
    }

    /**
     * Consumes one step. Returns false (and marks the budget as exhausted) when
     * the budget has already been used up.
     */
    public boolean beginInstruction(IsrInstruction instruction) {
        if (maxSteps > 0 && steps >= maxSteps) {
            markBudgetExhausted();
            return false;
        }
        steps++;
        pc = instruction.getBci();
        if (traceEnabled) {
            trace.add(instruction.getBci() + ": " + instruction.getMnemonic());
        }
        return true;
    }

    // ------------------------------------------------------------------
    // Operand stack
    // ------------------------------------------------------------------

    public void push(Value value) {
        if (value == null) {
            throw new EvaluationError("cannot push a null value");
        }
        stack.add(value);
    }

    public void pushInt(int value) {
        push(Value.ofInt(value));
    }

    public void pushLong(long value) {
        push(Value.ofLong(value));
    }

    public void pushFloat(float value) {
        push(Value.ofFloat(value));
    }

    public void pushDouble(double value) {
        push(Value.ofDouble(value));
    }

    public Value popValue() {
        if (stack.isEmpty()) {
            throw new EvaluationError("operand stack underflow");
        }
        return stack.remove(stack.size() - 1);
    }

    public Value peekValue() {
        if (stack.isEmpty()) {
            throw new EvaluationError("operand stack underflow");
        }
        return stack.get(stack.size() - 1);
    }

    public int popInt() {
        return popValue().getIntValue();
    }

    public long popLong() {
        return popValue().getLongValue();
    }

    public float popFloat() {
        return popValue().getFloatValue();
    }

    public double popDouble() {
        return popValue().getDoubleValue();
    }

    public Value popReference() {
        Value value = popValue();
        if (!value.isReference()) {
            throw new EvaluationError("expected reference, found " + value.getKind());
        }
        return value;
    }

    public int getStackSize() {
        return stack.size();
    }

    public void clearStack() {
        stack.clear();
    }

    // ------------------------------------------------------------------
    // Local variables
    // ------------------------------------------------------------------

    public Value getLocal(int index) {
        checkLocal(index);
        return locals[index];
    }

    public void setLocal(int index, Value value) {
        checkLocal(index);
        if (value == null) {
            throw new EvaluationError("cannot store a null value into local v" + index);
        }
        locals[index] = value;
    }

    public int intLocal(int index) {
        return requireLocal(index).getIntValue();
    }

    public long longLocal(int index) {
        return requireLocal(index).getLongValue();
    }

    public float floatLocal(int index) {
        return requireLocal(index).getFloatValue();
    }

    public double doubleLocal(int index) {
        return requireLocal(index).getDoubleValue();
    }

    public Value referenceLocal(int index) {
        Value value = requireLocal(index);
        if (!value.isReference()) {
            throw new EvaluationError("local v" + index + " is not a reference");
        }
        return value;
    }

    public int getLocalCount() {
        return locals.length;
    }

    private Value requireLocal(int index) {
        Value value = getLocal(index);
        if (value == null) {
            throw new EvaluationError("local v" + index + " is not initialized");
        }
        return value;
    }

    private void checkLocal(int index) {
        if (index < 0 || index >= locals.length) {
            throw new EvaluationError("local index v" + index
                    + " is outside 0.." + (locals.length - 1));
        }
    }

    // ------------------------------------------------------------------
    // Results
    // ------------------------------------------------------------------

    public Value getReturnValue() {
        return returnValue;
    }

    public String getExceptionType() {
        return exceptionType;
    }

    public String getFailureReason() {
        return failureReason;
    }

    public int getFailureBci() {
        return failureBci;
    }

    public List<String> getTrace() {
        return Collections.unmodifiableList(new ArrayList<String>(trace));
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
        return Collections.unmodifiableList(new ArrayList<Integer>(blockOrder));
    }
}
