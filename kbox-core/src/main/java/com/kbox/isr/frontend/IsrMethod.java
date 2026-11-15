package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Parsed method of an ISR-X class model, including its decoded instruction
 * stream with exact bytecode offsets where the independent decoder and ASM
 * agree.
 */
public final class IsrMethod {

    /** One entry of the method's exception table. */
    public static final class TryCatch {
        private final int startBci;
        private final int endBci;
        private final int handlerBci;
        private final String type;

        public TryCatch(int startBci, int endBci, int handlerBci, String type) {
            this.startBci = startBci;
            this.endBci = endBci;
            this.handlerBci = handlerBci;
            this.type = type;
        }

        public int getStartBci() {
            return startBci;
        }

        /** Exclusive end offset. */
        public int getEndBci() {
            return endBci;
        }

        public int getHandlerBci() {
            return handlerBci;
        }

        /** Internal exception type, or {@code null} for a finally handler. */
        public String getType() {
            return type;
        }

        @Override
        public String toString() {
            return "[" + startBci + "," + endBci + ") -> " + handlerBci
                    + (type == null ? " any" : " " + type);
        }
    }

    /** One LineNumberTable row. */
    public static final class LineNumber {
        private final int bci;
        private final int line;

        public LineNumber(int bci, int line) {
            this.bci = bci;
            this.line = line;
        }

        public int getBci() {
            return bci;
        }

        public int getLine() {
            return line;
        }

        @Override
        public String toString() {
            return bci + " -> line " + line;
        }
    }

    /** One LocalVariableTable / LocalVariableTypeTable row. */
    public static final class LocalVariable {
        private final String name;
        private final String descriptor;
        private final String signature;
        private final int startBci;
        private final int endBci;
        private final int index;

        public LocalVariable(String name, String descriptor, String signature,
                             int startBci, int endBci, int index) {
            this.name = name;
            this.descriptor = descriptor;
            this.signature = signature;
            this.startBci = startBci;
            this.endBci = endBci;
            this.index = index;
        }

        public String getName() {
            return name;
        }

        public String getDescriptor() {
            return descriptor;
        }

        public String getSignature() {
            return signature;
        }

        public int getStartBci() {
            return startBci;
        }

        public int getEndBci() {
            return endBci;
        }

        public int getIndex() {
            return index;
        }

        @Override
        public String toString() {
            return name + ":" + descriptor + " @" + index
                    + " [" + startBci + "," + endBci + ")";
        }
    }

    private final int access;
    private final String name;
    private final String descriptor;
    private final String signature;
    private final int maxStack;
    private final int maxLocals;
    private final List<String> declaredExceptions;
    private final List<IsrInstruction> instructions;
    private final List<TryCatch> exceptionTable;
    private final List<LineNumber> lineNumbers;
    private final List<LocalVariable> localVariables;
    private final boolean bciExact;
    private final boolean stackAvailable;
    private final int codeLength;
    private final List<IsrRawAttribute> unknownAttributes;
    private final List<IsrRawAttribute> unknownCodeAttributes;
    private final int annotationCount;

    IsrMethod(int access, String name, String descriptor, String signature,
              int maxStack, int maxLocals, List<String> declaredExceptions,
              List<IsrInstruction> instructions, List<TryCatch> exceptionTable,
              List<LineNumber> lineNumbers, List<LocalVariable> localVariables,
              boolean bciExact, boolean stackAvailable, int codeLength,
              List<IsrRawAttribute> unknownAttributes,
              List<IsrRawAttribute> unknownCodeAttributes, int annotationCount) {
        this.access = access;
        this.name = name;
        this.descriptor = descriptor;
        this.signature = signature;
        this.maxStack = maxStack;
        this.maxLocals = maxLocals;
        this.declaredExceptions = Collections.unmodifiableList(
                new ArrayList<String>(declaredExceptions));
        this.instructions = Collections.unmodifiableList(
                new ArrayList<IsrInstruction>(instructions));
        this.exceptionTable = Collections.unmodifiableList(
                new ArrayList<TryCatch>(exceptionTable));
        this.lineNumbers = Collections.unmodifiableList(
                new ArrayList<LineNumber>(lineNumbers));
        this.localVariables = Collections.unmodifiableList(
                new ArrayList<LocalVariable>(localVariables));
        this.bciExact = bciExact;
        this.stackAvailable = stackAvailable;
        this.codeLength = codeLength;
        this.unknownAttributes = Collections.unmodifiableList(
                new ArrayList<IsrRawAttribute>(unknownAttributes));
        this.unknownCodeAttributes = Collections.unmodifiableList(
                new ArrayList<IsrRawAttribute>(unknownCodeAttributes));
        this.annotationCount = annotationCount;
    }

    public int getAccess() {
        return access;
    }

    public String getName() {
        return name;
    }

    /** JVM method descriptor, e.g. {@code (ILjava/lang/String;)V}. */
    public String getDescriptor() {
        return descriptor;
    }

    public String getSignature() {
        return signature;
    }

    public int getMaxStack() {
        return maxStack;
    }

    public int getMaxLocals() {
        return maxLocals;
    }

    /** Declared checked exceptions (the {@code Exceptions} attribute). */
    public List<String> getDeclaredExceptions() {
        return declaredExceptions;
    }

    public List<IsrInstruction> getInstructions() {
        return instructions;
    }

    public List<TryCatch> getExceptionTable() {
        return exceptionTable;
    }

    public List<LineNumber> getLineNumbers() {
        return lineNumbers;
    }

    public List<LocalVariable> getLocalVariables() {
        return localVariables;
    }

    /**
     * True when every instruction carries its exact bytecode offset. This is
     * only ever set after the independent decoder and ASM produced the same
     * instruction count and the same opcode sequence.
     */
    public boolean isBciExact() {
        return bciExact;
    }

    /** True when the data-flow pass produced stack depths for this method. */
    public boolean isStackAvailable() {
        return stackAvailable;
    }

    /** Length of the Code array in bytes (0 for abstract/native methods). */
    public int getCodeLength() {
        return codeLength;
    }

    public List<IsrRawAttribute> getUnknownAttributes() {
        return unknownAttributes;
    }

    /** Unknown attributes nested inside the Code attribute. */
    public List<IsrRawAttribute> getUnknownCodeAttributes() {
        return unknownCodeAttributes;
    }

    public int getAnnotationCount() {
        return annotationCount;
    }

    public boolean hasCode() {
        return codeLength > 0 || !instructions.isEmpty();
    }

    public boolean isAbstract() {
        return (access & org.objectweb.asm.Opcodes.ACC_ABSTRACT) != 0;
    }

    public boolean isNative() {
        return (access & org.objectweb.asm.Opcodes.ACC_NATIVE) != 0;
    }

    /** True when the method contains a legacy JSR/RET subroutine. */
    public boolean hasLegacySubroutine() {
        for (IsrInstruction ins : instructions) {
            int op = ins.getOpcode();
            if (op == org.objectweb.asm.Opcodes.JSR || op == org.objectweb.asm.Opcodes.RET
                    || op == 201 /* jsr_w */) {
                return true;
            }
        }
        return false;
    }

    /** Total number of implicit-exception sites in this method. */
    public int getThrowingInstructionCount() {
        int n = 0;
        for (IsrInstruction ins : instructions) {
            if (ins.mayThrow()) {
                n++;
            }
        }
        return n;
    }

    @Override
    public String toString() {
        return name + descriptor;
    }
}
