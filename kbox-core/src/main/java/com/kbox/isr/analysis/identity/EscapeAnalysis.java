package com.kbox.isr.analysis.identity;

import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Conservative escape analysis over instruction-level information.
 *
 * <p>Rule: an allocation can only escape through an instruction that can
 * publish a reference — a field/array store, a return, a throw, or any method
 * invocation (including {@code <init>}). If the method contains no such
 * instruction, no reference can leave it and every allocation is
 * {@link EscapeState#NO_ESCAPE}. Otherwise every allocation is
 * {@link EscapeState#UNKNOWN}; no further precision is claimed because P2 has
 * no points-to information and no stack-value tracking.</p>
 *
 * <p>The constructor invocation is intentionally counted as a publishing sink:
 * a constructor may leak {@code this}, so assuming otherwise would make the
 * result unsound.</p>
 */
public final class EscapeAnalysis {

    /** Per-method result: one escape state per allocation BCI. */
    public static final class Result {
        private final boolean publishingSinkPresent;
        private final Map<Integer, EscapeState> states;

        Result(boolean publishingSinkPresent, Map<Integer, EscapeState> states) {
            this.publishingSinkPresent = publishingSinkPresent;
            this.states = Collections.unmodifiableMap(new HashMap<Integer, EscapeState>(states));
        }

        public boolean hasPublishingSink() {
            return publishingSinkPresent;
        }

        /** State of the allocation at {@code bci}; UNKNOWN when not recorded. */
        public EscapeState getState(int bci) {
            EscapeState state = states.get(Integer.valueOf(bci));
            return state == null ? EscapeState.UNKNOWN : state;
        }

        public int getSiteCount() {
            return states.size();
        }

        public int getProvenNonEscapingCount() {
            int n = 0;
            for (EscapeState state : states.values()) {
                if (state == EscapeState.NO_ESCAPE) {
                    n++;
                }
            }
            return n;
        }
    }

    private EscapeAnalysis() {
    }

    public static Result analyze(IsrMethod method, int[] allocationBcis) {
        boolean sink = hasPublishingSink(method);
        Map<Integer, EscapeState> states = new HashMap<Integer, EscapeState>();
        for (int i = 0; i < allocationBcis.length; i++) {
            states.put(Integer.valueOf(allocationBcis[i]),
                    sink ? EscapeState.UNKNOWN : EscapeState.NO_ESCAPE);
        }
        return new Result(sink, states);
    }

    /** True when the method contains any instruction that can publish a reference. */
    public static boolean hasPublishingSink(IsrMethod method) {
        for (int i = 0; i < method.getInstructions().size(); i++) {
            if (isPublishing(method.getInstructions().get(i).getOpcode())) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPublishing(int opcode) {
        switch (opcode) {
            case Opcodes.PUTFIELD:
            case Opcodes.PUTSTATIC:
            case Opcodes.AASTORE:
            case Opcodes.ARETURN:
            case Opcodes.ATHROW:
            case Opcodes.INVOKEVIRTUAL:
            case Opcodes.INVOKESPECIAL:
            case Opcodes.INVOKESTATIC:
            case Opcodes.INVOKEINTERFACE:
            case Opcodes.INVOKEDYNAMIC:
                return true;
            default:
                return false;
        }
    }
}
