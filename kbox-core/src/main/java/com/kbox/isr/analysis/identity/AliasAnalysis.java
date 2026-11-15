package com.kbox.isr.analysis.identity;

import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

/**
 * Reference-provenance and alias questions at instruction granularity.
 *
 * <p>P2 has no points-to analysis, so this class only answers what the
 * instruction itself proves: whether a reference was produced by a fresh
 * allocation, by a parameter slot, by a field/array read, or is the null
 * constant. Anything else stays {@link Origin#UNKNOWN} and leads to
 * {@link Result#UNKNOWN} rather than a guess.</p>
 *
 * <p>Freshness facts are the only strong ones: two distinct {@code new} sites
 * can never produce the same object, and a fresh object is never the null or a
 * string/class constant. Local slots may be overwritten, so an {@code aload}
 * of a parameter slot is not assumed to still hold the original argument.</p>
 */
public final class AliasAnalysis {

    /** Result of an alias question. */
    public enum Result {
        /** The two references are definitely the same object. */
        MUST_ALIAS,
        /** They can be the same object. */
        MAY_ALIAS,
        /** They can never be the same object. */
        MUST_NOT_ALIAS,
        /** Nothing can be proven. */
        UNKNOWN
    }

    /** How a reference value was produced. */
    public enum Origin {
        ALLOCATION, PARAMETER, STATIC_FIELD, INSTANCE_FIELD, ARRAY_ELEMENT,
        CONSTANT, NULL, UNKNOWN
    }

    /** Abstract reference: origin plus the identifying detail. */
    public static final class AbstractReference {
        private final Origin origin;
        private final String detail;
        private final int allocationBci;

        AbstractReference(Origin origin, String detail, int allocationBci) {
            this.origin = origin;
            this.detail = detail;
            this.allocationBci = allocationBci;
        }

        public Origin getOrigin() {
            return origin;
        }

        public String getDetail() {
            return detail;
        }

        /** Allocation BCI for {@link Origin#ALLOCATION}, otherwise -1. */
        public int getAllocationBci() {
            return allocationBci;
        }

        @Override
        public String toString() {
            return origin + (detail == null ? "" : "(" + detail + ")")
                    + (allocationBci >= 0 ? "@" + allocationBci : "");
        }
    }

    private AliasAnalysis() {
    }

    /** Best-effort provenance of the reference produced by {@code ins}. */
    public static AbstractReference referenceOf(IsrMethod method, IsrInstruction ins) {
        int op = ins.getOpcode();
        if (op == Opcodes.NEW || op == Opcodes.NEWARRAY
                || op == Opcodes.ANEWARRAY || op == Opcodes.MULTIANEWARRAY) {
            return new AbstractReference(Origin.ALLOCATION, ins.getDesc(), ins.getBci());
        }
        if (op == Opcodes.ACONST_NULL) {
            return new AbstractReference(Origin.NULL, null, -1);
        }
        if (op == Opcodes.ALOAD) {
            return parameterReference(method, ins);
        }
        if (op == Opcodes.GETSTATIC) {
            return IsrType.parse(ins.getDesc()).isReference()
                    ? new AbstractReference(Origin.STATIC_FIELD,
                    ins.getOwner() + "." + ins.getName(), -1)
                    : new AbstractReference(Origin.UNKNOWN, null, -1);
        }
        if (op == Opcodes.GETFIELD) {
            return IsrType.parse(ins.getDesc()).isReference()
                    ? new AbstractReference(Origin.INSTANCE_FIELD,
                    ins.getOwner() + "." + ins.getName(), -1)
                    : new AbstractReference(Origin.UNKNOWN, null, -1);
        }
        if (op == Opcodes.AALOAD) {
            return new AbstractReference(Origin.ARRAY_ELEMENT, null, -1);
        }
        if (op == Opcodes.LDC) {
            Object constant = ins.getConstant();
            if (constant instanceof String || constant instanceof org.objectweb.asm.Type) {
                return new AbstractReference(Origin.CONSTANT,
                        String.valueOf(constant), -1);
            }
            return new AbstractReference(Origin.UNKNOWN, null, -1);
        }
        return new AbstractReference(Origin.UNKNOWN, null, -1);
    }

    private static AbstractReference parameterReference(IsrMethod method,
                                                        IsrInstruction ins) {
        boolean isStatic = (method.getAccess() & Opcodes.ACC_STATIC) != 0;
        IsrType.MethodDescriptor md = IsrType.parseMethodDescriptor(method.getDescriptor());
        int slot = isStatic ? 0 : 1;
        for (int i = 0; i < md.getParameterTypes().size(); i++) {
            if (ins.getVarIndex() == slot) {
                return new AbstractReference(Origin.PARAMETER, "arg" + i, -1);
            }
            slot += md.getParameterTypes().get(i).getSlots();
        }
        return new AbstractReference(Origin.UNKNOWN,
                "local v" + ins.getVarIndex(), -1);
    }

    /** Alias question between two abstract references. */
    public static Result mayAlias(AbstractReference a, AbstractReference b) {
        if (a == null || b == null) {
            return Result.UNKNOWN;
        }
        if (a.getOrigin() == Origin.NULL && b.getOrigin() == Origin.NULL) {
            return Result.MUST_ALIAS;
        }
        if (a.getOrigin() == Origin.NULL) {
            return nullVs(b);
        }
        if (b.getOrigin() == Origin.NULL) {
            return nullVs(a);
        }
        if (a.getOrigin() == Origin.ALLOCATION && b.getOrigin() == Origin.ALLOCATION) {
            return a.getAllocationBci() == b.getAllocationBci()
                    ? Result.MUST_ALIAS : Result.MUST_NOT_ALIAS;
        }
        if (a.getOrigin() == Origin.ALLOCATION || b.getOrigin() == Origin.ALLOCATION) {
            Origin other = a.getOrigin() == Origin.ALLOCATION ? b.getOrigin() : a.getOrigin();
            if (other == Origin.CONSTANT) {
                return Result.MUST_NOT_ALIAS;
            }
            return Result.UNKNOWN;
        }
        if (a.getOrigin() == Origin.CONSTANT && b.getOrigin() == Origin.CONSTANT) {
            return Result.MAY_ALIAS; // interned literals may be shared
        }
        if (a.getOrigin() == b.getOrigin() && a.getDetail() != null
                && a.getDetail().equals(b.getDetail())) {
            return Result.MAY_ALIAS; // same field/slot may hold the same value
        }
        return Result.UNKNOWN;
    }

    private static Result nullVs(AbstractReference other) {
        switch (other.getOrigin()) {
            case ALLOCATION:
            case CONSTANT:
                return Result.MUST_NOT_ALIAS;
            case PARAMETER:
            case STATIC_FIELD:
            case INSTANCE_FIELD:
            case ARRAY_ELEMENT:
                return Result.MAY_ALIAS; // those values may themselves be null
            default:
                return Result.UNKNOWN;
        }
    }
}
