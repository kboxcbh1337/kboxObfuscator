package com.kbox.isr.analysis.type;

import com.kbox.isr.frontend.IsrClassFile;
import com.kbox.isr.frontend.IsrField;
import com.kbox.isr.frontend.IsrInstruction;
import com.kbox.isr.frontend.IsrMethod;

import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Type IR of one class: erased runtime types plus the raw generic signatures.
 *
 * <p>Every descriptor is parsed with {@link IsrType}. Generic signatures are
 * carried verbatim and are explicitly <em>not</em> interpreted as runtime
 * types: {@link #getGenericSignature()} on a member is the source-level
 * signature, while {@link FieldType#getType()} / {@link MethodType#getReturnType()}
 * stay erased.</p>
 *
 * <p>Nullability is only recorded as local evidence per producing instruction
 * (see {@link NullabilityEvidence}); no interprocedural or flow-sensitive
 * claim is made.</p>
 */
public final class TypeIr {

    /** Type view of one field. */
    public static final class FieldType {
        private final int access;
        private final String name;
        private final String descriptor;
        private final String genericSignature;
        private final IsrType type;

        FieldType(int access, String name, String descriptor,
                  String genericSignature, IsrType type) {
            this.access = access;
            this.name = name;
            this.descriptor = descriptor;
            this.genericSignature = genericSignature;
            this.type = type;
        }

        public int getAccess() {
            return access;
        }

        public String getName() {
            return name;
        }

        public String getDescriptor() {
            return descriptor;
        }

        public IsrType getType() {
            return type;
        }

        /** Raw source-level signature, or {@code null}. */
        public String getGenericSignature() {
            return genericSignature;
        }
    }

    /** Local nullability fact of one reference-producing instruction. */
    public static final class NullabilityEvidence {
        private final int bci;
        private final Nullability nullability;
        private final String reason;

        NullabilityEvidence(int bci, Nullability nullability, String reason) {
            this.bci = bci;
            this.nullability = nullability;
            this.reason = reason;
        }

        public int getBci() {
            return bci;
        }

        public Nullability getNullability() {
            return nullability;
        }

        public String getReason() {
            return reason;
        }

        @Override
        public String toString() {
            return bci + " " + nullability + " (" + reason + ")";
        }
    }

    /** Type view of one method. */
    public static final class MethodType {
        private final int access;
        private final String name;
        private final String descriptor;
        private final String genericSignature;
        private final List<String> declaredExceptions;
        private final IsrType returnType;
        private final List<IsrType> parameterTypes;
        private final List<NullabilityEvidence> nullabilityEvidence =
                new ArrayList<NullabilityEvidence>();

        MethodType(int access, String name, String descriptor,
                   String genericSignature, List<String> declaredExceptions,
                   IsrType returnType, List<IsrType> parameterTypes) {
            this.access = access;
            this.name = name;
            this.descriptor = descriptor;
            this.genericSignature = genericSignature;
            this.declaredExceptions = Collections.unmodifiableList(
                    new ArrayList<String>(declaredExceptions));
            this.returnType = returnType;
            this.parameterTypes = Collections.unmodifiableList(
                    new ArrayList<IsrType>(parameterTypes));
        }

        public int getAccess() {
            return access;
        }

        public String getName() {
            return name;
        }

        public String getDescriptor() {
            return descriptor;
        }

        public IsrType getReturnType() {
            return returnType;
        }

        public List<IsrType> getParameterTypes() {
            return parameterTypes;
        }

        /** Raw source-level signature, or {@code null}. */
        public String getGenericSignature() {
            return genericSignature;
        }

        public List<String> getDeclaredExceptions() {
            return declaredExceptions;
        }

        public List<NullabilityEvidence> getNullabilityEvidence() {
            return Collections.unmodifiableList(nullabilityEvidence);
        }

        /** Evidence recorded at {@code bci}, or {@code null}. */
        public NullabilityEvidence findNullabilityEvidence(int bci) {
            for (int i = 0; i < nullabilityEvidence.size(); i++) {
                if (nullabilityEvidence.get(i).getBci() == bci) {
                    return nullabilityEvidence.get(i);
                }
            }
            return null;
        }
    }

    private final String className;
    private final IsrType thisType;
    private final IsrType superType;
    private final List<IsrType> interfaceTypes;
    private final String genericSignature;
    private final List<FieldType> fieldTypes;
    private final List<MethodType> methodTypes;

    private TypeIr(IsrClassFile cf) {
        this.className = cf.getName();
        this.thisType = IsrType.object(cf.getName());
        this.superType = cf.getSuperName() == null ? null : IsrType.object(cf.getSuperName());
        List<IsrType> ifaces = new ArrayList<IsrType>();
        for (int i = 0; i < cf.getInterfaces().size(); i++) {
            ifaces.add(IsrType.object(cf.getInterfaces().get(i)));
        }
        this.interfaceTypes = Collections.unmodifiableList(ifaces);
        this.genericSignature = cf.getSignature();

        List<FieldType> fields = new ArrayList<FieldType>();
        for (int i = 0; i < cf.getFields().size(); i++) {
            IsrField f = cf.getFields().get(i);
            fields.add(new FieldType(f.getAccess(), f.getName(), f.getDescriptor(),
                    f.getSignature(), IsrType.parse(f.getDescriptor())));
        }
        this.fieldTypes = Collections.unmodifiableList(fields);

        List<MethodType> methods = new ArrayList<MethodType>();
        for (int i = 0; i < cf.getMethods().size(); i++) {
            IsrMethod m = cf.getMethods().get(i);
            IsrType.MethodDescriptor md = IsrType.parseMethodDescriptor(m.getDescriptor());
            MethodType mt = new MethodType(m.getAccess(), m.getName(),
                    m.getDescriptor(), m.getSignature(), m.getDeclaredExceptions(),
                    md.getReturnType(), md.getParameterTypes());
            collectNullability(m, mt);
            methods.add(mt);
        }
        this.methodTypes = Collections.unmodifiableList(methods);
    }

    public static TypeIr build(IsrClassFile cf) {
        return new TypeIr(cf);
    }

    private static void collectNullability(IsrMethod method, MethodType mt) {
        for (int i = 0; i < method.getInstructions().size(); i++) {
            IsrInstruction ins = method.getInstructions().get(i);
            int op = ins.getOpcode();
            Nullability nullability = null;
            String reason = null;
            if (op == Opcodes.ACONST_NULL) {
                nullability = Nullability.NULL;
                reason = "aconst_null";
            } else if (op == Opcodes.NEW || op == Opcodes.NEWARRAY
                    || op == Opcodes.ANEWARRAY || op == Opcodes.MULTIANEWARRAY) {
                nullability = Nullability.NON_NULL;
                reason = "fresh allocation";
            } else if (op == Opcodes.LDC) {
                Object constant = ins.getConstant();
                if (constant instanceof String || constant instanceof org.objectweb.asm.Type) {
                    nullability = Nullability.NON_NULL;
                    reason = "constant reference";
                }
            } else if (op == Opcodes.GETFIELD || op == Opcodes.GETSTATIC) {
                if (IsrType.parse(ins.getDesc()).isReference()) {
                    nullability = Nullability.UNKNOWN;
                    reason = "field read";
                }
            } else if (op == Opcodes.ALOAD) {
                nullability = Nullability.UNKNOWN;
                reason = "local variable";
            } else if (op == Opcodes.CHECKCAST) {
                nullability = Nullability.UNKNOWN;
                reason = "checkcast";
            } else if (op == Opcodes.INVOKEVIRTUAL || op == Opcodes.INVOKESPECIAL
                    || op == Opcodes.INVOKESTATIC || op == Opcodes.INVOKEINTERFACE
                    || op == Opcodes.INVOKEDYNAMIC) {
                IsrType.MethodDescriptor md =
                        IsrType.parseMethodDescriptor(ins.getDesc());
                if (md.getReturnType().isReference()) {
                    nullability = Nullability.UNKNOWN;
                    reason = "invocation result";
                }
            }
            if (nullability != null) {
                mt.nullabilityEvidence.add(new NullabilityEvidence(
                        ins.getBci(), nullability, reason));
            }
        }
    }

    public String getClassName() {
        return className;
    }

    public IsrType getThisType() {
        return thisType;
    }

    /** Erased super type, or {@code null} for {@code java/lang/Object}. */
    public IsrType getSuperType() {
        return superType;
    }

    public List<IsrType> getInterfaceTypes() {
        return interfaceTypes;
    }

    public String getGenericSignature() {
        return genericSignature;
    }

    public List<FieldType> getFieldTypes() {
        return fieldTypes;
    }

    public List<MethodType> getMethodTypes() {
        return methodTypes;
    }

    public FieldType findField(String name) {
        for (int i = 0; i < fieldTypes.size(); i++) {
            if (fieldTypes.get(i).getName().equals(name)) {
                return fieldTypes.get(i);
            }
        }
        return null;
    }

    public MethodType findMethod(String name, String descriptor) {
        for (int i = 0; i < methodTypes.size(); i++) {
            MethodType mt = methodTypes.get(i);
            if (mt.getName().equals(name) && mt.getDescriptor().equals(descriptor)) {
                return mt;
            }
        }
        return null;
    }

    /** Number of fields/methods whose descriptor could not be parsed. */
    public int getUnknownTypeCount() {
        int n = 0;
        for (int i = 0; i < fieldTypes.size(); i++) {
            if (fieldTypes.get(i).getType().isUnknown()) {
                n++;
            }
        }
        for (int i = 0; i < methodTypes.size(); i++) {
            MethodType mt = methodTypes.get(i);
            if (mt.getReturnType().isUnknown()) {
                n++;
            }
            for (int p = 0; p < mt.getParameterTypes().size(); p++) {
                if (mt.getParameterTypes().get(p).isUnknown()) {
                    n++;
                }
            }
        }
        return n;
    }

    @Override
    public String toString() {
        return "TypeIr(" + className + ", " + fieldTypes.size() + " fields, "
                + methodTypes.size() + " methods)";
    }
}
