package com.kbox.isr.analysis.type;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * JVM type as described by a field / method descriptor (JVMS §4.3).
 *
 * <p>Only erased, runtime-visible types are represented here. Java generic
 * signatures are a source-level construct and are deliberately kept separate
 * (raw string) by {@link TypeIr}; they are never mixed into this model.</p>
 *
 * <p>{@link #parse(String)} never throws: a malformed descriptor becomes
 * {@link Sort#UNKNOWN} with the original text preserved, so a caller can
 * distinguish "unknown" from "absent" without exception control flow.</p>
 */
public final class IsrType {

    /** Runtime sort of a JVM type. */
    public enum Sort {
        VOID, BOOLEAN, BYTE, CHAR, SHORT, INT, LONG, FLOAT, DOUBLE,
        OBJECT, ARRAY, NULL, UNKNOWN
    }

    public static final IsrType VOID = new IsrType(Sort.VOID, "V", null, 0, null);
    public static final IsrType BOOLEAN = new IsrType(Sort.BOOLEAN, "Z", null, 0, null);
    public static final IsrType BYTE = new IsrType(Sort.BYTE, "B", null, 0, null);
    public static final IsrType CHAR = new IsrType(Sort.CHAR, "C", null, 0, null);
    public static final IsrType SHORT = new IsrType(Sort.SHORT, "S", null, 0, null);
    public static final IsrType INT = new IsrType(Sort.INT, "I", null, 0, null);
    public static final IsrType LONG = new IsrType(Sort.LONG, "J", null, 0, null);
    public static final IsrType FLOAT = new IsrType(Sort.FLOAT, "F", null, 0, null);
    public static final IsrType DOUBLE = new IsrType(Sort.DOUBLE, "D", null, 0, null);
    public static final IsrType NULL = new IsrType(Sort.NULL, "null", null, 0, null);
    public static final IsrType UNKNOWN = new IsrType(Sort.UNKNOWN, "?", null, 0, null);

    private final Sort sort;
    private final String descriptor;
    private final String internalName;
    private final int dimensions;
    private final IsrType componentType;

    private IsrType(Sort sort, String descriptor, String internalName,
                    int dimensions, IsrType componentType) {
        this.sort = sort;
        this.descriptor = descriptor;
        this.internalName = internalName;
        this.dimensions = dimensions;
        this.componentType = componentType;
    }

    /** Parses a JVM field descriptor; malformed input yields UNKNOWN. */
    public static IsrType parse(String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return UNKNOWN;
        }
        char first = descriptor.charAt(0);
        switch (first) {
            case 'V':
                return descriptor.length() == 1 ? VOID : unknown(descriptor);
            case 'Z':
                return descriptor.length() == 1 ? BOOLEAN : unknown(descriptor);
            case 'B':
                return descriptor.length() == 1 ? BYTE : unknown(descriptor);
            case 'C':
                return descriptor.length() == 1 ? CHAR : unknown(descriptor);
            case 'S':
                return descriptor.length() == 1 ? SHORT : unknown(descriptor);
            case 'I':
                return descriptor.length() == 1 ? INT : unknown(descriptor);
            case 'J':
                return descriptor.length() == 1 ? LONG : unknown(descriptor);
            case 'F':
                return descriptor.length() == 1 ? FLOAT : unknown(descriptor);
            case 'D':
                return descriptor.length() == 1 ? DOUBLE : unknown(descriptor);
            case 'L':
                if (descriptor.length() < 3
                        || descriptor.charAt(descriptor.length() - 1) != ';') {
                    return unknown(descriptor);
                }
                String name = descriptor.substring(1, descriptor.length() - 1);
                return name.isEmpty() ? unknown(descriptor)
                        : new IsrType(Sort.OBJECT, descriptor, name, 0, null);
            case '[':
                if (descriptor.length() < 2) {
                    return unknown(descriptor);
                }
                // The component type is the type one dimension down, so the
                // dimension count accumulates recursively.
                IsrType component = parse(descriptor.substring(1));
                if (component.getSort() == Sort.UNKNOWN || component.getSort() == Sort.VOID) {
                    return unknown(descriptor);
                }
                return new IsrType(Sort.ARRAY, descriptor, null,
                        component.getDimensions() + 1, component);
            default:
                return unknown(descriptor);
        }
    }

    /** Object type from an internal name, e.g. {@code java/lang/String}. */
    public static IsrType object(String internalName) {
        if (internalName == null || internalName.isEmpty()
                || internalName.charAt(0) == '[' || internalName.indexOf(';') >= 0) {
            return UNKNOWN;
        }
        return new IsrType(Sort.OBJECT, "L" + internalName + ";", internalName, 0, null);
    }

    /** Array type of the given component type. */
    public static IsrType arrayOf(IsrType componentType) {
        if (componentType == null || componentType.getSort() == Sort.VOID
                || componentType.getSort() == Sort.UNKNOWN) {
            return UNKNOWN;
        }
        return parse("[" + componentType.getDescriptor());
    }

    private static IsrType unknown(String descriptor) {
        return new IsrType(Sort.UNKNOWN, descriptor, null, 0, null);
    }

    /** Parses a method descriptor into parameter and return types. */
    public static MethodDescriptor parseMethodDescriptor(String descriptor) {
        List<IsrType> parameters = new ArrayList<IsrType>();
        if (descriptor == null || descriptor.length() < 3
                || descriptor.charAt(0) != '(') {
            return new MethodDescriptor(parameters, UNKNOWN, false);
        }
        int i = 1;
        boolean valid = true;
        while (i < descriptor.length() && descriptor.charAt(i) != ')') {
            int start = i;
            while (i < descriptor.length() && descriptor.charAt(i) == '[') {
                i++;
            }
            if (i >= descriptor.length()) {
                valid = false;
                break;
            }
            char c = descriptor.charAt(i);
            if (c == 'L') {
                int end = descriptor.indexOf(';', i);
                if (end < 0) {
                    valid = false;
                    break;
                }
                i = end + 1;
            } else if (c == 'V') {
                valid = false;
                break;
            } else {
                i++;
            }
            IsrType param = parse(descriptor.substring(start, i));
            if (param.getSort() == Sort.UNKNOWN) {
                valid = false;
            }
            parameters.add(param);
        }
        if (i >= descriptor.length() || descriptor.charAt(i) != ')') {
            return new MethodDescriptor(parameters, UNKNOWN, false);
        }
        if (i + 1 >= descriptor.length()) {
            return new MethodDescriptor(parameters, UNKNOWN, false);
        }
        IsrType returnType = parse(descriptor.substring(i + 1));
        if (returnType.getSort() == Sort.UNKNOWN) {
            valid = false;
        }
        return new MethodDescriptor(parameters, returnType, valid);
    }

    public Sort getSort() {
        return sort;
    }

    /** Original descriptor, or the malformed text for UNKNOWN. */
    public String getDescriptor() {
        return descriptor;
    }

    /** Internal name for object types, otherwise {@code null}. */
    public String getInternalName() {
        return internalName;
    }

    /** Array nesting depth (0 for non-arrays). */
    public int getDimensions() {
        return dimensions;
    }

    /** Component type of an array type, otherwise {@code null}. */
    public IsrType getComponentType() {
        return componentType;
    }

    public boolean isPrimitive() {
        return sort != Sort.OBJECT && sort != Sort.ARRAY && sort != Sort.NULL
                && sort != Sort.UNKNOWN;
    }

    public boolean isReference() {
        return sort == Sort.OBJECT || sort == Sort.ARRAY || sort == Sort.NULL;
    }

    public boolean isArray() {
        return sort == Sort.ARRAY;
    }

    public boolean isObject() {
        return sort == Sort.OBJECT;
    }

    public boolean isVoid() {
        return sort == Sort.VOID;
    }

    public boolean isUnknown() {
        return sort == Sort.UNKNOWN;
    }

    /** {@code long} and {@code double} occupy two local/stack slots. */
    public boolean isWide() {
        return sort == Sort.LONG || sort == Sort.DOUBLE;
    }

    /** Number of local/stack slots this type occupies (void = 0). */
    public int getSlots() {
        if (sort == Sort.VOID) {
            return 0;
        }
        return isWide() ? 2 : 1;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof IsrType)) {
            return false;
        }
        IsrType other = (IsrType) o;
        return sort == other.sort && descriptor.equals(other.descriptor);
    }

    @Override
    public int hashCode() {
        return 31 * sort.hashCode() + descriptor.hashCode();
    }

    @Override
    public String toString() {
        return descriptor;
    }

    /** Erased parameter and return types of a method descriptor. */
    public static final class MethodDescriptor {
        private final List<IsrType> parameterTypes;
        private final IsrType returnType;
        private final boolean valid;

        MethodDescriptor(List<IsrType> parameterTypes, IsrType returnType,
                         boolean valid) {
            this.parameterTypes = Collections.unmodifiableList(parameterTypes);
            this.returnType = returnType;
            this.valid = valid;
        }

        public List<IsrType> getParameterTypes() {
            return parameterTypes;
        }

        public IsrType getReturnType() {
            return returnType;
        }

        /** False when the descriptor could not be parsed completely. */
        public boolean isValid() {
            return valid;
        }

        /** Local-variable slots occupied by the parameters. */
        public int getParameterSlots() {
            int slots = 0;
            for (int i = 0; i < parameterTypes.size(); i++) {
                slots += parameterTypes.get(i).getSlots();
            }
            return slots;
        }
    }
}
