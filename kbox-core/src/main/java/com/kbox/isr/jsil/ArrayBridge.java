package com.kbox.isr.jsil;

import com.kbox.isr.analysis.type.IsrType;
import com.kbox.isr.graph.ExecutionState;

import java.lang.reflect.Array;

/**
 * Access to real host arrays through the ISR object boundary.
 *
 * <p>The bridge never guesses: every operation validates the handle, the array
 * kind, the requested component type, the index and the value kind, and reports
 * a JVM-faithful fault instead of throwing. Primitive reads widen to the JVM
 * operand-stack form (byte/short/char/boolean are returned as {@code int});
 * primitive stores apply the JVM narrowing rules. Reference reads intern the
 * element in the registry so identity comparisons keep working across the
 * boundary.</p>
 */
public final class ArrayBridge {

    /** Resolves non-primitive component descriptors to host classes. */
    public interface ComponentResolver {
        Class<?> resolve(String descriptor);
    }

    private final ReferenceRegistry registry;
    private final ComponentResolver resolver;

    public ArrayBridge(ReferenceRegistry registry) {
        this(registry, null);
    }

    public ArrayBridge(ReferenceRegistry registry, ComponentResolver resolver) {
        if (registry == null) {
            throw new IllegalArgumentException("registry must not be null");
        }
        this.registry = registry;
        this.resolver = resolver;
    }

    // ------------------------------------------------------------------
    // Allocation
    // ------------------------------------------------------------------

    public InteropResult allocate(IsrType arrayType, int length) {
        return allocate(arrayType, length, -1);
    }

    public InteropResult allocate(IsrType arrayType, int length, int allocationBci) {
        if (arrayType == null || !arrayType.isArray()) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "not an array type: " + arrayType);
        }
        if (length < 0) {
            return InteropResult.fault(InteropResult.FaultKind.NEGATIVE_SIZE,
                    "java/lang/NegativeArraySizeException",
                    "negative array length " + length);
        }
        IsrType component = arrayType.getComponentType();
        Class<?> componentClass = resolveComponent(component);
        if (componentClass == null) {
            return InteropResult.fault(InteropResult.FaultKind.UNSUPPORTED_TYPE,
                    null, "cannot resolve array component " + component);
        }
        Object host;
        try {
            host = Array.newInstance(componentClass, length);
        } catch (NegativeArraySizeException ex) {
            return InteropResult.fault(InteropResult.FaultKind.NEGATIVE_SIZE,
                    "java/lang/NegativeArraySizeException", ex.getMessage());
        }
        ObjectIdentity identity = registry.register(arrayType, host,
                ReferenceRegistry.Strength.STRONG, allocationBci);
        return InteropResult.ok(identity);
    }

    private Class<?> resolveComponent(IsrType component) {
        if (component == null) {
            return null;
        }
        if (component.isPrimitive()) {
            return primitiveClass(component.getSort());
        }
        if (component.isObject() && "java/lang/Object".equals(component.getInternalName())) {
            return Object.class;
        }
        if (resolver == null) {
            return null;
        }
        try {
            return resolver.resolve(component.getDescriptor());
        } catch (RuntimeException ex) {
            return null;
        }
    }

    // ------------------------------------------------------------------
    // Length
    // ------------------------------------------------------------------

    public InteropResult lengthOf(ObjectIdentity array) {
        Object host = registry.resolve(array);
        if (host == null) {
            return invalidHandle(array);
        }
        return length(host);
    }

    public InteropResult length(Object host) {
        if (host == null) {
            return InteropResult.fault(InteropResult.FaultKind.NULL_REFERENCE,
                    "java/lang/NullPointerException", "array is null");
        }
        if (!host.getClass().isArray()) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "not an array: " + host.getClass().getName());
        }
        return InteropResult.ok(ExecutionState.Value.ofInt(Array.getLength(host)));
    }

    // ------------------------------------------------------------------
    // Element access
    // ------------------------------------------------------------------

    public InteropResult loadByHandle(ObjectIdentity array, int index,
                                      IsrType component) {
        Object host = registry.resolve(array);
        if (host == null) {
            return invalidHandle(array);
        }
        return load(host, index, component);
    }

    public InteropResult load(Object host, int index, IsrType component) {
        InteropResult validation = validateAccess(host, index, component);
        if (validation != null) {
            return validation;
        }
        Class<?> actual = host.getClass().getComponentType();
        if (component.isPrimitive()) {
            if (actual != primitiveClass(component.getSort())) {
                return componentMismatch(actual, component);
            }
            switch (component.getSort()) {
                case BOOLEAN:
                    return InteropResult.ok(ExecutionState.Value.ofInt(
                            Array.getBoolean(host, index) ? 1 : 0));
                case BYTE:
                    return InteropResult.ok(ExecutionState.Value.ofInt(
                            Array.getByte(host, index)));
                case CHAR:
                    return InteropResult.ok(ExecutionState.Value.ofInt(
                            Array.getChar(host, index)));
                case SHORT:
                    return InteropResult.ok(ExecutionState.Value.ofInt(
                            Array.getShort(host, index)));
                case INT:
                    return InteropResult.ok(ExecutionState.Value.ofInt(
                            Array.getInt(host, index)));
                case LONG:
                    return InteropResult.ok(ExecutionState.Value.ofLong(
                            Array.getLong(host, index)));
                case FLOAT:
                    return InteropResult.ok(ExecutionState.Value.ofFloat(
                            Array.getFloat(host, index)));
                case DOUBLE:
                    return InteropResult.ok(ExecutionState.Value.ofDouble(
                            Array.getDouble(host, index)));
                default:
                    return componentMismatch(actual, component);
            }
        }
        if (actual.isPrimitive()) {
            return componentMismatch(actual, component);
        }
        Object element = Array.get(host, index);
        if (element == null) {
            return InteropResult.ok(ExecutionState.Value.nullValue());
        }
        IsrType elementType = typeOf(element);
        ObjectIdentity identity = registry.intern(elementType, element);
        return InteropResult.ok(ExecutionState.Value.ofRef(identity,
                elementType.getDescriptor()));
    }

    public InteropResult storeByHandle(ObjectIdentity array, int index,
                                       IsrType component,
                                       ExecutionState.Value value) {
        Object host = registry.resolve(array);
        if (host == null) {
            return invalidHandle(array);
        }
        return store(host, index, component, value);
    }

    public InteropResult store(Object host, int index, IsrType component,
                               ExecutionState.Value value) {
        InteropResult validation = validateAccess(host, index, component);
        if (validation != null) {
            return validation;
        }
        if (value == null) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException", "value is null");
        }
        Class<?> actual = host.getClass().getComponentType();
        if (component.isPrimitive()) {
            if (actual != primitiveClass(component.getSort())) {
                return componentMismatch(actual, component);
            }
            return storePrimitive(host, index, component.getSort(), value);
        }
        if (actual.isPrimitive()) {
            return componentMismatch(actual, component);
        }
        if (!value.isReference()) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "expected reference, found " + value.getKind());
        }
        Object element = null;
        if (!value.isNull()) {
            Object token = value.getRefToken();
            if (token instanceof ObjectIdentity) {
                element = registry.resolve((ObjectIdentity) token);
                if (element == null) {
                    return invalidHandle((ObjectIdentity) token);
                }
            } else {
                element = token;
            }
        }
        if (element != null && !actual.isInstance(element)) {
            return InteropResult.fault(InteropResult.FaultKind.ARRAY_STORE,
                    "java/lang/ArrayStoreException",
                    actual.getName() + " cannot hold " + element.getClass().getName());
        }
        try {
            Array.set(host, index, element);
        } catch (IllegalArgumentException ex) {
            return InteropResult.fault(InteropResult.FaultKind.ARRAY_STORE,
                    "java/lang/ArrayStoreException", ex.getMessage());
        }
        return InteropResult.ok();
    }

    private InteropResult storePrimitive(Object host, int index, IsrType.Sort sort,
                                         ExecutionState.Value value) {
        switch (sort) {
            case BOOLEAN:
                if (value.getKind() != ExecutionState.Value.Kind.INT) {
                    return valueMismatch(sort, value);
                }
                Array.setBoolean(host, index, value.getIntValue() != 0);
                return InteropResult.ok();
            case BYTE:
                if (value.getKind() != ExecutionState.Value.Kind.INT) {
                    return valueMismatch(sort, value);
                }
                Array.setByte(host, index, (byte) value.getIntValue());
                return InteropResult.ok();
            case CHAR:
                if (value.getKind() != ExecutionState.Value.Kind.INT) {
                    return valueMismatch(sort, value);
                }
                Array.setChar(host, index, (char) value.getIntValue());
                return InteropResult.ok();
            case SHORT:
                if (value.getKind() != ExecutionState.Value.Kind.INT) {
                    return valueMismatch(sort, value);
                }
                Array.setShort(host, index, (short) value.getIntValue());
                return InteropResult.ok();
            case INT:
                if (value.getKind() != ExecutionState.Value.Kind.INT) {
                    return valueMismatch(sort, value);
                }
                Array.setInt(host, index, value.getIntValue());
                return InteropResult.ok();
            case LONG:
                if (value.getKind() != ExecutionState.Value.Kind.LONG) {
                    return valueMismatch(sort, value);
                }
                Array.setLong(host, index, value.getLongValue());
                return InteropResult.ok();
            case FLOAT:
                if (value.getKind() != ExecutionState.Value.Kind.FLOAT) {
                    return valueMismatch(sort, value);
                }
                Array.setFloat(host, index, value.getFloatValue());
                return InteropResult.ok();
            case DOUBLE:
                if (value.getKind() != ExecutionState.Value.Kind.DOUBLE) {
                    return valueMismatch(sort, value);
                }
                Array.setDouble(host, index, value.getDoubleValue());
                return InteropResult.ok();
            default:
                return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                        "java/lang/IllegalArgumentException",
                        "not a primitive component: " + sort);
        }
    }

    private InteropResult valueMismatch(IsrType.Sort sort,
                                        ExecutionState.Value value) {
        return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                "java/lang/IllegalArgumentException",
                "component " + sort + " cannot store " + value.getKind());
    }

    // ------------------------------------------------------------------
    // Bulk copy
    // ------------------------------------------------------------------

    public InteropResult copyByHandle(ObjectIdentity src, int srcPos,
                                      ObjectIdentity dst, int dstPos, int length) {
        Object srcHost = registry.resolve(src);
        if (srcHost == null) {
            return invalidHandle(src);
        }
        Object dstHost = registry.resolve(dst);
        if (dstHost == null) {
            return invalidHandle(dst);
        }
        return copy(srcHost, srcPos, dstHost, dstPos, length);
    }

    public InteropResult copy(Object src, int srcPos, Object dst, int dstPos,
                              int length) {
        if (src == null || dst == null) {
            return InteropResult.fault(InteropResult.FaultKind.NULL_REFERENCE,
                    "java/lang/NullPointerException", "source or destination is null");
        }
        if (!src.getClass().isArray() || !dst.getClass().isArray()) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "copy requires two arrays");
        }
        Class<?> srcComponent = src.getClass().getComponentType();
        Class<?> dstComponent = dst.getClass().getComponentType();
        if (srcComponent.isPrimitive() != dstComponent.isPrimitive()
                || (srcComponent.isPrimitive() && srcComponent != dstComponent)) {
            return InteropResult.fault(InteropResult.FaultKind.ARRAY_STORE,
                    "java/lang/ArrayStoreException",
                    "incompatible array kinds: " + srcComponent.getName()
                            + " -> " + dstComponent.getName());
        }
        int srcLength = Array.getLength(src);
        int dstLength = Array.getLength(dst);
        if (srcPos < 0 || dstPos < 0 || length < 0
                || srcPos + length > srcLength || dstPos + length > dstLength) {
            return InteropResult.fault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS,
                    "java/lang/IndexOutOfBoundsException",
                    "copy [" + srcPos + ",+" + length + ") of " + srcLength
                            + " -> [" + dstPos + ") of " + dstLength);
        }
        try {
            System.arraycopy(src, srcPos, dst, dstPos, length);
        } catch (ArrayStoreException ex) {
            return InteropResult.fault(InteropResult.FaultKind.ARRAY_STORE,
                    "java/lang/ArrayStoreException", ex.getMessage());
        } catch (IndexOutOfBoundsException ex) {
            return InteropResult.fault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS,
                    "java/lang/IndexOutOfBoundsException", ex.getMessage());
        }
        return InteropResult.ok();
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private InteropResult validateAccess(Object host, int index,
                                         IsrType component) {
        if (host == null) {
            return InteropResult.fault(InteropResult.FaultKind.NULL_REFERENCE,
                    "java/lang/NullPointerException", "array is null");
        }
        if (!host.getClass().isArray()) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "not an array: " + host.getClass().getName());
        }
        if (component == null || (!component.isPrimitive()
                && !component.isObject() && !component.isArray())) {
            return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                    "java/lang/IllegalArgumentException",
                    "invalid component type: " + component);
        }
        int length = Array.getLength(host);
        if (index < 0 || index >= length) {
            return InteropResult.fault(InteropResult.FaultKind.INDEX_OUT_OF_BOUNDS,
                    "java/lang/ArrayIndexOutOfBoundsException",
                    "index " + index + " outside [0," + length + ")");
        }
        return null;
    }

    private InteropResult componentMismatch(Class<?> actual, IsrType requested) {
        return InteropResult.fault(InteropResult.FaultKind.TYPE_MISMATCH,
                "java/lang/IllegalArgumentException",
                "array component " + actual.getName()
                        + " does not match " + requested);
    }

    private InteropResult invalidHandle(ObjectIdentity identity) {
        return InteropResult.fault(InteropResult.FaultKind.INVALID_HANDLE,
                "java/lang/IllegalStateException",
                "reference is not alive: " + identity);
    }

    private static Class<?> primitiveClass(IsrType.Sort sort) {
        switch (sort) {
            case BOOLEAN:
                return Boolean.TYPE;
            case BYTE:
                return Byte.TYPE;
            case CHAR:
                return Character.TYPE;
            case SHORT:
                return Short.TYPE;
            case INT:
                return Integer.TYPE;
            case LONG:
                return Long.TYPE;
            case FLOAT:
                return Float.TYPE;
            case DOUBLE:
                return Double.TYPE;
            default:
                return null;
        }
    }

    private static IsrType typeOf(Object host) {
        Class<?> type = host.getClass();
        if (type.isArray()) {
            return IsrType.parse(type.getName().replace('.', '/'));
        }
        return IsrType.object(type.getName().replace('.', '/'));
    }
}
