package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Parsed field of an ISR-X class model.
 *
 * <p>The descriptor is the JVM descriptor (JVMS §4.3.2), never the generic
 * signature. {@link #getSignature()} carries the generic signature when the
 * class file declares one; the two are kept strictly separate so a type layer
 * never conflates erased runtime types with generic source types.</p>
 */
public final class IsrField {

    private final int access;
    private final String name;
    private final String descriptor;
    private final String signature;
    private final Object constantValue;
    private final List<IsrRawAttribute> unknownAttributes;

    IsrField(int access, String name, String descriptor, String signature,
             Object constantValue, List<IsrRawAttribute> unknownAttributes) {
        this.access = access;
        this.name = name;
        this.descriptor = descriptor;
        this.signature = signature;
        this.constantValue = constantValue;
        this.unknownAttributes = Collections.unmodifiableList(
                new ArrayList<IsrRawAttribute>(unknownAttributes));
    }

    public int getAccess() {
        return access;
    }

    public String getName() {
        return name;
    }

    /** JVM field descriptor, e.g. {@code [I} or {@code Ljava/lang/String;}. */
    public String getDescriptor() {
        return descriptor;
    }

    /** Generic signature, or {@code null} when the field is not generic. */
    public String getSignature() {
        return signature;
    }

    /** ConstantValue payload (boxed primitive or String), or {@code null}. */
    public Object getConstantValue() {
        return constantValue;
    }

    public List<IsrRawAttribute> getUnknownAttributes() {
        return unknownAttributes;
    }

    @Override
    public String toString() {
        return name + " " + descriptor;
    }
}
