package com.kbox.isr.frontend;

import java.util.Collections;
import java.util.List;

/**
 * Result of the independent raw class-file scan: constant pool, member layout,
 * raw Code bounds and every attribute the frontend does not model.
 *
 * <p>This is deliberately separate from the ASM tree. It is the second,
 * independent view used to cross-check ASM and to keep information ASM drops
 * (unknown attributes, exact Code offsets).</p>
 */
public final class IsrRawClass {

    public static final class FieldRaw {
        private final int access;
        private final int nameIndex;
        private final int descriptorIndex;
        private final List<IsrRawAttribute> unknownAttributes;

        FieldRaw(int access, int nameIndex, int descriptorIndex,
                 List<IsrRawAttribute> unknownAttributes) {
            this.access = access;
            this.nameIndex = nameIndex;
            this.descriptorIndex = descriptorIndex;
            this.unknownAttributes = Collections.unmodifiableList(unknownAttributes);
        }

        public int getAccess() {
            return access;
        }

        public int getNameIndex() {
            return nameIndex;
        }

        public int getDescriptorIndex() {
            return descriptorIndex;
        }

        public List<IsrRawAttribute> getUnknownAttributes() {
            return unknownAttributes;
        }
    }

    public static final class MethodRaw {
        private final int access;
        private final int nameIndex;
        private final int descriptorIndex;
        private final int codeOffset;
        private final int codeLength;
        private final List<IsrRawAttribute> unknownAttributes;
        private final List<IsrRawAttribute> unknownCodeAttributes;

        MethodRaw(int access, int nameIndex, int descriptorIndex,
                  int codeOffset, int codeLength,
                  List<IsrRawAttribute> unknownAttributes,
                  List<IsrRawAttribute> unknownCodeAttributes) {
            this.access = access;
            this.nameIndex = nameIndex;
            this.descriptorIndex = descriptorIndex;
            this.codeOffset = codeOffset;
            this.codeLength = codeLength;
            this.unknownAttributes = Collections.unmodifiableList(unknownAttributes);
            this.unknownCodeAttributes = Collections.unmodifiableList(unknownCodeAttributes);
        }

        public int getAccess() {
            return access;
        }

        public int getNameIndex() {
            return nameIndex;
        }

        public int getDescriptorIndex() {
            return descriptorIndex;
        }

        public boolean hasCode() {
            return codeOffset >= 0;
        }

        /** Absolute offset into the class file of the first Code byte, or -1. */
        public int getCodeOffset() {
            return codeOffset;
        }

        public int getCodeLength() {
            return codeLength;
        }

        public List<IsrRawAttribute> getUnknownAttributes() {
            return unknownAttributes;
        }

        public List<IsrRawAttribute> getUnknownCodeAttributes() {
            return unknownCodeAttributes;
        }
    }

    private final int minor;
    private final int major;
    private final int access;
    private final int thisClassIndex;
    private final int superClassIndex;
    private final int[] interfaces;
    private final IsrConstantPool constantPool;
    private final List<FieldRaw> fields;
    private final List<MethodRaw> methods;
    private final List<IsrRawAttribute> unknownClassAttributes;

    IsrRawClass(int minor, int major, int access, int thisClassIndex,
                int superClassIndex, int[] interfaces, IsrConstantPool constantPool,
                List<FieldRaw> fields, List<MethodRaw> methods,
                List<IsrRawAttribute> unknownClassAttributes) {
        this.minor = minor;
        this.major = major;
        this.access = access;
        this.thisClassIndex = thisClassIndex;
        this.superClassIndex = superClassIndex;
        this.interfaces = interfaces;
        this.constantPool = constantPool;
        this.fields = Collections.unmodifiableList(fields);
        this.methods = Collections.unmodifiableList(methods);
        this.unknownClassAttributes = Collections.unmodifiableList(unknownClassAttributes);
    }

    public int getMinor() {
        return minor;
    }

    public int getMajor() {
        return major;
    }

    public int getAccess() {
        return access;
    }

    public int getThisClassIndex() {
        return thisClassIndex;
    }

    public int getSuperClassIndex() {
        return superClassIndex;
    }

    public int[] getInterfaces() {
        int[] copy = new int[interfaces.length];
        System.arraycopy(interfaces, 0, copy, 0, interfaces.length);
        return copy;
    }

    public IsrConstantPool getConstantPool() {
        return constantPool;
    }

    public List<FieldRaw> getFields() {
        return fields;
    }

    public List<MethodRaw> getMethods() {
        return methods;
    }

    public List<IsrRawAttribute> getUnknownClassAttributes() {
        return unknownClassAttributes;
    }

    /** Internal name from the ThisClass entry, e.g. {@code java/lang/Object}. */
    public String getClassName() {
        IsrConstantPool.Entry cls = constantPool.get(thisClassIndex);
        if (cls == null || cls.getTag() != IsrConstantPool.TAG_CLASS) {
            return null;
        }
        return constantPool.utf8(cls.getRef1());
    }

    /** Internal name from the SuperClass entry, or {@code null} for Object. */
    public String getSuperClassName() {
        if (superClassIndex <= 0) {
            return null;
        }
        IsrConstantPool.Entry cls = constantPool.get(superClassIndex);
        if (cls == null || cls.getTag() != IsrConstantPool.TAG_CLASS) {
            return null;
        }
        return constantPool.utf8(cls.getRef1());
    }
}
