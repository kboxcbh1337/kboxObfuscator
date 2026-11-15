package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Immutable ISR-X view of one parsed class file.
 *
 * <p>Three independent information sources are merged here:</p>
 * <ol>
 *   <li>the raw structural scan ({@link IsrRawClassScanner}) — constant-pool
 *       indices, exact Code bounds and unknown attributes;</li>
 *   <li>ASM's tree model — signature, annotations, nest/record/module metadata;</li>
 *   <li>the ISR-X instruction model ({@link IsrInstruction}) — opcodes, exact
 *       BCIs, stack depths and implicit exceptions.</li>
 * </ol>
 *
 * <p>Disagreements between the sources are never hidden: they are recorded as
 * frontend warnings and expose {@link #isAllBciExact()} / {@link #isCpCountMatches()}
 * so a later stage can refuse to build a semantic digest on unreliable data.</p>
 */
public final class IsrClassFile {

    /** One Record component (JVMS §4.7.30). */
    public static final class RecordComponent {
        private final String name;
        private final String descriptor;
        private final String signature;

        public RecordComponent(String name, String descriptor, String signature) {
            this.name = name;
            this.descriptor = descriptor;
            this.signature = signature;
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

        @Override
        public String toString() {
            return name + ":" + descriptor;
        }
    }

    private final int minor;
    private final int major;
    private final int access;
    private final String name;
    private final String superName;
    private final List<String> interfaces;
    private final String signature;
    private final String sourceFile;
    private final IsrConstantPool constantPool;
    private final List<IsrField> fields;
    private final List<IsrMethod> methods;
    private final List<IsrRawAttribute> unknownClassAttributes;
    private final List<String> frontendWarnings;
    private final String nestHost;
    private final List<String> nestMembers;
    private final List<String> permittedSubclasses;
    private final List<RecordComponent> recordComponents;
    private final String enclosingClass;
    private final String enclosingMethodName;
    private final String enclosingMethodDesc;
    private final int innerClassCount;
    private final int annotationCount;
    private final String moduleName;
    private final byte[] originalBytes;
    private final boolean cpCountMatches;
    private final boolean allBciExact;

    private IsrClassFile(Builder b) {
        this.minor = b.minor;
        this.major = b.major;
        this.access = b.access;
        this.name = b.name;
        this.superName = b.superName;
        this.interfaces = Collections.unmodifiableList(new ArrayList<String>(b.interfaces));
        this.signature = b.signature;
        this.sourceFile = b.sourceFile;
        this.constantPool = b.constantPool;
        this.fields = Collections.unmodifiableList(new ArrayList<IsrField>(b.fields));
        this.methods = Collections.unmodifiableList(new ArrayList<IsrMethod>(b.methods));
        this.unknownClassAttributes = Collections.unmodifiableList(
                new ArrayList<IsrRawAttribute>(b.unknownClassAttributes));
        this.frontendWarnings = Collections.unmodifiableList(
                new ArrayList<String>(b.frontendWarnings));
        this.nestHost = b.nestHost;
        this.nestMembers = Collections.unmodifiableList(new ArrayList<String>(b.nestMembers));
        this.permittedSubclasses = Collections.unmodifiableList(
                new ArrayList<String>(b.permittedSubclasses));
        this.recordComponents = Collections.unmodifiableList(
                new ArrayList<RecordComponent>(b.recordComponents));
        this.enclosingClass = b.enclosingClass;
        this.enclosingMethodName = b.enclosingMethodName;
        this.enclosingMethodDesc = b.enclosingMethodDesc;
        this.innerClassCount = b.innerClassCount;
        this.annotationCount = b.annotationCount;
        this.moduleName = b.moduleName;
        this.originalBytes = b.originalBytes == null
                ? null : b.originalBytes.clone();
        this.cpCountMatches = b.cpCountMatches;
        this.allBciExact = b.allBciExact;
    }

    /** Mutable builder; only {@link IsrClassParser} uses it. */
    public static final class Builder {
        int minor;
        int major;
        int access;
        String name;
        String superName;
        List<String> interfaces = new ArrayList<String>();
        String signature;
        String sourceFile;
        IsrConstantPool constantPool;
        List<IsrField> fields = new ArrayList<IsrField>();
        List<IsrMethod> methods = new ArrayList<IsrMethod>();
        List<IsrRawAttribute> unknownClassAttributes = new ArrayList<IsrRawAttribute>();
        List<String> frontendWarnings = new ArrayList<String>();
        String nestHost;
        List<String> nestMembers = new ArrayList<String>();
        List<String> permittedSubclasses = new ArrayList<String>();
        List<RecordComponent> recordComponents = new ArrayList<RecordComponent>();
        String enclosingClass;
        String enclosingMethodName;
        String enclosingMethodDesc;
        int innerClassCount;
        int annotationCount;
        String moduleName;
        byte[] originalBytes;
        boolean cpCountMatches;
        boolean allBciExact = true;

        public IsrClassFile build() {
            return new IsrClassFile(this);
        }
    }

    public int getMinor() {
        return minor;
    }

    public int getMajor() {
        return major;
    }

    /** Support level of this class-file version (tested / conditional / no). */
    public IsrVersionSupport.Level getVersionLevel() {
        return IsrVersionSupport.levelFor(major);
    }

    public int getAccess() {
        return access;
    }

    /** Internal name, e.g. {@code java/lang/Object}. */
    public String getName() {
        return name;
    }

    /** Internal super-class name, or {@code null} for {@code java/lang/Object}. */
    public String getSuperName() {
        return superName;
    }

    public List<String> getInterfaces() {
        return interfaces;
    }

    public String getSignature() {
        return signature;
    }

    public String getSourceFile() {
        return sourceFile;
    }

    public IsrConstantPool getConstantPool() {
        return constantPool;
    }

    public List<IsrField> getFields() {
        return fields;
    }

    public List<IsrMethod> getMethods() {
        return methods;
    }

    public List<IsrRawAttribute> getUnknownClassAttributes() {
        return unknownClassAttributes;
    }

    public List<String> getFrontendWarnings() {
        return frontendWarnings;
    }

    public String getNestHost() {
        return nestHost;
    }

    public List<String> getNestMembers() {
        return nestMembers;
    }

    public List<String> getPermittedSubclasses() {
        return permittedSubclasses;
    }

    public List<RecordComponent> getRecordComponents() {
        return recordComponents;
    }

    public String getEnclosingClass() {
        return enclosingClass;
    }

    public String getEnclosingMethodName() {
        return enclosingMethodName;
    }

    public String getEnclosingMethodDesc() {
        return enclosingMethodDesc;
    }

    public int getInnerClassCount() {
        return innerClassCount;
    }

    public int getAnnotationCount() {
        return annotationCount;
    }

    public String getModuleName() {
        return moduleName;
    }

    public boolean isModule() {
        return moduleName != null;
    }

    /** Original class bytes (defensive copy) or {@code null} if not kept. */
    public byte[] getOriginalBytes() {
        return originalBytes == null ? null : originalBytes.clone();
    }

    /** True when the independent pool size equals ASM's item count. */
    public boolean isCpCountMatches() {
        return cpCountMatches;
    }

    /** True when every method's decoded BCI stream matched ASM exactly. */
    public boolean isAllBciExact() {
        return allBciExact;
    }

    public boolean isInterface() {
        return (access & org.objectweb.asm.Opcodes.ACC_INTERFACE) != 0;
    }

    public boolean isAnnotation() {
        return (access & org.objectweb.asm.Opcodes.ACC_ANNOTATION) != 0;
    }

    public boolean isEnum() {
        return (access & org.objectweb.asm.Opcodes.ACC_ENUM) != 0;
    }

    public IsrMethod findMethod(String methodName, String methodDescriptor) {
        for (IsrMethod m : methods) {
            if (m.getName().equals(methodName)
                    && m.getDescriptor().equals(methodDescriptor)) {
                return m;
            }
        }
        return null;
    }

    public IsrField findField(String fieldName) {
        for (IsrField f : fields) {
            if (f.getName().equals(fieldName)) {
                return f;
            }
        }
        return null;
    }

    public int getTotalInstructionCount() {
        int n = 0;
        for (IsrMethod m : methods) {
            n += m.getInstructions().size();
        }
        return n;
    }

    /** Unknown attributes at every level, in declaration order. */
    public int getUnknownAttributeCount() {
        int n = unknownClassAttributes.size();
        for (IsrField f : fields) {
            n += f.getUnknownAttributes().size();
        }
        for (IsrMethod m : methods) {
            n += m.getUnknownAttributes().size();
            n += m.getUnknownCodeAttributes().size();
        }
        return n;
    }

    @Override
    public String toString() {
        return "class " + name + " (major " + major + ", "
                + fields.size() + " fields, " + methods.size() + " methods)";
    }
}
