package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Independent structural scanner for a single class file (JVMS §4.1–§4.7).
 *
 * <p>It walks the constant pool, fields, methods and attributes without using
 * ASM and records:</p>
 * <ul>
 *   <li>the exact offset/length of every {@code Code} payload;</li>
 *   <li>every attribute whose name is not in the known set, with raw bytes.</li>
 * </ul>
 *
 * <p>Any out-of-bounds read is a hard {@link IsrClassFormatException}; the
 * scanner never returns a partially parsed class.</p>
 */
public final class IsrRawClassScanner {

    private static final Set<String> KNOWN_ATTRIBUTES;

    static {
        Set<String> s = new HashSet<String>(Arrays.asList(
                // class / field / method level
                "ConstantValue", "Code", "StackMapTable", "Exceptions",
                "InnerClasses", "EnclosingMethod", "Synthetic", "Signature",
                "SourceFile", "SourceDebugExtension", "LineNumberTable",
                "LocalVariableTable", "LocalVariableTypeTable", "Deprecated",
                "RuntimeVisibleAnnotations", "RuntimeInvisibleAnnotations",
                "RuntimeVisibleParameterAnnotations",
                "RuntimeInvisibleParameterAnnotations",
                "RuntimeVisibleTypeAnnotations", "RuntimeInvisibleTypeAnnotations",
                "AnnotationDefault", "BootstrapMethods", "MethodParameters",
                "Module", "ModulePackages", "ModuleMainClass", "ModuleTarget",
                "ModuleHashes", "ModuleResolution",
                "NestHost", "NestMembers", "Record", "PermittedSubclasses",
                // Code level
                "CharacterRangeTable"));
        KNOWN_ATTRIBUTES = Collections.unmodifiableSet(s);
    }

    private IsrRawClassScanner() {
    }

    public static boolean isKnownAttribute(String name) {
        return name != null && KNOWN_ATTRIBUTES.contains(name);
    }

    public static IsrRawClass scan(byte[] bytes) throws IsrClassFormatException {
        if (bytes == null) {
            throw new IsrClassFormatException("Class bytes are null");
        }
        IsrConstantPool.ParseResult cp = IsrConstantPool.parse(bytes);
        IsrConstantPool pool = cp.getPool();
        Cursor cur = new Cursor(bytes, cp.getEndOffset());

        int access = cur.u2();
        int thisClass = cur.u2();
        int superClass = cur.u2();
        int interfaceCount = cur.u2();
        int[] interfaces = new int[interfaceCount];
        for (int i = 0; i < interfaceCount; i++) {
            interfaces[i] = cur.u2();
        }

        int fieldCount = cur.u2();
        List<IsrRawClass.FieldRaw> fields = new ArrayList<IsrRawClass.FieldRaw>(fieldCount);
        for (int i = 0; i < fieldCount; i++) {
            int fieldAccess = cur.u2();
            int nameIndex = cur.u2();
            int descIndex = cur.u2();
            int attrCount = cur.u2();
            List<IsrRawAttribute> unknown = new ArrayList<IsrRawAttribute>();
            readAttributes(bytes, cur, pool, attrCount, "field", unknown, null);
            fields.add(new IsrRawClass.FieldRaw(fieldAccess, nameIndex, descIndex, unknown));
        }

        int methodCount = cur.u2();
        List<IsrRawClass.MethodRaw> methods =
                new ArrayList<IsrRawClass.MethodRaw>(methodCount);
        for (int i = 0; i < methodCount; i++) {
            int methodAccess = cur.u2();
            int nameIndex = cur.u2();
            int descIndex = cur.u2();
            int attrCount = cur.u2();
            List<IsrRawAttribute> unknown = new ArrayList<IsrRawAttribute>();
            CodeSink code = new CodeSink();
            readAttributes(bytes, cur, pool, attrCount, "method", unknown, code);
            methods.add(new IsrRawClass.MethodRaw(methodAccess, nameIndex, descIndex,
                    code.offset, code.length, unknown, code.unknown));
        }

        int classAttrCount = cur.u2();
        List<IsrRawAttribute> unknownClassAttributes = new ArrayList<IsrRawAttribute>();
        readAttributes(bytes, cur, pool, classAttrCount, "class",
                unknownClassAttributes, null);

        if (cur.position() != bytes.length) {
            throw new IsrClassFormatException("Trailing bytes after class structure: "
                    + (bytes.length - cur.position()));
        }

        return new IsrRawClass(cp.getMinor(), cp.getMajor(), access, thisClass,
                superClass, interfaces, pool, fields, methods, unknownClassAttributes);
    }

    /** Mutable slot filled while walking a method's attributes. */
    private static final class CodeSink {
        int offset = -1;
        int length = 0;
        final List<IsrRawAttribute> unknown = new ArrayList<IsrRawAttribute>();
    }

    private static void readAttributes(byte[] bytes, Cursor cur, IsrConstantPool pool,
                                       int count, String owner,
                                       List<IsrRawAttribute> unknownSink,
                                       CodeSink codeSink)
            throws IsrClassFormatException {
        for (int i = 0; i < count; i++) {
            int nameIndex = cur.u2();
            String name;
            try {
                name = pool.utf8(nameIndex);
            } catch (RuntimeException e) {
                throw new IsrClassFormatException("Invalid attribute name index "
                        + nameIndex + " on " + owner, e);
            }
            long declaredLength = cur.u4();
            int dataOffset = cur.position();
            if (declaredLength < 0 || declaredLength > Integer.MAX_VALUE
                    || dataOffset + declaredLength > bytes.length) {
                throw new IsrClassFormatException("Attribute " + name
                        + " length " + declaredLength + " exceeds class file");
            }
            int length = (int) declaredLength;

            if ("Code".equals(name) && "method".equals(owner) && codeSink != null) {
                parseCode(bytes, pool, dataOffset, length, codeSink);
            } else if (!isKnownAttribute(name)) {
                byte[] copy = new byte[length];
                System.arraycopy(bytes, dataOffset, copy, 0, length);
                unknownSink.add(new IsrRawAttribute(name, copy, owner));
            }
            cur.seek(dataOffset + length);
        }
    }

    private static void parseCode(byte[] bytes, IsrConstantPool pool,
                                  int dataOffset, int length, CodeSink sink)
            throws IsrClassFormatException {
        if (length < 8) {
            throw new IsrClassFormatException("Code attribute too short: " + length);
        }
        // max_stack (u2) + max_locals (u2) + code_length (u4)
        long codeLength = IsrConstantPool.u4(bytes, dataOffset + 4);
        int codeOffset = dataOffset + 8;
        if (codeLength < 0 || codeLength > Integer.MAX_VALUE
                || codeOffset + codeLength > dataOffset + length) {
            throw new IsrClassFormatException("Code length " + codeLength
                    + " exceeds Code attribute");
        }
        int codeLen = (int) codeLength;
        int p = codeOffset + codeLen;
        if (p + 2 > dataOffset + length) {
            throw new IsrClassFormatException("Truncated Code exception table");
        }
        int exceptionCount = IsrConstantPool.u2(bytes, p);
        p += 2 + exceptionCount * 8;
        if (p + 2 > dataOffset + length) {
            throw new IsrClassFormatException("Truncated Code attributes");
        }
        int nestedCount = IsrConstantPool.u2(bytes, p);
        p += 2;
        Cursor nested = new Cursor(bytes, p);
        List<IsrRawAttribute> unknownNested = new ArrayList<IsrRawAttribute>();
        readAttributes(bytes, nested, pool, nestedCount, "code", unknownNested, null);
        if (nested.position() != dataOffset + length) {
            throw new IsrClassFormatException("Code attribute length mismatch: "
                    + "declared " + length + ", parsed " + (nested.position() - dataOffset));
        }
        sink.offset = codeOffset;
        sink.length = codeLen;
        sink.unknown.addAll(unknownNested);
    }

    /** Small bounds-checked cursor over the class byte array. */
    private static final class Cursor {
        private final byte[] bytes;
        private int p;

        Cursor(byte[] bytes, int start) {
            this.bytes = bytes;
            this.p = start;
        }

        int position() {
            return p;
        }

        void seek(int newPosition) throws IsrClassFormatException {
            if (newPosition < 0 || newPosition > bytes.length) {
                throw new IsrClassFormatException("Seek out of range: " + newPosition);
            }
            p = newPosition;
        }

        int u1() throws IsrClassFormatException {
            int v = IsrConstantPool.u1(bytes, p);
            p += 1;
            return v;
        }

        int u2() throws IsrClassFormatException {
            int v = IsrConstantPool.u2(bytes, p);
            p += 2;
            return v;
        }

        long u4() throws IsrClassFormatException {
            long v = IsrConstantPool.u4(bytes, p) & 0xFFFFFFFFL;
            p += 4;
            return v;
        }
    }
}
