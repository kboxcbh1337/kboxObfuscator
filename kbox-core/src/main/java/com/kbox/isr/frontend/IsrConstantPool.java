package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Independent constant-pool reader.
 *
 * <p>ASM already parses the constant pool internally, but it does not expose
 * the table with its original indices. ISR-X needs index-accurate access for
 * semantic digests and for cross-checking ASM's view, so this class decodes the
 * pool itself (JVMS §4.4). Unknown tags are a hard error rather than a silent
 * skip.</p>
 */
public final class IsrConstantPool {

    public static final int TAG_UTF8 = 1;
    public static final int TAG_INTEGER = 3;
    public static final int TAG_FLOAT = 4;
    public static final int TAG_LONG = 5;
    public static final int TAG_DOUBLE = 6;
    public static final int TAG_CLASS = 7;
    public static final int TAG_STRING = 8;
    public static final int TAG_FIELD_REF = 9;
    public static final int TAG_METHOD_REF = 10;
    public static final int TAG_INTERFACE_METHOD_REF = 11;
    public static final int TAG_NAME_AND_TYPE = 12;
    public static final int TAG_METHOD_HANDLE = 15;
    public static final int TAG_METHOD_TYPE = 16;
    public static final int TAG_DYNAMIC = 17;
    public static final int TAG_INVOKE_DYNAMIC = 18;
    public static final int TAG_MODULE = 19;
    public static final int TAG_PACKAGE = 20;

    /** One constant-pool entry. Only the fields relevant for its tag are set. */
    public static final class Entry {
        private final int index;
        private final int tag;
        private final int ref1;
        private final int ref2;
        private final long numeric;
        private final String utf8;

        Entry(int index, int tag, int ref1, int ref2, long numeric, String utf8) {
            this.index = index;
            this.tag = tag;
            this.ref1 = ref1;
            this.ref2 = ref2;
            this.numeric = numeric;
            this.utf8 = utf8;
        }

        public int getIndex() {
            return index;
        }

        public int getTag() {
            return tag;
        }

        public String getTagName() {
            return tagName(tag);
        }

        /**
         * First reference: Class/String/MethodType/Module/Package name index,
         * Field/Method/InterfaceMethod/NameAndType/Dynamic first index,
         * MethodHandle reference kind.
         */
        public int getRef1() {
            return ref1;
        }

        /** Second reference (NameAndType descriptor index, MethodHandle ref). */
        public int getRef2() {
            return ref2;
        }

        /** Integer/Float/Long/Double payload (bit pattern for float/double). */
        public long getNumeric() {
            return numeric;
        }

        /** Decoded UTF-8 value, or {@code null} for non-Utf8 entries. */
        public String getUtf8() {
            return utf8;
        }

        @Override
        public String toString() {
            return "#" + index + " " + getTagName()
                    + (utf8 != null ? " \"" + utf8 + "\""
                    : " [" + ref1 + (ref2 >= 0 ? "," + ref2 : "") + "]");
        }
    }

    private final Entry[] entries;
    private final int count;

    private IsrConstantPool(Entry[] entries, int count) {
        this.entries = entries;
        this.count = count;
    }

    public int size() {
        return count;
    }

    public Entry get(int index) {
        if (index <= 0 || index >= count) {
            return null;
        }
        return entries[index];
    }

    /** All non-null entries in index order (unmodifiable). */
    public List<Entry> entries() {
        List<Entry> out = new ArrayList<Entry>(count);
        for (int i = 1; i < count; i++) {
            if (entries[i] != null) {
                out.add(entries[i]);
            }
        }
        return Collections.unmodifiableList(out);
    }

    /** Resolve a Utf8 entry; fails loudly on a wrong index. */
    public String utf8(int index) {
        Entry e = get(index);
        if (e == null || e.getTag() != TAG_UTF8) {
            throw new IllegalArgumentException("Constant pool index " + index
                    + " is not a Utf8 entry");
        }
        return e.getUtf8();
    }

    public static String tagName(int tag) {
        switch (tag) {
            case TAG_UTF8: return "Utf8";
            case TAG_INTEGER: return "Integer";
            case TAG_FLOAT: return "Float";
            case TAG_LONG: return "Long";
            case TAG_DOUBLE: return "Double";
            case TAG_CLASS: return "Class";
            case TAG_STRING: return "String";
            case TAG_FIELD_REF: return "Fieldref";
            case TAG_METHOD_REF: return "Methodref";
            case TAG_INTERFACE_METHOD_REF: return "InterfaceMethodref";
            case TAG_NAME_AND_TYPE: return "NameAndType";
            case TAG_METHOD_HANDLE: return "MethodHandle";
            case TAG_METHOD_TYPE: return "MethodType";
            case TAG_DYNAMIC: return "Dynamic";
            case TAG_INVOKE_DYNAMIC: return "InvokeDynamic";
            case TAG_MODULE: return "Module";
            case TAG_PACKAGE: return "Package";
            default: return "Unknown(" + tag + ")";
        }
    }

    /** Result of parsing: the pool plus the header values and end offset. */
    public static final class ParseResult {
        private final IsrConstantPool pool;
        private final int minor;
        private final int major;
        private final int endOffset;

        ParseResult(IsrConstantPool pool, int minor, int major, int endOffset) {
            this.pool = pool;
            this.minor = minor;
            this.major = major;
            this.endOffset = endOffset;
        }

        public IsrConstantPool getPool() {
            return pool;
        }

        public int getMinor() {
            return minor;
        }

        public int getMajor() {
            return major;
        }

        /** Offset of the first byte after the constant pool. */
        public int getEndOffset() {
            return endOffset;
        }
    }

    public static ParseResult parse(byte[] b) throws IsrClassFormatException {
        if (b == null || b.length < 10) {
            throw new IsrClassFormatException("Class file too short: "
                    + (b == null ? 0 : b.length) + " bytes");
        }
        int magic = ((b[0] & 0xFF) << 24) | ((b[1] & 0xFF) << 16)
                | ((b[2] & 0xFF) << 8) | (b[3] & 0xFF);
        if (magic != 0xCAFEBABE) {
            throw new IsrClassFormatException("Bad class-file magic: 0x"
                    + Integer.toHexString(magic));
        }
        int minor = u2(b, 4);
        int major = u2(b, 6);
        IsrVersionSupport.requireSupported(major);
        int count = u2(b, 8);
        if (count < 1) {
            throw new IsrClassFormatException("Invalid constant pool count: " + count);
        }
        Entry[] entries = new Entry[count];
        int p = 10;
        for (int i = 1; i < count; i++) {
            if (p >= b.length) {
                throw new IsrClassFormatException("Truncated constant pool at index " + i);
            }
            int tag = b[p++] & 0xFF;
            switch (tag) {
                case TAG_UTF8: {
                    int len = u2(b, p);
                    p += 2;
                    require(b, p, len, "Utf8 #" + i);
                    entries[i] = new Entry(i, tag, -1, -1, 0, decodeModifiedUtf8(b, p, len));
                    p += len;
                    break;
                }
                case TAG_INTEGER:
                    require(b, p, 4, "Integer #" + i);
                    entries[i] = new Entry(i, tag, -1, -1, u4(b, p) & 0xFFFFFFFFL, null);
                    p += 4;
                    break;
                case TAG_FLOAT:
                    require(b, p, 4, "Float #" + i);
                    entries[i] = new Entry(i, tag, -1, -1, u4(b, p) & 0xFFFFFFFFL, null);
                    p += 4;
                    break;
                case TAG_LONG:
                    require(b, p, 8, "Long #" + i);
                    entries[i] = new Entry(i, tag, -1, -1, u8(b, p), null);
                    p += 8;
                    i++; // longs take two slots
                    break;
                case TAG_DOUBLE:
                    require(b, p, 8, "Double #" + i);
                    entries[i] = new Entry(i, tag, -1, -1, u8(b, p), null);
                    p += 8;
                    i++;
                    break;
                case TAG_CLASS:
                case TAG_STRING:
                case TAG_METHOD_TYPE:
                case TAG_MODULE:
                case TAG_PACKAGE:
                    require(b, p, 2, "ref #" + i);
                    entries[i] = new Entry(i, tag, u2(b, p), -1, 0, null);
                    p += 2;
                    break;
                case TAG_FIELD_REF:
                case TAG_METHOD_REF:
                case TAG_INTERFACE_METHOD_REF:
                case TAG_NAME_AND_TYPE:
                case TAG_DYNAMIC:
                case TAG_INVOKE_DYNAMIC: {
                    require(b, p, 4, "refs #" + i);
                    entries[i] = new Entry(i, tag, u2(b, p), u2(b, p + 2), 0, null);
                    p += 4;
                    break;
                }
                case TAG_METHOD_HANDLE:
                    require(b, p, 3, "MethodHandle #" + i);
                    entries[i] = new Entry(i, tag, b[p] & 0xFF, u2(b, p + 1), 0, null);
                    p += 3;
                    break;
                default:
                    throw new IsrClassFormatException("Unknown constant-pool tag "
                            + tag + " at index " + i);
            }
        }
        return new ParseResult(new IsrConstantPool(entries, count), minor, major, p);
    }

    // ------------------------------------------------------------------
    // Primitive readers
    // ------------------------------------------------------------------

    static void require(byte[] b, int off, int len, String what)
            throws IsrClassFormatException {
        if (off < 0 || len < 0 || off + len > b.length) {
            throw new IsrClassFormatException("Truncated class file reading " + what
                    + " (offset " + off + ", length " + len + ", file " + b.length + ")");
        }
    }

    static int u1(byte[] b, int off) throws IsrClassFormatException {
        require(b, off, 1, "u1");
        return b[off] & 0xFF;
    }

    static int u2(byte[] b, int off) throws IsrClassFormatException {
        require(b, off, 2, "u2");
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    static int u4(byte[] b, int off) throws IsrClassFormatException {
        require(b, off, 4, "u4");
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }

    static long u8(byte[] b, int off) throws IsrClassFormatException {
        require(b, off, 8, "u8");
        long hi = u4(b, off) & 0xFFFFFFFFL;
        long lo = u4(b, off + 4) & 0xFFFFFFFFL;
        return (hi << 32) | lo;
    }

    /**
     * Decode the JVM "modified UTF-8" encoding (JVMS §4.4.7): NUL is encoded as
     * two bytes, supplementary characters are encoded as two 3-byte surrogate
     * halves, and 4-byte forms never appear.
     */
    static String decodeModifiedUtf8(byte[] b, int off, int len)
            throws IsrClassFormatException {
        char[] out = new char[len];
        int n = 0;
        int i = off;
        int end = off + len;
        while (i < end) {
            int a = b[i] & 0xFF;
            if (a < 0x80) {
                out[n++] = (char) a;
                i++;
            } else if ((a & 0xE0) == 0xC0) {
                if (i + 1 >= end) {
                    throw new IsrClassFormatException("Truncated modified UTF-8 sequence");
                }
                int c = b[i + 1] & 0xFF;
                out[n++] = (char) (((a & 0x1F) << 6) | (c & 0x3F));
                i += 2;
            } else if ((a & 0xF0) == 0xE0) {
                if (i + 2 >= end) {
                    throw new IsrClassFormatException("Truncated modified UTF-8 sequence");
                }
                int c = b[i + 1] & 0xFF;
                int d = b[i + 2] & 0xFF;
                out[n++] = (char) (((a & 0x0F) << 12) | ((c & 0x3F) << 6) | (d & 0x3F));
                i += 3;
            } else {
                throw new IsrClassFormatException("Invalid modified UTF-8 lead byte 0x"
                        + Integer.toHexString(a));
            }
        }
        return new String(out, 0, n);
    }
}
