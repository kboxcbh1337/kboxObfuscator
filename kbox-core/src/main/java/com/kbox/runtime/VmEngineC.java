package com.kbox.runtime;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.zip.CRC32;

/**
 * NextGen20261227 independent VM-C (dataflow-based) interpreter.
 *
 * <p>VM-C is an independent register machine. Locals occupy registers
 * [0,maxLocals), operand-stack physical slots occupy [maxLocals,maxLocals+maxStack),
 * and eight scratch registers follow. Values live in three type-separated
 * register banks: 32-bit tags, 64-bit raw numeric bits, and object references.
 * No V2 stack cell or V2 execution loop is reused.
 */
public final class VmEngineC {
    private VmEngineC() {}

    public static final String ENGINE_NAME = "VM-C";
    public static final String ENGINE_MODEL = "dataflow-based";
    public static final int MODEL = 3;
    public static final int VERSION = 0x4301;
    public static final int MAGIC = 0x4B564D43;
    public static final int CONTAINER_MAGIC = 0x4B584D43;
    public static final int AAD_DOMAIN = 0x564D4301;
    private static final int CATCH_ANY = -1;
    public static final int CONTAINER_HEADER_BYTES = 48;
    public static final int HEADER_BYTES = 32;
    public static final int RECORD_BYTES = 24;
    public static final int SCRATCH_REGISTERS = 8;

    private static final int MAX_RECORDS = 8_000_000;
    private static final int MAX_REGISTERS = 2_000_000;
    private static final int MAX_CP = 2_000_000;
    private static final int MAX_EXCEPTIONS = 1_000_000;

    private static final int TAG_NONE = 0;
    private static final int TAG_INT = 1;
    private static final int TAG_FLOAT = 2;
    private static final int TAG_LONG = 3;
    private static final int TAG_DOUBLE = 4;
    private static final int TAG_REF = 5;

    private static final int NOP = 0x01, ACONST_NULL = 0x02, ICONST = 0x03, LCONST = 0x04,
            FCONST = 0x05, DCONST = 0x06, STRING = 0x07, CLASS = 0x08,
            MOVE = 0x09, MOVE_WIDE = 0x0A;
    private static final int ILOAD = 0x10, LLOAD = 0x11, FLOAD = 0x12, DLOAD = 0x13,
            ALOAD = 0x14, ISTORE = 0x18, LSTORE = 0x19, FSTORE = 0x1A, DSTORE = 0x1B,
            ASTORE = 0x1C, IINC = 0x1D;
    private static final int IADD = 0x30, ISUB = 0x31, IMUL = 0x32, IDIV = 0x33,
            IREM = 0x34, INEG = 0x35, ISHL = 0x36, ISHR = 0x37, IUSHR = 0x38,
            IAND = 0x39, IOR = 0x3A, IXOR = 0x3B, I2L = 0x3C, I2F = 0x3D,
            I2D = 0x3E, L2I = 0x3F, L2F = 0x40, L2D = 0x41, F2I = 0x42,
            F2L = 0x43, F2D = 0x44, D2I = 0x45, D2L = 0x46, D2F = 0x47,
            I2B = 0x48, I2C = 0x49, I2S = 0x4A;
    private static final int LADD = 0x50, LSUB = 0x51, LMUL = 0x52, LDIV = 0x53,
            LREM = 0x54, LNEG = 0x55, LSHL = 0x56, LSHR = 0x57, LUSHR = 0x58,
            LAND = 0x59, LOR = 0x5A, LXOR = 0x5B, LCMP = 0x5C;
    private static final int FADD = 0x60, FSUB = 0x61, FMUL = 0x62, FDIV = 0x63,
            FREM = 0x64, FNEG = 0x65, DADD = 0x66, DSUB = 0x67, DMUL = 0x68,
            DDIV = 0x69, DREM = 0x6A, DNEG = 0x6B, FCMPL = 0x6C, FCMPG = 0x6D,
            DCMPL = 0x6E, DCMPG = 0x6F;
    private static final int GETSTATIC = 0x70, PUTSTATIC = 0x71, GETFIELD = 0x72,
            PUTFIELD = 0x73, INVOKEVIRTUAL = 0x74, INVOKESPECIAL = 0x75, INVOKESTATIC = 0x76,
            INVOKEINTERFACE = 0x77, INVOKEDYNAMIC = 0x78, NEWARRAY = 0x79, ANEWARRAY = 0x7A,
            ARRAYLENGTH = 0x7B, CHECKCAST = 0x7C, INSTANCEOF = 0x7D,
            NEWARRAY_DIM2 = 0x7E;
    private static final int NEW = 0xC0, CONSTRUCTOR = 0xC1;
    private static final int AALOAD = 0x80, AASTORE = 0x81, BALOAD = 0x82, BASTORE = 0x83,
            CALOAD = 0x84, CASTORE = 0x85, SALOAD = 0x86, SASTORE = 0x87,
            IALOAD = 0x88, IASTORE = 0x89, LALOAD = 0x8A, LASTORE = 0x8B,
            FALOAD = 0x8C, FASTORE = 0x8D, DALOAD = 0x8E, DASTORE = 0x8F;
    private static final int IFEQ = 0x90, IFNE = 0x91, IFLT = 0x92, IFGE = 0x93,
            IFGT = 0x94, IFLE = 0x95, IF_ICMPEQ = 0x96, IF_ICMPNE = 0x97,
            IF_ICMPLT = 0x98, IF_ICMPGE = 0x99, IF_ICMPGT = 0x9A, IF_ICMPLE = 0x9B,
            IF_ACMPEQ = 0x9C, IF_ACMPNE = 0x9D, IFNULL = 0x9E, IFNONNULL = 0x9F,
            GOTO = 0xA0, ATHROW = 0xB2, IRETURN = 0xB3, LRETURN = 0xB4,
            FRETURN = 0xB5, DRETURN = 0xB6, ARETURN = 0xB7, RETURN = 0xB8,
            END = 0xEF;

    /** Reversible per-build wire opcode mapping for VM-C. */
    public static int wireOpcode(int logicalOpcode, int seed, int recordIndex) {
        return logicalOpcode ^ opMask(seed, recordIndex);
    }

    public static int logicalOpcode(int wireOpcode, int seed, int recordIndex) {
        return wireOpcode ^ opMask(seed, recordIndex);
    }

    /** Reversible per-record operand scramble for VM-C. */
    public static int wireOperand(int logical, int logicalOpcode, int seed,
                                  int recordIndex, int field) {
        return logical ^ operandMask(logicalOpcode, seed, recordIndex, field);
    }

    public static int logicalOperand(int wire, int logicalOpcode, int seed,
                                     int recordIndex, int field) {
        return wire ^ operandMask(logicalOpcode, seed, recordIndex, field);
    }

    private static int opMask(int seed, int recordIndex) {
        long z = ((long) seed * 0xA24BAED4963EE407L) ^ 0x4F50434F4445L
                ^ ((long) recordIndex * 0x9E3779B97F4A7C15L) ^ (long) AAD_DOMAIN;
        return (int) (mix64(z) ^ (mix64(z ^ 0xD6E8FEB86659FD93L) >>> 32));
    }

    private static int operandMask(int logicalOpcode, int seed,
                                   int recordIndex, int field) {
        long z = ((long) seed * 0xD6E8FEB86659FD93L)
                ^ ((long) logicalOpcode * 0xBF58476D1CE4E5B9L)
                ^ ((long) recordIndex * 0x94D049BB133111EBL)
                ^ ((long) field * 0x9E3779B97F4A7C15L) ^ (long) AAD_DOMAIN;
        return (int) mix64(z);
    }

    private static long mix64(long z) {
        z += 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }

    /** Internal fail-closed fault. It is never visible to interpreted handlers. */
    private static final class CFault extends RuntimeException {
        CFault(String message) { super(message); }
    }

    /** Immutable method metadata and sealed KBX3 program emitted by the injector. */
    public static final class CMethod {
        public final byte[] cipher;
        public final byte[] wrappedKey;
        public final byte[] nonce;
        public final byte[] tag;
        public final String owner;
        public final String name;
        public final String desc;
        public final int maxLocals;
        public final int maxStack;
        public final int argCount;
        public final int retSort;
        public final int[] argSorts;
        public final int registerCount;
        public final int seed;
        volatile Class<?> ownerClass;
        volatile String ownerInternalName;
        volatile MethodHandles.Lookup ownerLookup;
        volatile Class<?> ownerLookupClass;
        volatile HeteroVmpRuntime.HeteroMethod linkContext;

        public CMethod(byte[] cipher, byte[] wrappedKey, byte[] nonce, byte[] tag,
                        String owner, String name, String desc,
                        int maxLocals, int maxStack, int argCount, int retSort,
                        int[] argSorts, int registerCount) {
            this(cipher, wrappedKey, nonce, tag, owner, name, desc,
                    maxLocals, maxStack, argCount, retSort, argSorts, registerCount, 0);
        }

        public CMethod(byte[] cipher, byte[] wrappedKey, byte[] nonce, byte[] tag,
                        String owner, String name, String desc,
                        int maxLocals, int maxStack, int argCount, int retSort,
                        int[] argSorts, int registerCount, int seed) {
            if (cipher == null || wrappedKey == null || nonce == null || tag == null
                    || owner == null || name == null || desc == null || argSorts == null) {
                throw new IllegalArgumentException("CMethod metadata must not be null");
            }
            if (cipher.length < CONTAINER_HEADER_BYTES || wrappedKey.length == 0) {
                throw new IllegalArgumentException("CMethod cipher/key shape invalid");
            }
            if (nonce.length != 12 || tag.length != 16) {
                throw new IllegalArgumentException("CMethod nonce/tag length invalid");
            }
            if (owner.isEmpty() || name.isEmpty() || desc.isEmpty() || !validMethodDesc(desc)) {
                throw new IllegalArgumentException("CMethod owner/name/descriptor invalid");
            }
            if (maxLocals < 0 || maxStack < 0 || maxLocals > MAX_REGISTERS || maxStack > MAX_REGISTERS) {
                throw new IllegalArgumentException("CMethod frame dimensions invalid");
            }
            long expected = (long) maxLocals + maxStack + SCRATCH_REGISTERS;
            if (expected > MAX_REGISTERS || registerCount != (int) expected) {
                throw new IllegalArgumentException("CMethod registerCount does not match frame dimensions");
            }
            int[] parsed = parseMethodDescriptor(desc);
            int parsedArgs = parsed.length - 1;
            if (argCount < 0 || argCount != parsedArgs || argSorts.length != parsedArgs) {
                throw new IllegalArgumentException("CMethod argument count invalid");
            }
            if (retSort != parsed[parsedArgs]) {
                throw new IllegalArgumentException("CMethod return sort disagrees with descriptor");
            }
            for (int i = 0; i < argSorts.length; i++) {
                if (argSorts[i] < 1 || argSorts[i] > 10) {
                    throw new IllegalArgumentException("CMethod argument sort out of range");
                }
                if (argSorts[i] != parsed[i]) {
                    throw new IllegalArgumentException("CMethod argument sort disagrees with descriptor at " + i);
                }
            }
            this.cipher = cipher.clone();
            this.wrappedKey = wrappedKey.clone();
            this.nonce = nonce.clone();
            this.tag = tag.clone();
            this.owner = owner;
            this.name = name;
            this.desc = desc;
            this.maxLocals = maxLocals;
            this.maxStack = maxStack;
            this.argCount = argCount;
            this.retSort = retSort;
            this.argSorts = argSorts.clone();
            this.registerCount = registerCount;
            this.seed = seed;
        }
    }

    /** Attach the heterogeneous runtime invocation context used by VmLinkBridge. */
    public static void bindLinkContext(CMethod m, HeteroVmpRuntime.HeteroMethod context) {
        if (m == null) throw new NullPointerException("method");
        m.linkContext = context;
    }

    public static void bindOwner(CMethod m, Class<?> owner) {
        if (m == null || owner == null) throw new NullPointerException("method/owner");
        m.ownerClass = owner;
    }

    /** Records the obfuscated internal name used for MethodHandles lookup. */
    public static void bindOwnerName(CMethod m, String internalName) {
        if (m == null) throw new NullPointerException("method");
        if (internalName == null || internalName.isEmpty()) throw new IllegalArgumentException("owner name");
        m.ownerInternalName = internalName;
    }

    /** Binds a lookup created by the stub's own class, preserving its module/package authority. */
    public static void bindOwnerLookup(CMethod m, MethodHandles.Lookup lookup, Class<?> owner) {
        if (m == null || lookup == null || owner == null) throw new NullPointerException("method/lookup/owner");
        m.ownerLookup = lookup;
        m.ownerLookupClass = owner;
    }

    /** AAD binds all sealed-program metadata, including register frame dimensions. */
    public static byte[] buildAad(String owner, String name, String desc,
                                  int registerCount, int maxLocals, int maxStack,
                                  int argCount, int retSort, int[] argSorts, int seed) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(MAGIC);
            d.writeInt(VERSION);
            d.writeInt(AAD_DOMAIN);
            d.writeInt(seed);
            writeString(d, owner);
            writeString(d, name);
            writeString(d, desc);
            d.writeInt(registerCount);
            d.writeInt(maxLocals);
            d.writeInt(maxStack);
            d.writeInt(argCount);
            d.writeInt(retSort);
            d.writeInt(argSorts == null ? -1 : argSorts.length);
            if (argSorts != null) for (int s : argSorts) d.writeInt(s);
            d.flush();
            return bo.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void writeString(DataOutputStream d, String s) throws IOException {
        if (s == null) { d.writeInt(-1); return; }
        byte[] b = s.getBytes(StandardCharsets.UTF_8);
        d.writeInt(b.length);
        d.write(b);
    }

    public static Object execute(CMethod m, Object instance, Object[] args) throws Throwable {
        if (m == null) throw new NullPointerException("method");
        if (args == null) args = new Object[0];
        if (args.length != m.argSorts.length) throw new CFault("argument count mismatch");
        ClassLoader loader = m.ownerClass != null
                ? m.ownerClass.getClassLoader() : Thread.currentThread().getContextClassLoader();
        if (loader == null) loader = ClassLoader.getSystemClassLoader();
        CProgram p = decrypt(m, loader);
        int physical = (m.registerCount + 1) & ~1;
        int[] tags = new int[physical];
        long[] raw = new long[physical];
        Object[] refs = new Object[physical];
        CRegs r = new CRegs(tags, raw, refs, m.registerCount, m.seed);

        int local = 0;
        if (instance != null) {
            if (local >= m.maxLocals) throw new CFault("no local register for receiver");
            r.setRef(local++, instance);
        }
        for (int i = 0; i < args.length; i++) {
            int sort = m.argSorts[i];
            int cat = isCat2Sort(sort) ? 2 : 1;
            if (local + cat > m.maxLocals) throw new CFault("argument exceeds maxLocals");
            putArgument(r, local, sort, args[i]);
            local += cat;
        }
        if (local > m.maxLocals) throw new CFault("arguments overflow local registers");

        int pc = 0;
        int[] dataflowQueue = new int[64];
        int dataflowCursor = 0;
        try {
            while (true) {
                if (pc < 0 || pc >= p.endIndex) throw new CFault("VM-C pc out of range: " + pc);
                int base = pc * 6;
                int op = p.rec[base];
                int dst = p.rec[base + 1];
                int srcA = p.rec[base + 2];
                int srcB = p.rec[base + 3];
                int imm = p.rec[base + 4];
                int aux = p.rec[base + 5];
                int opPc = pc;
                pc++;
                try {
                    dataflowCursor = (dataflowCursor + 1) & 63;
                    dataflowQueue[dataflowCursor] = op;
                    int dispatch = dataflowQueue[dataflowCursor];
                    switch (dispatch) {
                        case NOP: break;
                        case ACONST_NULL: r.setRef(dst, null); break;
                        case ICONST: r.setInt(dst, imm); break;
                        case LCONST: r.setLong(dst, ((long) imm << 32) | (srcA & 0xffffffffL)); break;
                        case FCONST: r.setFloatBits(dst, imm); break;
                        case DCONST: r.setDoubleBits(dst, ((long) imm << 32) | (srcA & 0xffffffffL)); break;
                        case STRING: r.setRef(dst, p.cp[imm].substring(2)); break;
                        case CLASS: r.setRef(dst, resolveClassRef(p, imm, loader)); break;
                        case MOVE: r.move(dst, srcA, false); break;
                        case MOVE_WIDE: r.move(dst, srcA, true); break;

                        case ILOAD: r.copyTyped(dst, srcA, TAG_INT); break;
                        case FLOAD: r.copyTyped(dst, srcA, TAG_FLOAT); break;
                        case ALOAD: r.copyTyped(dst, srcA, TAG_REF); break;
                        case LLOAD: r.copyTyped(dst, srcA, TAG_LONG); break;
                        case DLOAD: r.copyTyped(dst, srcA, TAG_DOUBLE); break;
                        case ISTORE: r.copyTyped(dst, srcA, TAG_INT); break;
                        case FSTORE: r.copyTyped(dst, srcA, TAG_FLOAT); break;
                        case ASTORE: r.copyTyped(dst, srcA, TAG_REF); break;
                        case LSTORE: r.copyTyped(dst, srcA, TAG_LONG); break;
                        case DSTORE: r.copyTyped(dst, srcA, TAG_DOUBLE); break;
                        case IINC: r.setInt(dst, r.requireInt(dst) + imm); break;

                        case IADD: r.setInt(dst, r.requireInt(srcA) + r.requireInt(srcB)); break;
                        case ISUB: r.setInt(dst, r.requireInt(srcA) - r.requireInt(srcB)); break;
                        case IMUL: r.setInt(dst, r.requireInt(srcA) * r.requireInt(srcB)); break;
                        case IDIV: r.setInt(dst, r.requireInt(srcA) / r.requireInt(srcB)); break;
                        case IREM: r.setInt(dst, r.requireInt(srcA) % r.requireInt(srcB)); break;
                        case INEG: r.setInt(dst, -r.requireInt(srcA)); break;
                        case ISHL: r.setInt(dst, r.requireInt(srcA) << (r.requireInt(srcB) & 31)); break;
                        case ISHR: r.setInt(dst, r.requireInt(srcA) >> (r.requireInt(srcB) & 31)); break;
                        case IUSHR: r.setInt(dst, r.requireInt(srcA) >>> (r.requireInt(srcB) & 31)); break;
                        case IAND: r.setInt(dst, r.requireInt(srcA) & r.requireInt(srcB)); break;
                        case IOR: r.setInt(dst, r.requireInt(srcA) | r.requireInt(srcB)); break;
                        case IXOR: r.setInt(dst, r.requireInt(srcA) ^ r.requireInt(srcB)); break;
                        case I2L: r.setLong(dst, (long) r.requireInt(srcA)); break;
                        case I2F: r.setFloat(dst, (float) r.requireInt(srcA)); break;
                        case I2D: r.setDouble(dst, (double) r.requireInt(srcA)); break;
                        case L2I: r.setInt(dst, (int) r.requireLong(srcA)); break;
                        case L2F: r.setFloat(dst, (float) r.requireLong(srcA)); break;
                        case L2D: r.setDouble(dst, (double) r.requireLong(srcA)); break;
                        case F2I: r.setInt(dst, (int) r.requireFloat(srcA)); break;
                        case F2L: r.setLong(dst, (long) r.requireFloat(srcA)); break;
                        case F2D: r.setDouble(dst, (double) r.requireFloat(srcA)); break;
                        case D2I: r.setInt(dst, (int) r.requireDouble(srcA)); break;
                        case D2L: r.setLong(dst, (long) r.requireDouble(srcA)); break;
                        case D2F: r.setFloat(dst, (float) r.requireDouble(srcA)); break;
                        case I2B: r.setInt(dst, (byte) r.requireInt(srcA)); break;
                        case I2C: r.setInt(dst, (char) r.requireInt(srcA)); break;
                        case I2S: r.setInt(dst, (short) r.requireInt(srcA)); break;

                        case LADD: r.setLong(dst, r.requireLong(srcA) + r.requireLong(srcB)); break;
                        case LSUB: r.setLong(dst, r.requireLong(srcA) - r.requireLong(srcB)); break;
                        case LMUL: r.setLong(dst, r.requireLong(srcA) * r.requireLong(srcB)); break;
                        case LDIV: r.setLong(dst, r.requireLong(srcA) / r.requireLong(srcB)); break;
                        case LREM: r.setLong(dst, r.requireLong(srcA) % r.requireLong(srcB)); break;
                        case LNEG: r.setLong(dst, -r.requireLong(srcA)); break;
                        case LSHL: r.setLong(dst, r.requireLong(srcA) << (r.requireInt(srcB) & 63)); break;
                        case LSHR: r.setLong(dst, r.requireLong(srcA) >> (r.requireInt(srcB) & 63)); break;
                        case LUSHR: r.setLong(dst, r.requireLong(srcA) >>> (r.requireInt(srcB) & 63)); break;
                        case LAND: r.setLong(dst, r.requireLong(srcA) & r.requireLong(srcB)); break;
                        case LOR: r.setLong(dst, r.requireLong(srcA) | r.requireLong(srcB)); break;
                        case LXOR: r.setLong(dst, r.requireLong(srcA) ^ r.requireLong(srcB)); break;
                        case LCMP: {
                            long a = r.requireLong(srcA), b = r.requireLong(srcB);
                            r.setInt(dst, a < b ? -1 : (a > b ? 1 : 0));
                            break;
                        }

                        case FADD: r.setFloat(dst, r.requireFloat(srcA) + r.requireFloat(srcB)); break;
                        case FSUB: r.setFloat(dst, r.requireFloat(srcA) - r.requireFloat(srcB)); break;
                        case FMUL: r.setFloat(dst, r.requireFloat(srcA) * r.requireFloat(srcB)); break;
                        case FDIV: r.setFloat(dst, r.requireFloat(srcA) / r.requireFloat(srcB)); break;
                        case FREM: r.setFloat(dst, r.requireFloat(srcA) % r.requireFloat(srcB)); break;
                        case FNEG: r.setFloat(dst, -r.requireFloat(srcA)); break;
                        case DADD: r.setDouble(dst, r.requireDouble(srcA) + r.requireDouble(srcB)); break;
                        case DSUB: r.setDouble(dst, r.requireDouble(srcA) - r.requireDouble(srcB)); break;
                        case DMUL: r.setDouble(dst, r.requireDouble(srcA) * r.requireDouble(srcB)); break;
                        case DDIV: r.setDouble(dst, r.requireDouble(srcA) / r.requireDouble(srcB)); break;
                        case DREM: r.setDouble(dst, r.requireDouble(srcA) % r.requireDouble(srcB)); break;
                        case DNEG: r.setDouble(dst, -r.requireDouble(srcA)); break;
                        case FCMPL: case FCMPG: {
                            float a = r.requireFloat(srcA), b = r.requireFloat(srcB);
                            int cmp = a < b ? -1 : (a > b ? 1 : (a == b ? 0 : (op == FCMPL ? -1 : 1)));
                            r.setInt(dst, cmp);
                            break;
                        }
                        case DCMPL: case DCMPG: {
                            double a = r.requireDouble(srcA), b = r.requireDouble(srcB);
                            int cmp = a < b ? -1 : (a > b ? 1 : (a == b ? 0 : (op == DCMPL ? -1 : 1)));
                            r.setInt(dst, cmp);
                            break;
                        }

                        case GETSTATIC: {
                            CResolvedField rf = resolveField(p, imm, loader);
                            initialize(rf.field.getDeclaringClass());
                            writeReflect(r, dst, rf.field.getType(), rf.field.get(null));
                            break;
                        }
                        case PUTSTATIC: {
                            CResolvedField rf = resolveField(p, imm, loader);
                            initialize(rf.field.getDeclaringClass());
                            Object v = toField(rf.field.getType(), readForClass(r, srcA, rf.field.getType()));
                            rf.field.set(null, v);
                            break;
                        }
                        case GETFIELD: {
                            Object obj = r.requireRef(srcA);
                            if (obj == null) throw new NullPointerException("getfield");
                            CResolvedField rf = resolveField(p, imm, loader);
                            writeReflect(r, dst, rf.field.getType(), rf.field.get(obj));
                            break;
                        }
                        case PUTFIELD: {
                            Object obj = r.requireRef(srcA);
                            if (obj == null) throw new NullPointerException("putfield");
                            CResolvedField rf = resolveField(p, imm, loader);
                            Object v = toField(rf.field.getType(), readForClass(r, srcB, rf.field.getType()));
                            rf.field.set(obj, v);
                            break;
                        }
                        case INVOKEDYNAMIC: {
                            if (srcA != 0) throw new CFault("VM-C INVOKEDYNAMIC receiver must be zero");
                            String encoded = p.cp[imm].substring(2);
                            String meta;
                            try {
                                meta = new String(java.util.Base64.getDecoder().decode(encoded),
                                        java.nio.charset.StandardCharsets.UTF_8);
                            } catch (IllegalArgumentException e) {
                                throw new CFault("VM-C INVOKEDYNAMIC metadata invalid");
                            }
                            String[] fields = meta.split("\u001f", -1);
                            if (fields.length < 10) throw new CFault("VM-C INVOKEDYNAMIC metadata truncated");
                            String siteDesc = fields[6];
                            int[] sorts = parseMethodDescriptor(siteDesc);
                            int argc = sorts.length - 1;
                            Object[] callArgs = new Object[argc];
                            int off = 0;
                            for (int i = 0; i < argc; i++) {
                                int sort = sorts[i];
                                int r0 = srcB + off;
                                switch (sort) {
                                    case 1: callArgs[i] = r.requireInt(r0) != 0; off++; break;
                                    case 2: callArgs[i] = (char) r.requireInt(r0); off++; break;
                                    case 3: callArgs[i] = (byte) r.requireInt(r0); off++; break;
                                    case 4: callArgs[i] = (short) r.requireInt(r0); off++; break;
                                    case 5: callArgs[i] = r.requireInt(r0); off++; break;
                                    case 6: callArgs[i] = r.requireFloat(r0); off++; break;
                                    case 7: callArgs[i] = r.requireLong(r0); off += 2; break;
                                    case 8: callArgs[i] = r.requireDouble(r0); off += 2; break;
                                    default: callArgs[i] = r.requireRef(r0); off++; break;
                                }
                            }
                            if (off != aux) throw new CFault("VM-C INVOKEDYNAMIC argument width mismatch");
                            Object result;
                            try {
                                result = com.kbox.runtime.JnicIndy.invoke(meta, callArgs);
                            } catch (InvocationTargetException ite) {
                                throw ite.getTargetException();
                            }
                            int ret = sorts[argc];
                            if (ret != 0) writeBySort(r, dst, ret, result);
                            break;
                        }                        case INVOKEVIRTUAL: case INVOKEINTERFACE: case INVOKESTATIC: case INVOKESPECIAL: {
                            String spec = p.cp[imm].substring(2);
                            if (op == INVOKEVIRTUAL && spec.startsWith("[")) {
                                invokeArrayClone(r, dst, srcA, spec, aux);
                                break;
                            }
                            if (op == INVOKESPECIAL) {
                                invokeSpecial(m, p, imm, r, dst, srcA, srcB, aux, loader);
                                break;
                            }
                            CMethodRef mr = resolveCall(p, imm, loader);
                            Class<?>[] pt = mr.method.getParameterTypes();
                            Object[] callArgs = new Object[pt.length];
                            int off = 0;
                            for (int i = 0; i < pt.length; i++) {
                                callArgs[i] = toField(pt[i], readForClass(r, srcB + off, pt[i]));
                                off += catOf(pt[i]);
                            }
                            if (off != aux) throw new CFault("call argument width mismatch");
                            Object recv = null;
                            if (op != INVOKESTATIC) {
                                recv = r.requireRef(srcA);
                                if (recv == null) throw new NullPointerException("invoke " + mr.method.getName());
                                if (!mr.owner.isInstance(recv)) throw new CFault("receiver type mismatch for " + mr.owner.getName());
                            } else {
                                initialize(mr.owner);
                            }
                            String[] cq = spec.split("\u0000", -1);
                            Object result = VmLinkBridge.invoke(m.owner, m.name, m.desc, m.linkContext,
                                    op, mr.owner, cq.length == 3 ? cq[1] : mr.method.getName(),
                                    cq.length == 3 ? cq[2] : "", recv, callArgs);
                            if (result == VmLinkBridge.NOT_HANDLED) {
                                if (op == INVOKESTATIC) initialize(mr.method.getDeclaringClass());
                                try {
                                    result = mr.method.invoke(recv, callArgs);
                                } catch (InvocationTargetException ite) {
                                    throw unwrap(ite);
                                }
                            }
                            if (mr.method.getReturnType() != void.class) {
                                writeReflect(r, dst, mr.method.getReturnType(), result);
                            }
                            break;
                        }
                        case NEW: {
                            Class<?> target = resolveClassRef(p, imm, loader);
                            // JVM NEW triggers class initialization before any
                            // constructor arguments are evaluated. Preserve that
                            // observable <clinit> ordering here.
                            initialize(target);
                            // The JVM verifier guarantees a NEW object is passed to a
                            // matching <init> before use. Capture its class in an
                            // allocation token; CONSTRUCTOR materializes it exactly once.
                            r.setRef(dst, new CAlloc(target));
                            break;
                        }
                        case CONSTRUCTOR: {
                            CSemanticConstructor c = resolveConstructor(p, imm, loader);
                            Object[] callArgs = readConstructorArgs(r, c.parameterTypes, srcB, aux);
                            Object placeholder = r.requireRef(srcA);
                            if (placeholder == null) throw new CFault("VM-C constructor placeholder null");
                            if (!(placeholder instanceof CAlloc)) throw new CFault("VM-C constructor receiver is not NEW token");
                            CAlloc alloc = (CAlloc) placeholder;
                            if (!alloc.type.getName().equals(c.ownerInternalName.replace('/', '.'))) {
                                throw new CFault("VM-C constructor receiver type mismatch");
                            }
                            Object created;
                            try {
                                created = c.ctor.newInstance(callArgs);
                            } catch (InvocationTargetException ite) {
                                throw unwrap(ite);
                            }
                            if (r.replaceRefs(placeholder, created) == 0) {
                                throw new CFault("VM-C constructor produced no materialized receiver");
                            }
                            break;
                        }
                        case NEWARRAY: {
                            int len = r.requireInt(srcA);
                            if (len < 0) throw new NegativeArraySizeException(String.valueOf(len));
                            r.setRef(dst, newPrimitiveArray(imm, len));
                            break;
                        }
                        case ANEWARRAY: {
                            int len = r.requireInt(srcA);
                            if (len < 0) throw new NegativeArraySizeException(String.valueOf(len));
                            r.setRef(dst, Array.newInstance(resolveClassRef(p, imm, loader), len));
                            break;
                        }
                        case ARRAYLENGTH: {
                            Object array = r.requireRef(srcA);
                            if (array == null) throw new NullPointerException("arraylength");
                            if (!array.getClass().isArray()) throw new CFault("arraylength on non-array");
                            r.setInt(dst, Array.getLength(array));
                            break;
                        }
                        case CHECKCAST: {
                            Object value = r.requireRef(srcA);
                            Class<?> target = resolveClassRef(p, imm, loader);
                            if (value != null && !target.isInstance(value)) {
                                throw new ClassCastException(value.getClass().getName() + " cannot be cast to " + target.getName());
                            }
                            r.setRef(dst, value);
                            break;
                        }
                        case INSTANCEOF: {
                            Object value = r.requireRef(srcA);
                            Class<?> target = resolveClassRef(p, imm, loader);
                            r.setInt(dst, value != null && target.isInstance(value) ? 1 : 0);
                            break;
                        }
                        case NEWARRAY_DIM2: {
                            int first = r.requireInt(srcA);
                            int second = r.requireInt(srcB);
                            if (first < 0) throw new NegativeArraySizeException(String.valueOf(first));
                            if (second < 0) throw new NegativeArraySizeException(String.valueOf(second));
                            Class<?> component = imm == -1
                                    ? resolveClassRef(p, aux, loader) : primitiveArrayClass(imm);
                            r.setRef(dst, Array.newInstance(component, first, second));
                            break;
                        }
                        case AALOAD: {
                            Object array = r.requireRef(srcA);
                            if (array == null) throw new NullPointerException("aaload");
                            if (!(array instanceof Object[])) throw new CFault("aaload on non-reference array");
                            int index = r.requireInt(srcB);
                            r.setRef(dst, Array.get(array, index));
                            break;
                        }
                        case AASTORE: {
                            Object array = r.requireRef(srcA);
                            if (array == null) throw new NullPointerException("aastore");
                            if (!(array instanceof Object[])) throw new CFault("aastore on non-reference array");
                            int index = r.requireInt(srcB);
                            Array.set(array, index, r.requireRef(imm));
                            break;
                        }
                        case BALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("baload");
                            if (array instanceof boolean[]) r.setInt(dst, ((boolean[]) array)[index] ? 1 : 0);
                            else if (array instanceof byte[]) r.setInt(dst, (int) ((byte[]) array)[index]);
                            else throw new CFault("baload array type mismatch");
                            break;
                        }
                        case BASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            int value = r.requireInt(imm);
                            if (array == null) throw new NullPointerException("bastore");
                            if (array instanceof boolean[]) ((boolean[]) array)[index] = (value & 1) != 0;
                            else if (array instanceof byte[]) ((byte[]) array)[index] = (byte) value;
                            else throw new CFault("bastore array type mismatch");
                            break;
                        }
                        case CALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("caload");
                            if (!(array instanceof char[])) throw new CFault("caload array type mismatch");
                            r.setInt(dst, (int) ((char[]) array)[index]);
                            break;
                        }
                        case CASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            int value = r.requireInt(imm);
                            if (array == null) throw new NullPointerException("castore");
                            if (!(array instanceof char[])) throw new CFault("castore array type mismatch");
                            ((char[]) array)[index] = (char) value;
                            break;
                        }
                        case SALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("saload");
                            if (!(array instanceof short[])) throw new CFault("saload array type mismatch");
                            r.setInt(dst, (int) ((short[]) array)[index]);
                            break;
                        }
                        case SASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            int value = r.requireInt(imm);
                            if (array == null) throw new NullPointerException("sastore");
                            if (!(array instanceof short[])) throw new CFault("sastore array type mismatch");
                            ((short[]) array)[index] = (short) value;
                            break;
                        }
                        case IALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("iaload");
                            if (!(array instanceof int[])) throw new CFault("iaload array type mismatch");
                            r.setInt(dst, ((int[]) array)[index]);
                            break;
                        }
                        case IASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            int value = r.requireInt(imm);
                            if (array == null) throw new NullPointerException("iastore");
                            if (!(array instanceof int[])) throw new CFault("iastore array type mismatch");
                            ((int[]) array)[index] = value;
                            break;
                        }
                        case LALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("laload");
                            if (!(array instanceof long[])) throw new CFault("laload array type mismatch");
                            r.setLong(dst, ((long[]) array)[index]);
                            break;
                        }
                        case LASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            long value = r.requireLong(imm);
                            if (array == null) throw new NullPointerException("lastore");
                            if (!(array instanceof long[])) throw new CFault("lastore array type mismatch");
                            ((long[]) array)[index] = value;
                            break;
                        }
                        case FALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("faload");
                            if (!(array instanceof float[])) throw new CFault("faload array type mismatch");
                            r.setFloat(dst, ((float[]) array)[index]);
                            break;
                        }
                        case FASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            float value = r.requireFloat(imm);
                            if (array == null) throw new NullPointerException("fastore");
                            if (!(array instanceof float[])) throw new CFault("fastore array type mismatch");
                            ((float[]) array)[index] = value;
                            break;
                        }
                        case DALOAD: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            if (array == null) throw new NullPointerException("daload");
                            if (!(array instanceof double[])) throw new CFault("daload array type mismatch");
                            r.setDouble(dst, ((double[]) array)[index]);
                            break;
                        }
                        case DASTORE: {
                            Object array = r.requireRef(srcA);
                            int index = r.requireInt(srcB);
                            double value = r.requireDouble(imm);
                            if (array == null) throw new NullPointerException("dastore");
                            if (!(array instanceof double[])) throw new CFault("dastore array type mismatch");
                            ((double[]) array)[index] = value;
                            break;
                        }

                        case IFEQ: if (r.requireInt(srcA) == 0) pc = aux; break;
                        case IFNE: if (r.requireInt(srcA) != 0) pc = aux; break;
                        case IFLT: if (r.requireInt(srcA) < 0) pc = aux; break;
                        case IFGE: if (r.requireInt(srcA) >= 0) pc = aux; break;
                        case IFGT: if (r.requireInt(srcA) > 0) pc = aux; break;
                        case IFLE: if (r.requireInt(srcA) <= 0) pc = aux; break;
                        case IF_ICMPEQ: if (r.requireInt(srcA) == r.requireInt(srcB)) pc = aux; break;
                        case IF_ICMPNE: if (r.requireInt(srcA) != r.requireInt(srcB)) pc = aux; break;
                        case IF_ICMPLT: if (r.requireInt(srcA) < r.requireInt(srcB)) pc = aux; break;
                        case IF_ICMPGE: if (r.requireInt(srcA) >= r.requireInt(srcB)) pc = aux; break;
                        case IF_ICMPGT: if (r.requireInt(srcA) > r.requireInt(srcB)) pc = aux; break;
                        case IF_ICMPLE: if (r.requireInt(srcA) <= r.requireInt(srcB)) pc = aux; break;
                        case IF_ACMPEQ: if (r.requireRef(srcA) == r.requireRef(srcB)) pc = aux; break;
                        case IF_ACMPNE: if (r.requireRef(srcA) != r.requireRef(srcB)) pc = aux; break;
                        case IFNULL: if (r.requireRef(srcA) == null) pc = aux; break;
                        case IFNONNULL: if (r.requireRef(srcA) != null) pc = aux; break;
                        case GOTO: pc = aux; break;

                        case ATHROW: {
                            Object thrown = r.requireRef(srcA);
                            if (thrown == null) throw new NullPointerException("athrow null");
                            if (!(thrown instanceof Throwable)) throw new CFault("athrow on non-Throwable");
                            throw (Throwable) thrown;
                        }
                        case IRETURN: return coerceReturnInt(r.requireInt(srcA), m.retSort);
                        case LRETURN: {
                            if (m.retSort != 7) throw new CFault("LRETURN return sort mismatch " + m.retSort);
                            return Long.valueOf(r.requireLong(srcA));
                        }
                        case FRETURN: {
                            if (m.retSort != 6) throw new CFault("FRETURN return sort mismatch " + m.retSort);
                            return Float.valueOf(r.requireFloat(srcA));
                        }
                        case DRETURN: {
                            if (m.retSort != 8) throw new CFault("DRETURN return sort mismatch " + m.retSort);
                            return Double.valueOf(r.requireDouble(srcA));
                        }
                        case ARETURN: {
                            if (m.retSort != 9 && m.retSort != 10) throw new CFault("ARETURN return sort mismatch " + m.retSort);
                            return r.requireRef(srcA);
                        }
                        case RETURN: {
                            if (m.retSort != 0) throw new CFault("RETURN return sort mismatch " + m.retSort);
                            return null;
                        }
                        case END: throw new CFault("VM-C execution fell into END marker");
                        default: throw new CFault("unknown VM-C opcode 0x" + Integer.toHexString(op));
                    }
                } catch (CFault f) {
                    throw f;
                } catch (Throwable t) {
                    Throwable unwrapped = unwrap(t);
                    if (unwrapped instanceof CFault) throw unwrapped;
                    if (unwrapped instanceof VirtualMachineError) throw unwrapped;
                    CHandler handler = findHandler(p, opPc, unwrapped, loader);
                    if (handler == null) throw unwrapped;
                    r.clearFrom(m.maxLocals);
                    r.setRef(handler.exceptionRegister, unwrapped);
                    pc = handler.handlerPc;
                }
            }
        } finally {
            Arrays.fill(tags, 0);
            Arrays.fill(raw, 0L);
            Arrays.fill(refs, null);
        }
    }

    // ---------------- typed register file ----------------
    private static final class CRegs {
        private final int[] tags;
        private final long[] raw;
        private final Object[] refs;
        private final int logicalCount;
        private final int seed;
        private final int pairCount;
        private final int pairShift;
        private final boolean reversePairs;

        CRegs(int[] tags, long[] raw, Object[] refs, int logicalCount, int seed) {
            if (logicalCount < 0 || tags.length < logicalCount || raw.length != tags.length
                    || refs.length != tags.length) {
                throw new CFault("VM-C physical register layout invalid");
            }
            this.tags = tags; this.raw = raw; this.refs = refs;
            this.logicalCount = logicalCount;
            this.seed = seed;
            this.pairCount = Math.max(1, (logicalCount + 1) >>> 1);
            this.pairShift = (int) ((mix64((long) seed ^ ((long) AAD_DOMAIN << 1)) >>> 32)
                    % (long) pairCount);
            this.reversePairs = ((seed ^ AAD_DOMAIN) & 1) != 0;
        }

        private int slot(int reg) {
            if (reg < 0 || reg >= logicalCount) {
                throw new CFault("VM-C register out of range: " + reg);
            }
            int pair = reg >>> 1;
            int mapped = reversePairs ? (pairCount - 1 - pair)
                    : (pair + pairShift) % pairCount;
            long h = mix64((long) seed ^ ((long) AAD_DOMAIN << 32)
                    ^ ((long) pair * 0x9E3779B97F4A7C15L) ^ (long) 3);
            int swap = (int) ((h >>> 63) & 1L);
            return (mapped << 1) + ((reg & 1) ^ swap);
        }

        private void check(int reg) {
            if (reg < 0 || reg >= logicalCount) {
                throw new CFault("VM-C register out of range: " + reg);
            }
        }

        private void clearSlot(int reg) {
            int p = slot(reg);
            tags[p] = TAG_NONE; raw[p] = 0L; refs[p] = null;
        }

        int replaceRefs(Object from, Object to) {
            int count = 0;
            for (int i = 0; i < tags.length; i++) {
                if (tags[i] == TAG_REF && refs[i] == from) { refs[i] = to; count++; }
            }
            return count;
        }

        void setInt(int reg, int value) {
            int p = slot(reg); clearSlot(reg); tags[p] = TAG_INT; raw[p] = value;
        }
        void setFloatBits(int reg, int bits) {
            int p = slot(reg); clearSlot(reg); tags[p] = TAG_FLOAT; raw[p] = bits;
        }
        void setFloat(int reg, float value) { setFloatBits(reg, Float.floatToRawIntBits(value)); }
        void setLong(int reg, long value) {
            check(reg);
            if (reg + 1 >= logicalCount) throw new CFault("VM-C wide register overflow: " + reg);
            int p0 = slot(reg), p1 = slot(reg + 1);
            clearSlot(reg); clearSlot(reg + 1);
            tags[p0] = TAG_LONG; raw[p0] = value;
            if (p1 == p0) throw new CFault("VM-C physical wide alias");
        }
        void setDoubleBits(int reg, long bits) {
            check(reg);
            if (reg + 1 >= logicalCount) throw new CFault("VM-C wide register overflow: " + reg);
            int p0 = slot(reg), p1 = slot(reg + 1);
            clearSlot(reg); clearSlot(reg + 1);
            tags[p0] = TAG_DOUBLE; raw[p0] = bits;
            if (p1 == p0) throw new CFault("VM-C physical wide alias");
        }
        void setDouble(int reg, double value) { setDoubleBits(reg, Double.doubleToRawLongBits(value)); }
        void setRef(int reg, Object value) {
            int p = slot(reg); clearSlot(reg); tags[p] = TAG_REF; refs[p] = value;
        }

        int requireInt(int reg) {
            int p = slot(reg); if (tags[p] != TAG_INT) throw new CFault("VM-C register " + reg + " is not INT");
            return (int) raw[p];
        }
        float requireFloat(int reg) {
            int p = slot(reg); if (tags[p] != TAG_FLOAT) throw new CFault("VM-C register " + reg + " is not FLOAT");
            return Float.intBitsToFloat((int) raw[p]);
        }
        long requireLong(int reg) {
            check(reg);
            if (reg + 1 >= logicalCount) throw new CFault("VM-C register " + reg + " is not LONG");
            int p0 = slot(reg), p1 = slot(reg + 1);
            if (tags[p0] != TAG_LONG || tags[p1] != TAG_NONE) {
                throw new CFault("VM-C register " + reg + " is not LONG");
            }
            return raw[p0];
        }
        double requireDouble(int reg) {
            check(reg);
            if (reg + 1 >= logicalCount) throw new CFault("VM-C register " + reg + " is not DOUBLE");
            int p0 = slot(reg), p1 = slot(reg + 1);
            if (tags[p0] != TAG_DOUBLE || tags[p1] != TAG_NONE) {
                throw new CFault("VM-C register " + reg + " is not DOUBLE");
            }
            return Double.longBitsToDouble(raw[p0]);
        }
        Object requireRef(int reg) {
            int p = slot(reg); if (tags[p] != TAG_REF) throw new CFault("VM-C register " + reg + " is not REF");
            return refs[p];
        }

        void copyTyped(int dst, int src, int tag) {
            check(dst); check(src);
            if (tag == TAG_LONG) {
                long value = requireLong(src); setLong(dst, value);
            } else if (tag == TAG_DOUBLE) {
                long value = Double.doubleToRawLongBits(requireDouble(src)); setDoubleBits(dst, value);
            } else if (tag == TAG_INT) {
                setInt(dst, requireInt(src));
            } else if (tag == TAG_FLOAT) {
                setFloatBits(dst, Float.floatToRawIntBits(requireFloat(src)));
            } else if (tag == TAG_REF) {
                setRef(dst, requireRef(src));
            } else {
                throw new CFault("VM-C invalid typed copy tag " + tag);
            }
        }

        void move(int dst, int src, boolean wide) {
            check(dst); check(src);
            if (wide) {
                if (src + 1 >= logicalCount || dst + 1 >= logicalCount) {
                    throw new CFault("VM-C wide move overflow");
                }
                int sp = slot(src);
                int tag = tags[sp];
                if (tag == TAG_LONG) { setLong(dst, requireLong(src)); }
                else if (tag == TAG_DOUBLE) { setDoubleBits(dst, Double.doubleToRawLongBits(requireDouble(src))); }
                else throw new CFault("VM-C MOVE_WIDE source is not category-2");
                return;
            }
            int sp = slot(src);
            int tag = tags[sp];
            long value = raw[sp];
            Object ref = refs[sp];
            if (tag == TAG_INT || tag == TAG_FLOAT) {
                int dp = slot(dst); clearSlot(dst); tags[dp] = tag; raw[dp] = value;
            } else if (tag == TAG_REF) {
                setRef(dst, ref);
            } else {
                throw new CFault("VM-C MOVE source is not category-1");
            }
        }

        void clearFrom(int start) {
            if (start < 0 || start > logicalCount) {
                throw new CFault("VM-C clear range invalid: " + start);
            }
            for (int i = start; i < logicalCount; i++) clearSlot(i);
        }
    }

    // ---------------- validated program model ----------------
    private static final class CHandler {
        final int start, end, handlerPc, catchCp, exceptionRegister;
        CHandler(int start, int end, int handlerPc, int catchCp, int exceptionRegister) {
            this.start = start; this.end = end; this.handlerPc = handlerPc;
            this.catchCp = catchCp; this.exceptionRegister = exceptionRegister;
        }
    }
    private static final class CProgram {
        int[] rec;
        int endIndex;
        String[] cp;
        CHandler[] ex;
    }
    private static final class CResolvedField {
        final Field field;
        CResolvedField(Field field) { this.field = field; }
    }
    private static final class CMethodRef {
        final Class<?> owner;
        final Method method;
        final java.lang.reflect.Constructor<?> constructor;
        CMethodRef(Class<?> owner, Method method) { this.owner = owner; this.method = method; this.constructor = null; }
        CMethodRef(Class<?> owner, java.lang.reflect.Constructor<?> constructor) { this.owner = owner; this.method = null; this.constructor = constructor; }
        Class<?>[] getParameterTypes() { return method != null ? method.getParameterTypes() : constructor.getParameterTypes(); }
    }

    private static final class CCompiled {
        final CProgram program;
        final byte[] key;
        CCompiled(CProgram program, byte[] key) { this.program = program; this.key = key; }
    }

    // ---------------- decryption, parsing and eager validation ----------------
    private static CProgram decrypt(CMethod m, ClassLoader loader) {
        try {
            byte[] key = HardwareKeyRing.aesGcmDecrypt(HardwareKeyRing.vmpMaster(), m.wrappedKey);
            if (key == null || key.length != 32) throw new CFault("VM-C key unwrap failed");
            try {
                byte[] aad = buildAad(m.owner, m.name, m.desc, m.registerCount,
                        m.maxLocals, m.maxStack, m.argCount, m.retSort, m.argSorts, m.seed);
                byte[] cipher = m.cipher;
                if (cipher.length < CONTAINER_HEADER_BYTES) throw new CFault("VM-C container truncated");
                byte[] plain = new byte[cipher.length];
                boolean ok = ChaCha20Poly1305.open(key, m.nonce, aad, 0, aad.length,
                        cipher, 0, cipher.length, m.tag, 0, plain, 0);
                if (!ok) throw new CFault("VM-C AEAD authentication failed");
                try {
                    return parseAndValidate(plain, m, loader);
                } finally {
                    Arrays.fill(plain, (byte) 0);
                }
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } catch (CFault f) {
            throw f;
        } catch (Throwable t) {
            throw new CFault("VM-C decode failed: " + t);
        }
    }

    private static CProgram parseAndValidate(byte[] data, CMethod m, ClassLoader loader) {
        if (data.length < CONTAINER_HEADER_BYTES) throw new CFault("VM-C container header truncated");
        ByteBuffer h = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int cmagic = h.getInt(0), cver = h.getInt(4), payloadLen = h.getInt(8), cflags = h.getInt(12);
        int cpLen = h.getInt(16), exCount = h.getInt(20), exLen = h.getInt(24), reserved = h.getInt(28);
        int crossRecords = h.getInt(32), crossRegisters = h.getInt(36);
        int crossLocals = h.getInt(40), crossStack = h.getInt(44);
        if (cmagic != CONTAINER_MAGIC || cver != VERSION) throw new CFault("VM-C container magic/version invalid");
        if (cflags != 0 || reserved != 0) throw new CFault("VM-C container flags/reserved invalid");
        if (payloadLen < HEADER_BYTES + RECORD_BYTES || cpLen < 4 || exLen < 0 || exCount < 0) {
            throw new CFault("VM-C section length invalid");
        }
        if (exCount > MAX_EXCEPTIONS || (long) exCount * 24L != exLen) {
            throw new CFault("VM-C exception section length mismatch");
        }
        long total = (long) CONTAINER_HEADER_BYTES + payloadLen + cpLen + exLen;
        if (total != data.length) throw new CFault("VM-C container length mismatch");
        int payloadOff = CONTAINER_HEADER_BYTES;
        int cpOff = payloadOff + payloadLen;
        int exOff = cpOff + cpLen;

        // 32-byte program header: magic, version, count, flags, crc, registers, locals, stack.
        int magic = h.getInt(payloadOff), version = h.getInt(payloadOff + 4);
        int count = h.getInt(payloadOff + 8), flags = h.getInt(payloadOff + 12), crc = h.getInt(payloadOff + 16);
        int registerCount = h.getInt(payloadOff + 20), maxLocals = h.getInt(payloadOff + 24), maxStack = h.getInt(payloadOff + 28);
        if (magic != MAGIC || version != VERSION || flags != 0) throw new CFault("VM-C program header invalid");
        if (count <= 1 || count > MAX_RECORDS) throw new CFault("VM-C record count invalid");
        long expectedPayload = (long) HEADER_BYTES + (long) count * RECORD_BYTES;
        if (expectedPayload != payloadLen) throw new CFault("VM-C program payload length mismatch");
        if (maxLocals != m.maxLocals || maxStack != m.maxStack || registerCount != m.registerCount
                || (long) maxLocals + maxStack + SCRATCH_REGISTERS != registerCount) {
            throw new CFault("VM-C program frame metadata mismatch");
        }
        if (crossRecords != count || crossRegisters != registerCount
                || crossLocals != maxLocals || crossStack != maxStack) {
            throw new CFault("VM-C container cross-check metadata mismatch");
        }
        CRC32 c32 = new CRC32();
        c32.update(data, payloadOff + HEADER_BYTES, count * RECORD_BYTES);
        if ((int) c32.getValue() != crc) throw new CFault("VM-C program CRC mismatch");

        int[] rec = new int[count * 6];
        ByteBuffer rb = ByteBuffer.wrap(data, payloadOff + HEADER_BYTES, count * RECORD_BYTES)
                .order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < rec.length; i++) rec[i] = rb.getInt();
        for (int i = 0; i < count; i++) {
            int base = i * 6;
            int logical = logicalOpcode(rec[base], m.seed, i);
            rec[base] = logical;
            for (int field = 1; field <= 5; field++) {
                rec[base + field] = logicalOperand(rec[base + field], logical,
                        m.seed, i, field);
            }
        }
        CProgram p = new CProgram();
        p.rec = rec;
        p.endIndex = count - 1;
        int endBase = p.endIndex * 6;
        if (rec[endBase] != END || rec[endBase + 1] != 0 || rec[endBase + 2] != 0
                || rec[endBase + 3] != 0 || rec[endBase + 4] != 0 || rec[endBase + 5] != 0) {
            throw new CFault("VM-C END marker invalid");
        }
        for (int i = 0; i < p.endIndex; i++) {
            if (rec[i * 6] == END) throw new CFault("VM-C END marker before final record at " + i);
        }

        // Typed constant pool. Section layout: count, then [kind, len, strict UTF-8 bytes].
        int cpCount = h.getInt(cpOff);
        if (cpCount < 0 || cpCount > MAX_CP) throw new CFault("VM-C CP count invalid");
        int pos = cpOff + 4;
        int cpEnd = cpOff + cpLen;
        CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        p.cp = new String[cpCount];
        for (int i = 0; i < cpCount; i++) {
            if (pos + 8 > cpEnd) throw new CFault("VM-C CP truncated at index " + i);
            int kind = readInt(data, pos); pos += 4;
            int n = readInt(data, pos); pos += 4;
            if (n < 0 || pos + (long) n > cpEnd) throw new CFault("VM-C CP string length invalid at index " + i);
            String s;
            try {
                s = dec.reset().decode(ByteBuffer.wrap(data, pos, n)).toString();
            } catch (CharacterCodingException e) {
                throw new CFault("VM-C CP UTF-8 malformed at index " + i);
            }
            pos += n;
            if (s.isEmpty() && kind != 1) throw new CFault("VM-C CP entry empty at index " + i);
            if (kind == 1) p.cp[i] = "S:" + s;
            else if (kind == 2) p.cp[i] = "C:" + s;
            else if (kind == 3) p.cp[i] = "M:" + s;
            else if (kind == 4) p.cp[i] = "I:" + s;
            else throw new CFault("VM-C CP kind invalid at index " + i);
            if (kind != 1) validateCpPayload(kind, s, i);
        }
        if (pos != cpEnd) throw new CFault("VM-C CP section length mismatch");

        // Exception table: 24-byte rows [start, end, handler, catchCp, exceptionRegister, flags].
        CHandler[] handlers = new CHandler[exCount];
        int epos = exOff;
        for (int i = 0; i < exCount; i++) {
            if (epos + 24 > exOff + exLen) throw new CFault("VM-C exception section truncated");
            int s0 = readInt(data, epos);
            int e0 = readInt(data, epos + 4);
            int hand = readInt(data, epos + 8);
            int catchCp = readInt(data, epos + 12);
            int exReg = readInt(data, epos + 16);
            int rflags = readInt(data, epos + 20);
            epos += 24;
            if (s0 < 0 || e0 < s0 || e0 > p.endIndex || hand < 0 || hand >= p.endIndex) {
                throw new CFault("VM-C exception range invalid at row " + i);
            }
            if (exReg != m.maxLocals || rflags != 0) {
                throw new CFault("VM-C exception register/flags invalid at row " + i);
            }
            if (catchCp != -1) {
                if (catchCp < 0 || catchCp >= cpCount || p.cp[catchCp].charAt(0) != 'C') {
                    throw new CFault("VM-C exception catch CP invalid at row " + i);
                }
            }
            handlers[i] = new CHandler(s0, e0, hand, catchCp, exReg);
        }
        if (epos != exOff + exLen) throw new CFault("VM-C exception section trailing bytes");
        p.ex = handlers;

        for (int i = 0; i < p.endIndex; i++) validateRecord(rec, i, p, m);
        return p;
    }

    private static int readInt(byte[] data, int off) {
        if (off < 0 || off + 4 > data.length) throw new CFault("VM-C data truncated");
        return (data[off] & 0xff) | ((data[off + 1] & 0xff) << 8)
                | ((data[off + 2] & 0xff) << 16) | ((data[off + 3] & 0xff) << 24);
    }
    private static void ensure(boolean condition, String message) {
        if (!condition) throw new CFault(message);
    }

    private static void validateCpPayload(int kind, String s, int index) {
        if (kind == 2) {
            if (!validInternalNameOrDescriptor(s)) throw new CFault("VM-C class CP invalid at index " + index);
            return;
        }
        if (kind == 4) {
            try {
                String meta = new String(java.util.Base64.getDecoder().decode(s),
                        java.nio.charset.StandardCharsets.UTF_8);
                String[] f = meta.split("\u001f", -1);
                if (f.length < 10) throw new CFault("VM-C indy metadata truncated at index " + index);
            } catch (IllegalArgumentException e) {
                throw new CFault("VM-C indy metadata base64 invalid at index " + index);
            }
            return;
        }
        String[] q = s.split("\u0000", -1);
        if (q.length != 3) throw new CFault("VM-C member CP shape invalid at index " + index);
        String owner = q[0];
        if (!validInternalName(owner) && !validFieldDesc(owner)) {
            throw new CFault("VM-C member CP owner invalid at index " + index);
        }
        String name = q[1];
        if (name.isEmpty() || !validMemberName(name)) {
            throw new CFault("VM-C member CP name invalid at index " + index);
        }
        String desc = q[2];
        if (desc.startsWith("(")) {
            if (!validMethodDesc(desc)) throw new CFault("VM-C method descriptor invalid at index " + index);
        } else if (!validFieldDesc(desc)) {
            throw new CFault("VM-C field descriptor invalid at index " + index);
        }
    }

    private static boolean validMemberName(String n) {
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            if (c == '.' || c == ';' || c == '[' || c == '/' || c == '\u0000') return false;
        }
        return true;
    }
    private static boolean validInternalName(String n) {
        if (n == null || n.isEmpty() || n.length() > 65535) return false;
        if (n.indexOf('.') >= 0 || n.indexOf(';') >= 0 || n.indexOf('[') >= 0
                || n.indexOf(' ') >= 0 || n.indexOf('\t') >= 0 || n.indexOf('\r') >= 0
                || n.indexOf('\n') >= 0 || n.indexOf('\u0000') >= 0) return false;
        if (n.indexOf("//") >= 0 || n.startsWith("/") || n.endsWith("/")) return false;
        for (String part : n.split("/", -1)) if (part.isEmpty()) return false;
        return true;
    }
    private static boolean validInternalNameOrDescriptor(String s) {
        if (s == null || s.isEmpty()) return false;
        if (s.startsWith("[")) return validFieldDesc(s);
        if (s.startsWith("L") && s.endsWith(";")) return validFieldDesc(s);
        if (s.length() == 1 && "ZBCSIJFD".indexOf(s.charAt(0)) >= 0) return true;
        return validInternalName(s);
    }
    private static boolean validFieldDesc(String d) {
        if (d == null || d.isEmpty()) return false;
        int i = 0;
        while (i < d.length() && d.charAt(i) == '[') i++;
        if (i > 255 || i >= d.length()) return false;
        char c = d.charAt(i);
        if ("ZBCSIJFD".indexOf(c) >= 0) return i + 1 == d.length();
        if (c != 'L' || !d.endsWith(";") || d.length() <= i + 2) return false;
        return validInternalName(d.substring(i + 1, d.length() - 1));
    }
    private static boolean validMethodDesc(String d) {
        if (d == null || d.isEmpty() || d.charAt(0) != '(') return false;
        int i = 1;
        while (i < d.length() && d.charAt(i) != ')') {
            int start = i;
            while (i < d.length() && d.charAt(i) == '[') i++;
            if (i >= d.length()) return false;
            char c = d.charAt(i);
            if ("ZBCSIJFD".indexOf(c) >= 0) i++;
            else if (c == 'L') {
                int semi = d.indexOf(';', i + 1);
                if (semi < 0) return false;
                if (!validInternalName(d.substring(i + 1, semi))) return false;
                i = semi + 1;
            } else return false;
            if (i - start > 255) return false;
        }
        if (i >= d.length() || d.charAt(i) != ')') return false;
        i++;
        if (i == d.length() - 1 && d.charAt(i) == 'V') return true;
        return validFieldDesc(d.substring(i));
    }

    private static void validateRecord(int[] rec, int i, CProgram p, CMethod m) {
        int b = i * 6;
        int op = rec[b], dst = rec[b + 1], srcA = rec[b + 2], srcB = rec[b + 3], imm = rec[b + 4], aux = rec[b + 5];
        switch (op) {
            case NOP:
                mustBeZero(i, "NOP", dst, srcA, srcB, imm, aux);
                return;
            case ACONST_NULL:
                reg(dst, m, i); mustBeZero(i, "ACONST_NULL unused operand", srcA, srcB, imm, aux);
                return;
            case ICONST: case FCONST:
                reg(dst, m, i); mustBeZero(i, "const unused operand", srcA, srcB, aux);
                return;
            case LCONST: case DCONST:
                wideReg(dst, m, i); mustBeZero(i, "wide const unused operand", srcB, aux);
                return;
            case STRING: case CLASS: {
                reg(dst, m, i);
                cp(m, p, imm, op == STRING ? 'S' : 'C', i, "constant");
                mustBeZero(i, "constant unused operand", srcA, srcB, aux);
                return;
            }
            case MOVE:
                reg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "MOVE unused operand", srcB, imm, aux);
                return;
            case MOVE_WIDE:
                wideReg(dst, m, i); wideReg(srcA, m, i);
                mustBeZero(i, "MOVE_WIDE unused operand", srcB, imm, aux);
                return;
            case ILOAD: case FLOAD: case ALOAD: case ISTORE: case FSTORE: case ASTORE:
                reg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "cat1 load/store unused operand", srcB, imm, aux);
                return;
            case LLOAD: case DLOAD: case LSTORE: case DSTORE:
                wideReg(dst, m, i); wideReg(srcA, m, i);
                mustBeZero(i, "wide load/store unused operand", srcB, imm, aux);
                return;
            case IINC:
                reg(dst, m, i); reg(srcA, m, i);
                if (dst != srcA) throw new CFault("VM-C IINC dst/srcA must match at record " + i);
                mustBeZero(i, "IINC unused operand", srcB, aux);
                return;
            case INEG: case FNEG: case I2B: case I2C: case I2S:
                reg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "unary operand", srcB, aux);
                return;
            case LNEG: case DNEG:
                wideReg(dst, m, i); wideReg(srcA, m, i);
                mustBeZero(i, "wide unary operand", srcB, aux);
                return;
            case I2L: case I2D:
                wideReg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case I2F:
                reg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case L2I: case L2F: case D2I: case D2F:
                reg(dst, m, i); wideReg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case L2D: case D2L:
                wideReg(dst, m, i); wideReg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case F2I: case F2D:
                if (op == F2D) wideReg(dst, m, i); else reg(dst, m, i);
                reg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case F2L:
                wideReg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "conversion operand", srcB, aux);
                return;
            case IADD: case ISUB: case IMUL: case IDIV: case IREM:
            case ISHL: case ISHR: case IUSHR: case IAND: case IOR: case IXOR:
            case FADD: case FSUB: case FMUL: case FDIV: case FREM:
                reg(dst, m, i); reg(srcA, m, i); reg(srcB, m, i);
                zero(i, "binary int/float aux", aux);
                return;
            case LADD: case LSUB: case LMUL: case LDIV: case LREM:
            case LAND: case LOR: case LXOR:
                wideReg(dst, m, i); wideReg(srcA, m, i); wideReg(srcB, m, i);
                zero(i, "long binary aux", aux);
                return;
            case LSHL: case LSHR: case LUSHR:
                wideReg(dst, m, i); wideReg(srcA, m, i); reg(srcB, m, i);
                zero(i, "long shift aux", aux);
                return;
            case LCMP:
                reg(dst, m, i); wideReg(srcA, m, i); wideReg(srcB, m, i);
                zero(i, "LCMP aux", aux);
                return;
            case DADD: case DSUB: case DMUL: case DDIV: case DREM:
                wideReg(dst, m, i); wideReg(srcA, m, i); wideReg(srcB, m, i);
                zero(i, "double binary aux", aux);
                return;
            case FCMPL: case FCMPG:
                reg(dst, m, i); reg(srcA, m, i); reg(srcB, m, i);
                zero(i, "float compare aux", aux);
                return;
            case DCMPL: case DCMPG:
                reg(dst, m, i); wideReg(srcA, m, i); wideReg(srcB, m, i);
                zero(i, "double compare aux", aux);
                return;
            case GETSTATIC: {
                String desc = member(m, p, imm, i, true);
                checkStoreWidth(dst, desc, m, i, "GETSTATIC");
                mustBeZero(i, "GETSTATIC unused operand", srcA, srcB, aux);
                return;
            }
            case PUTSTATIC: {
                String desc = member(m, p, imm, i, true);
                checkLoadWidth(srcA, desc, m, i, "PUTSTATIC");
                mustBeZero(i, "PUTSTATIC unused operand", dst, srcB, aux);
                return;
            }
            case GETFIELD: {
                String desc = member(m, p, imm, i, true);
                reg(dst, m, i);
                checkStoreWidth(dst, desc, m, i, "GETFIELD");
                reg(srcA, m, i);
                mustBeZero(i, "GETFIELD unused operand", srcB, aux);
                return;
            }
            case PUTFIELD: {
                String desc = member(m, p, imm, i, true);
                reg(srcA, m, i);
                checkLoadWidth(srcB, desc, m, i, "PUTFIELD");
                mustBeZero(i, "PUTFIELD unused operand", dst, aux);
                return;
            }
            case INVOKEDYNAMIC: {
                if (srcA != 0) throw new CFault("VM-C INVOKEDYNAMIC receiver must be zero at record " + i);
                cp(m, p, imm, 'I', i, "INVOKEDYNAMIC metadata");
                // Decode and validate site descriptor/length without executing it.
                String encoded = p.cp[imm].substring(2);
                String meta;
                try {
                    meta = new String(java.util.Base64.getDecoder().decode(encoded),
                            java.nio.charset.StandardCharsets.UTF_8);
                } catch (IllegalArgumentException e) {
                    throw new CFault("VM-C INVOKEDYNAMIC base64 invalid at record " + i);
                }
                String[] fields = meta.split("\u001f", -1);
                if (fields.length < 10) throw new CFault("VM-C INVOKEDYNAMIC metadata truncated at record " + i);
                String siteDesc = fields[6];
                int[] sorts = parseMethodDescriptor(siteDesc);
                int slots = 0;
                for (int k = 0; k < sorts.length - 1; k++) slots += (sorts[k] == 7 || sorts[k] == 8) ? 2 : 1;
                if (slots != aux) throw new CFault("VM-C INVOKEDYNAMIC aux width mismatch at record " + i);
                if (aux == 0) zero(i, "INVOKEDYNAMIC base with no args", srcB);
                else {
                    reg(srcB, m, i);
                    if ((long) srcB + aux > m.registerCount) throw new CFault("VM-C INVOKEDYNAMIC arg overflow at record " + i);
                }
                int ret = sorts[sorts.length - 1];
                if (ret == 0) zero(i, "void INVOKEDYNAMIC dst", dst);
                else if (ret == 7 || ret == 8) wideReg(dst, m, i);
                else reg(dst, m, i);
                return;
            }            case INVOKEVIRTUAL: case INVOKESTATIC: case INVOKEINTERFACE: case INVOKESPECIAL: {
                String[] q = memberParts(p, imm, i);
                String desc = q[2];
                if (!desc.startsWith("(")) throw new CFault("VM-C INVOKE references non-method CP at record " + i);
                if (q[1].equals("<init>") || q[1].equals("<clinit>")) {
                    throw new CFault("VM-C constructor invocation unsupported at record " + i);
                }
                int argsSlots = methodArgSlots(desc, i);
                zero(i, "INVOKE aux width mismatch", aux == argsSlots ? 0 : 1);
                if (op == INVOKESTATIC) {
                    zero(i, "INVOKESTATIC receiver must be zero", srcA);
                } else {
                    reg(srcA, m, i);
                }
                if (aux == 0) {
                    zero(i, "INVOKE arg base with no args", srcB);
                } else {
                    reg(srcB, m, i);
                    if ((long) srcB + aux > m.registerCount) {
                        throw new CFault("VM-C INVOKE argument range overflow at record " + i);
                    }
                }
                char r = desc.charAt(desc.indexOf(')') + 1);
                if (r == 'V') zero(i, "void INVOKE destination", dst);
                else if (r == 'J' || r == 'D') wideReg(dst, m, i);
                else reg(dst, m, i);
                return;
            }
            case NEW:
                reg(dst, m, i);
                cp(m, p, imm, 'C', i, "NEW class");
                mustBeZero(i, "NEW unused operand", srcA, srcB, aux);
                return;
            case CONSTRUCTOR:
                zero(i, "CONSTRUCTOR dst", dst);
                reg(srcA, m, i);
                cp(m, p, imm, 'M', i, "CONSTRUCTOR");
                if (aux == 0) {
                    zero(i, "CONSTRUCTOR arg base", srcB);
                } else {
                    reg(srcB, m, i);
                    if ((long) srcB + aux > m.registerCount) throw new CFault("VM-C CONSTRUCTOR arg overflow at record " + i);
                }
                return;
            case NEWARRAY:
                reg(dst, m, i); reg(srcA, m, i);
                if (imm < 4 || imm > 11) throw new CFault("VM-C NEWARRAY type invalid at record " + i);
                mustBeZero(i, "NEWARRAY unused operand", srcB, aux);
                return;
            case ANEWARRAY:
                reg(dst, m, i); reg(srcA, m, i);
                cp(m, p, imm, 'C', i, "ANEWARRAY class");
                mustBeZero(i, "ANEWARRAY unused operand", srcB, aux);
                return;
            case ARRAYLENGTH:
                reg(dst, m, i); reg(srcA, m, i);
                mustBeZero(i, "ARRAYLENGTH unused operand", srcB, imm, aux);
                return;
            case CHECKCAST: case INSTANCEOF:
                reg(dst, m, i); reg(srcA, m, i);
                cp(m, p, imm, 'C', i, "type check class");
                mustBeZero(i, "type check unused operand", srcB, aux);
                return;
            case NEWARRAY_DIM2:
                reg(dst, m, i); reg(srcA, m, i); reg(srcB, m, i);
                if (imm >= 4 && imm <= 11) {
                    zero(i, "primitive NEWARRAY_DIM2 aux must be zero", aux);
                } else if (imm == -1) {
                    cp(m, p, aux, 'C', i, "NEWARRAY_DIM2 component");
                } else {
                    throw new CFault("VM-C NEWARRAY_DIM2 type invalid at record " + i);
                }
                return;
            case AALOAD: case BALOAD: case CALOAD: case SALOAD: case IALOAD: case FALOAD:
                reg(dst, m, i); reg(srcA, m, i); reg(srcB, m, i);
                mustBeZero(i, "array load unused operand", imm, aux);
                return;
            case LALOAD: case DALOAD:
                wideReg(dst, m, i); reg(srcA, m, i); reg(srcB, m, i);
                mustBeZero(i, "wide array load unused operand", imm, aux);
                return;
            case AASTORE: case BASTORE: case CASTORE: case SASTORE: case IASTORE: case FASTORE:
                zero(i, "array store dst must be zero", dst);
                reg(srcA, m, i); reg(srcB, m, i); reg(imm, m, i);
                zero(i, "array store aux", aux);
                return;
            case LASTORE: case DASTORE:
                zero(i, "wide array store dst must be zero", dst);
                reg(srcA, m, i); reg(srcB, m, i); wideReg(imm, m, i);
                zero(i, "wide array store aux", aux);
                return;
            case GOTO:
                mustBeZero(i, "GOTO unused operand", dst, srcA, srcB, imm);
                branchTarget(aux, p, i);
                return;
            case IFEQ: case IFNE: case IFLT: case IFGE: case IFGT: case IFLE:
            case IFNULL: case IFNONNULL:
                zero(i, "branch dst", dst); reg(srcA, m, i);
                mustBeZero(i, "branch unused operand", srcB, imm);
                branchTarget(aux, p, i);
                return;
            case IF_ICMPEQ: case IF_ICMPNE: case IF_ICMPLT: case IF_ICMPGE:
            case IF_ICMPGT: case IF_ICMPLE: case IF_ACMPEQ: case IF_ACMPNE:
                zero(i, "binary branch dst", dst);
                reg(srcA, m, i); reg(srcB, m, i);
                zero(i, "binary branch imm", imm);
                branchTarget(aux, p, i);
                return;
            case ATHROW:
                zero(i, "ATHROW dst", dst); reg(srcA, m, i);
                mustBeZero(i, "ATHROW unused operand", srcB, imm, aux);
                return;
            case IRETURN:
                reg(srcA, m, i); mustBeZero(i, "IRETURN unused operand", dst, srcB, imm, aux);
                if (m.retSort < 1 || m.retSort > 5) throw new CFault("VM-C IRETURN return sort mismatch at record " + i);
                return;
            case LRETURN:
                wideReg(srcA, m, i); mustBeZero(i, "LRETURN unused operand", dst, srcB, imm, aux);
                if (m.retSort != 7) throw new CFault("VM-C LRETURN return sort mismatch at record " + i);
                return;
            case FRETURN:
                reg(srcA, m, i); mustBeZero(i, "FRETURN unused operand", dst, srcB, imm, aux);
                if (m.retSort != 6) throw new CFault("VM-C FRETURN return sort mismatch at record " + i);
                return;
            case DRETURN:
                wideReg(srcA, m, i); mustBeZero(i, "DRETURN unused operand", dst, srcB, imm, aux);
                if (m.retSort != 8) throw new CFault("VM-C DRETURN return sort mismatch at record " + i);
                return;
            case ARETURN:
                reg(srcA, m, i); mustBeZero(i, "ARETURN unused operand", dst, srcB, imm, aux);
                if (m.retSort != 9 && m.retSort != 10) throw new CFault("VM-C ARETURN return sort mismatch at record " + i);
                return;
            case RETURN:
                mustBeZero(i, "RETURN unused operand", dst, srcA, srcB, imm, aux);
                if (m.retSort != 0) throw new CFault("VM-C RETURN return sort mismatch at record " + i);
                return;
            case END:
                throw new CFault("VM-C END marker before final record at " + i);
            default:
                throw new CFault("VM-C unknown opcode 0x" + Integer.toHexString(op) + " at record " + i);
        }
    }

    private static void reg(int r, CMethod m, int pc) {
        if (r < 0 || r >= m.registerCount) throw new CFault("VM-C register operand out of range at record " + pc + ": " + r);
    }
    private static void wideReg(int r, CMethod m, int pc) {
        if (r < 0 || r + 1 >= m.registerCount) throw new CFault("VM-C wide register operand out of range at record " + pc + ": " + r);
    }
    private static void zero(int record, String what, int value) {
        if (value != 0) throw new CFault("VM-C " + what + " must be zero at record " + record);
    }
    private static void mustBeZero(int record, String what, int... operands) {
        for (int v : operands) if (v != 0) throw new CFault("VM-C " + what + " must be zero at record " + record);
    }
    private static void cp(CMethod m, CProgram p, int idx, char kind, int record, String what) {
        if (idx < 0 || idx >= p.cp.length || p.cp[idx].charAt(0) != kind) {
            throw new CFault("VM-C " + what + " CP invalid at record " + record);
        }
    }
    private static void branchTarget(int target, CProgram p, int record) {
        if (target < 0 || target >= p.endIndex) throw new CFault("VM-C branch target invalid at record " + record + ": " + target);
    }
    private static String[] memberParts(CProgram p, int idx, int record) {
        if (idx < 0 || idx >= p.cp.length || p.cp[idx].charAt(0) != 'M') {
            throw new CFault("VM-C member CP invalid at record " + record);
        }
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        if (q.length != 3) throw new CFault("VM-C member CP malformed at record " + record);
        return q;
    }
    private static String member(CMethod m, CProgram p, int idx, int record, boolean field) {
        String[] q = memberParts(p, idx, record);
        String desc = q[2];
        if (field == desc.startsWith("(")) throw new CFault("VM-C member kind mismatch at record " + record);
        return desc;
    }
    private static void checkStoreWidth(int dst, String desc, CMethod m, int record, String what) {
        char c = desc.charAt(desc.length() - 1);
        if (c == ';' || c == ']') { reg(dst, m, record); return; }
        if (desc.length() == 1 && (c == 'J' || c == 'D')) wideReg(dst, m, record); else reg(dst, m, record);
    }
    private static void checkLoadWidth(int src, String desc, CMethod m, int record, String what) {
        char c = desc.charAt(desc.length() - 1);
        if (desc.length() == 1 && (c == 'J' || c == 'D')) wideReg(src, m, record); else reg(src, m, record);
    }
    private static int methodArgSlots(String desc, int record) {
        int i = 1, slots = 0;
        while (i < desc.length() && desc.charAt(i) != ')') {
            char c = desc.charAt(i);
            if (c == '[') {
                while (i < desc.length() && desc.charAt(i) == '[') i++;
                if (i >= desc.length()) throw new CFault("VM-C malformed method descriptor at record " + record);
                c = desc.charAt(i);
            }
            if (c == 'L') {
                int semi = desc.indexOf(';', i);
                if (semi < 0) throw new CFault("VM-C malformed object descriptor at record " + record);
                i = semi + 1; slots += 1;
            } else if (c == 'J' || c == 'D') {
                i += 1; slots += 2;
            } else if ("ZBCSIF".indexOf(c) >= 0) {
                i += 1; slots += 1;
            } else {
                throw new CFault("VM-C malformed argument descriptor at record " + record);
            }
        }
        if (i >= desc.length() || desc.charAt(i) != ')') throw new CFault("VM-C missing ')' in descriptor at record " + record);
        return slots;
    }

    // ---------------- execution and reflection bridges ----------------
    private static Throwable unwrap(Throwable t) {
        while (t instanceof InvocationTargetException && t.getCause() != null) t = t.getCause();
        return t;
    }

    private static CHandler findHandler(CProgram p, int pc, Throwable t, ClassLoader loader) {
        if (p.ex == null) return null;
        for (CHandler row : p.ex) {
            if (pc >= row.start && pc < row.end) {
                if (row.catchCp == CATCH_ANY) return row;
                Class<?> catchClass = resolveClassRef(p, row.catchCp, loader);
                if (catchClass.isInstance(t)) return row;
            }
        }
        return null;
    }

    private static Object coerceReturnInt(int v, int sort) {
        switch (sort) {
            case 0: throw new CFault("IRETURN return sort mismatch void");
            case 1: return Boolean.valueOf(v != 0);
            case 2: return Character.valueOf((char) v);
            case 3: return Byte.valueOf((byte) v);
            case 4: return Short.valueOf((short) v);
            case 5: return Integer.valueOf(v);
            default: throw new CFault("IRETURN return sort mismatch " + sort);
        }
    }

    private static Object newPrimitiveArray(int code, int len) {
        switch (code) {
            case 4: return new boolean[len];
            case 5: return new char[len];
            case 6: return new float[len];
            case 7: return new double[len];
            case 8: return new byte[len];
            case 9: return new short[len];
            case 10: return new int[len];
            case 11: return new long[len];
            default: throw new CFault("bad array type " + code);
        }
    }

    private static Class<?> primitiveArrayClass(int code) {
        switch (code) {
            case 4: return boolean[].class;
            case 5: return char[].class;
            case 6: return float[].class;
            case 7: return double[].class;
            case 8: return byte[].class;
            case 9: return short[].class;
            case 10: return int[].class;
            case 11: return long[].class;
            default: throw new CFault("bad array type " + code);
        }
    }

    private static Class<?> loadClass(String spec, ClassLoader loader, CProgram p) {
        if (loader == null) loader = ClassLoader.getSystemClassLoader();
        String name = spec;
        if (name.startsWith("[")) {
            try { return classForDescriptor(name, loader); }
            catch (Throwable t) { throw new CFault("class load failed: " + name); }
        }
        if (name.startsWith("L") && name.endsWith(";")) name = name.substring(1, name.length() - 1);
        name = name.replace('/', '.');
        if (name.equals("boolean")) return boolean.class;
        if (name.equals("byte")) return byte.class;
        if (name.equals("char")) return char.class;
        if (name.equals("short")) return short.class;
        if (name.equals("int")) return int.class;
        if (name.equals("long")) return long.class;
        if (name.equals("float")) return float.class;
        if (name.equals("double")) return double.class;
        if (name.equals("void")) return void.class;
        try { return Class.forName(name, false, loader); }
        catch (Throwable t) { throw new CFault("class load failed: " + name); }
    }

    private static Class<?> resolveClassRef(CProgram p, int idx, ClassLoader loader) {
        return loadClass(p.cp[idx].substring(2), loader, p);
    }

    private static Class<?> classForDescriptor(String d, ClassLoader loader) throws ClassNotFoundException {
        if (d.startsWith("[")) return Class.forName(d.replace('/', '.'), false, loader);
        if (d.startsWith("L") && d.endsWith(";")) return Class.forName(d.substring(1, d.length() - 1).replace('/', '.'), false, loader);
        if (d.length() == 1) {
            switch (d.charAt(0)) {
                case 'Z': return boolean.class; case 'B': return byte.class; case 'C': return char.class;
                case 'S': return short.class; case 'I': return int.class; case 'J': return long.class;
                case 'F': return float.class; case 'D': return double.class; case 'V': return void.class;
                default: break;
            }
        }
        return Class.forName(d.replace('/', '.'), false, loader);
    }

    private static void initialize(Class<?> c) throws Throwable {
        ClassLoader cl = c.getClassLoader();
        if (cl == null) cl = ClassLoader.getSystemClassLoader();
        Class.forName(c.getName(), true, cl);
    }

    private static CResolvedField resolveField(CProgram p, int idx, ClassLoader loader) {
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        if (q.length != 3) throw new CFault("VM-C field CP invalid");
        Class<?> owner = loadClass(q[0], loader, p);
        Field f = findField(owner, q[1], q[2]);
        if (f == null) throw new NoSuchFieldError(owner.getName() + "." + q[1] + ":" + q[2]);
        if (!Modifier.isPublic(f.getModifiers()) || !Modifier.isPublic(f.getDeclaringClass().getModifiers())) {
            try { f.setAccessible(true); }
            catch (Throwable t) { throw new CFault("VM-C inaccessible field " + owner.getName() + "." + q[1] + ": " + t.getClass().getSimpleName()); }
        }
        return new CResolvedField(f);
    }

    private static Field findField(Class<?> c, String name, String desc) {
        if (c == null) return null;
        try {
            for (Field f : c.getDeclaredFields()) if (f.getName().equals(name) && descriptorOf(f.getType()).equals(desc)) return f;
        } catch (Throwable ignored) {}
        Field f = findField(c.getSuperclass(), name, desc);
        if (f != null) return f;
        for (Class<?> i : c.getInterfaces()) { f = findField(i, name, desc); if (f != null) return f; }
        return null;
    }

    private static String descriptorOf(Class<?> c) {
        if (c.isArray()) return c.getName().replace('.', '/');
        if (c == boolean.class) return "Z"; if (c == byte.class) return "B"; if (c == char.class) return "C";
        if (c == short.class) return "S"; if (c == int.class) return "I"; if (c == long.class) return "J";
        if (c == float.class) return "F"; if (c == double.class) return "D"; if (c == void.class) return "V";
        return "L" + c.getName().replace('.', '/') + ";";
    }

    private static void invokeSpecial(CMethod m, CProgram p, int idx, CRegs r,
                                      int dst, int srcA, int srcB, int aux,
                                      ClassLoader loader) throws Throwable {
        CMethodRef mr = resolveCall(p, idx, loader);
        if ("<init>".equals(mr.method.getName()) || "<clinit>".equals(mr.method.getName())) {
            throw new CFault("VM-C special constructor invocation unsupported");
        }
        Class<?>[] pt = mr.method.getParameterTypes();
        Object[] callArgs = new Object[pt.length];
        int off = 0;
        for (int i = 0; i < pt.length; i++) {
            callArgs[i] = toField(pt[i], readForClass(r, srcB + off, pt[i]));
            off += catOf(pt[i]);
        }
        if (off != aux) throw new CFault("VM-C special-call argument width mismatch");
        Object recv = r.requireRef(srcA);
        if (recv == null) throw new NullPointerException("invoke " + mr.method.getName());
        String[] spq = p.cp[idx].substring(2).split("\u0000", -1);
        Object linked = VmLinkBridge.invoke(m.owner, m.name, m.desc, m.linkContext,
                INVOKESPECIAL, mr.owner, spq.length == 3 ? spq[1] : mr.method.getName(),
                spq.length == 3 ? spq[2] : "", recv, callArgs);
        if (linked != VmLinkBridge.NOT_HANDLED) {
            if (mr.method.getReturnType() != void.class) {
                writeReflect(r, dst, mr.method.getReturnType(), linked);
            }
            return;
        }
        Class<?> caller;
        MethodHandles.Lookup lookup = m.ownerLookup;
        if (lookup != null && m.ownerLookupClass != null) {
            caller = m.ownerLookupClass;
        } else {
            if (m.ownerInternalName != null) {
                caller = loadClass(m.ownerInternalName, loader, p);
            } else {
                caller = m.ownerClass != null ? m.ownerClass : loadClass(m.owner, loader, p);
            }
            try {
                lookup = MethodHandles.lookup().in(caller);
            } catch (Throwable t) {
                throw new CFault("VM-C invokeSpecial caller lookup failed for " + caller.getName()
                        + ": " + t.getClass().getSimpleName());
            }
        }
        Class<?> owner = mr.owner;
        if (!owner.isInstance(recv)) {
            throw new CFault("receiver type mismatch for " + owner.getName());
        }
        MethodHandle mh;
        try {
            MethodType mt = MethodType.methodType(mr.method.getReturnType(), pt);
            mh = lookup.findSpecial(owner, mr.method.getName(), mt, caller);
        } catch (Throwable t) {
            throw new CFault("VM-C invokeSpecial lookup failed for " + owner.getName()
                    + "." + mr.method.getName() + ": " + t.getClass().getSimpleName());
        }
        Object[] all = new Object[callArgs.length + 1];
        all[0] = recv;
        System.arraycopy(callArgs, 0, all, 1, callArgs.length);
        Object result = mh.invokeWithArguments(all);
        if (mr.method.getReturnType() != void.class) {
            writeReflect(r, dst, mr.method.getReturnType(), result);
        }
    }

    private static final class CAlloc {
        final Class<?> type;
        CAlloc(Class<?> type) { this.type = type; }
    }

    private static final class CSemanticConstructor {
        final Class<?> owner;
        final String ownerInternalName;
        final java.lang.reflect.Constructor<?> ctor;
        final Class<?>[] parameterTypes;
        CSemanticConstructor(Class<?> owner, String ownerInternalName,
                            java.lang.reflect.Constructor<?> ctor) {
            this.owner = owner;
            this.ownerInternalName = ownerInternalName;
            this.ctor = ctor;
            this.parameterTypes = ctor.getParameterTypes();
        }
    }

    private static CSemanticConstructor resolveConstructor(CProgram p, int idx, ClassLoader loader) {
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        if (q.length != 3 || !"<init>".equals(q[1])) throw new CFault("VM-C constructor CP invalid");
        Class<?> owner = loadClass(q[0], loader, p);
        for (java.lang.reflect.Constructor<?> c : owner.getDeclaredConstructors()) {
            if (descriptorOfConstructor(c).equals(q[2])) {
                try { c.setAccessible(true); }
                catch (Throwable t) { throw new CFault("VM-C inaccessible constructor " + q[0] + ": " + t.getClass().getSimpleName()); }
                return new CSemanticConstructor(owner, q[0], c);
            }
        }
        throw new CFault("VM-C constructor not found: " + q[0] + ".<init>" + q[2]);
    }

    private static Object[] readConstructorArgs(CRegs r, Class<?>[] parameterTypes,
                                                int baseReg, int aux) {
        Object[] callArgs = new Object[parameterTypes.length];
        int off = 0;
        for (int k = 0; k < parameterTypes.length; k++) {
            callArgs[k] = toField(parameterTypes[k],
                    readForClass(r, baseReg + off, parameterTypes[k]));
            off += catOf(parameterTypes[k]);
        }
        if (off != aux) throw new CFault("VM-C constructor argument width mismatch");
        return callArgs;
    }

    private static String descriptorOfConstructor(java.lang.reflect.Constructor<?> c) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> t : c.getParameterTypes()) sb.append(descriptorOf(t));
        return sb.append(")V").toString();
    }
    private static CMethodRef resolveCall(CProgram p, int idx, ClassLoader loader) {
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        if (q.length != 3) throw new CFault("VM-C call CP invalid");
        Class<?> owner = loadClass(q[0], loader, p);
        if ("<init>".equals(q[1]) || "<clinit>".equals(q[1])) throw new CFault("VM-C constructor calls are not supported");
        Method m = findMethod(owner, q[1], q[2]);
        if (m == null) throw new NoSuchMethodError(q[0] + "." + q[1] + q[2]);
        if (!Modifier.isPublic(m.getModifiers()) || !Modifier.isPublic(m.getDeclaringClass().getModifiers())) {
            try { m.setAccessible(true); }
            catch (Throwable t) { throw new CFault("VM-C inaccessible method " + owner.getName() + "." + q[1] + ": " + t.getClass().getSimpleName()); }
        }
        return new CMethodRef(owner, m);
    }

    private static Method findMethod(Class<?> c, String name, String desc) {
        if (c == null) return null;
        try {
            for (Method m : c.getDeclaredMethods()) if (m.getName().equals(name) && methodDesc(m).equals(desc)) return m;
        } catch (Throwable ignored) {}
        Method m = findMethod(c.getSuperclass(), name, desc);
        if (m != null) return m;
        for (Class<?> i : c.getInterfaces()) { m = findMethod(i, name, desc); if (m != null) return m; }
        return null;
    }

    private static String methodDesc(Method m) {
        StringBuilder sb = new StringBuilder("(");
        for (Class<?> c : m.getParameterTypes()) sb.append(descriptorOf(c));
        sb.append(')').append(descriptorOf(m.getReturnType()));
        return sb.toString();
    }

    private static boolean isCat2Sort(int s) { return s == 7 || s == 8; }
    private static int catOf(Class<?> c) { return (c == long.class || c == double.class) ? 2 : 1; }

    private static int sortOf(Class<?> c) {
        if (c == boolean.class) return 1;
        if (c == char.class) return 2;
        if (c == byte.class) return 3;
        if (c == short.class) return 4;
        if (c == int.class) return 5;
        if (c == float.class) return 6;
        if (c == long.class) return 7;
        if (c == double.class) return 8;
        if (c.isArray()) return 9;
        if (c == void.class) return 0;
        return 10;
    }

    private static Object toField(Class<?> c, Object v) {
        if (c == boolean.class) return Boolean.valueOf(((Number) v).intValue() != 0);
        if (c == byte.class) return Byte.valueOf((byte) ((Number) v).intValue());
        if (c == char.class) return Character.valueOf((char) ((Number) v).intValue());
        if (c == short.class) return Short.valueOf((short) ((Number) v).intValue());
        if (c == int.class) return Integer.valueOf(((Number) v).intValue());
        if (c == long.class) return Long.valueOf(v instanceof Long ? (Long) v : ((Number) v).longValue());
        if (c == float.class) return Float.valueOf(v instanceof Float ? (Float) v : ((Number) v).floatValue());
        if (c == double.class) return Double.valueOf(v instanceof Double ? (Double) v : ((Number) v).doubleValue());
        return v;
    }

    private static Object readForClass(CRegs r, int reg, Class<?> type) {
        if (type == boolean.class || type == byte.class || type == char.class || type == short.class || type == int.class) {
            return Integer.valueOf(r.requireInt(reg));
        }
        if (type == float.class) return Float.valueOf(r.requireFloat(reg));
        if (type == long.class) return Long.valueOf(r.requireLong(reg));
        if (type == double.class) return Double.valueOf(r.requireDouble(reg));
        return r.requireRef(reg);
    }

    private static void writeBySort(CRegs r, int reg, int sort, Object value) {
        switch (sort) {
            case 1: r.setInt(reg, value != null && ((Boolean) value) ? 1 : 0); return;
            case 2: r.setInt(reg, value != null ? (int) ((Character) value).charValue() : 0); return;
            case 3: r.setInt(reg, value != null ? (int) ((Byte) value).byteValue() : 0); return;
            case 4: r.setInt(reg, value != null ? (int) ((Short) value).shortValue() : 0); return;
            case 5: r.setInt(reg, value != null ? ((Number) value).intValue() : 0); return;
            case 6: r.setFloat(reg, value != null ? ((Number) value).floatValue() : 0f); return;
            case 7: r.setLong(reg, value != null ? ((Number) value).longValue() : 0L); return;
            case 8: r.setDouble(reg, value != null ? ((Number) value).doubleValue() : 0d); return;
            default: r.setRef(reg, value); return;
        }
    }
    private static void writeReflect(CRegs r, int reg, Class<?> type, Object value) {
        if (type == boolean.class) { r.setInt(reg, value == null ? 0 : (((Boolean) value) ? 1 : 0)); return; }
        if (type == byte.class) { r.setInt(reg, value == null ? 0 : ((Byte) value).intValue()); return; }
        if (type == char.class) { r.setInt(reg, value == null ? 0 : ((Character) value).charValue()); return; }
        if (type == short.class) { r.setInt(reg, value == null ? 0 : ((Short) value).intValue()); return; }
        if (type == int.class) { r.setInt(reg, value == null ? 0 : ((Number) value).intValue()); return; }
        if (type == float.class) { r.setFloat(reg, value == null ? 0f : ((Number) value).floatValue()); return; }
        if (type == long.class) { r.setLong(reg, value == null ? 0L : ((Number) value).longValue()); return; }
        if (type == double.class) { r.setDouble(reg, value == null ? 0d : ((Number) value).doubleValue()); return; }
        r.setRef(reg, value);
    }

    private static void putArgument(CRegs r, int reg, int sort, Object value) {
        Object normalized = normalizeArg(value, sort);
        switch (sort) {
            case 1: case 2: case 3: case 4: case 5: r.setInt(reg, ((Integer) normalized).intValue()); return;
            case 6: r.setFloat(reg, ((Float) normalized).floatValue()); return;
            case 7: r.setLong(reg, ((Long) normalized).longValue()); return;
            case 8: r.setDouble(reg, ((Double) normalized).doubleValue()); return;
            case 9: case 10: r.setRef(reg, normalized); return;
            default: throw new CFault("invalid argument sort " + sort);
        }
    }

    private static Object normalizeArg(Object v, int sort) {
        switch (sort) {
            case 1: if (v instanceof Boolean) return ((Boolean) v) ? 1 : 0; break;
            case 2: if (v instanceof Character) return (int) ((Character) v); break;
            case 3: if (v instanceof Byte) return (int) ((Byte) v); break;
            case 4: if (v instanceof Short) return (int) ((Short) v); break;
            case 5: if (v instanceof Integer) return v; break;
            case 6: if (v instanceof Float) return v; break;
            case 7: if (v instanceof Long) return v; break;
            case 8: if (v instanceof Double) return v; break;
            case 9: if (v == null || v.getClass().isArray()) return v; break;
            case 10: if (v == null || !(v.getClass().isArray() || v.getClass().isPrimitive())) return v; break;
            default: throw new CFault("invalid argument sort " + sort);
        }
        throw new CFault("argument value does not match declared sort " + sort + ": " + (v == null ? "null" : v.getClass().getName()));
    }

    private static void invokeArrayClone(CRegs r, int dst, int srcA, String spec, int aux) {
        if (aux != 0) throw new CFault("array clone must not have arguments");
        Object array = r.requireRef(srcA);
        if (array == null) throw new NullPointerException("array clone");
        String[] q = spec.split("\u0000", -1);
        if (!array.getClass().isArray() || q.length != 3 || !q[0].startsWith("[")
                || !q[1].equals("clone")
                || !(q[2].equals("()Ljava/lang/Object;") || q[2].equals("()" + q[0]))) {
            throw new CFault("invalid array clone reference " + spec);
        }
        Object clone = Array.newInstance(array.getClass().getComponentType(), Array.getLength(array));
        System.arraycopy(array, 0, clone, 0, Array.getLength(array));
        r.setRef(dst, clone);
    }

    private static int[] parseMethodDescriptor(String desc) {
        if (desc == null || desc.isEmpty() || desc.charAt(0) != '(') {
            throw new IllegalArgumentException("invalid VM-C method descriptor");
        }
        java.util.ArrayList<Integer> sorts = new java.util.ArrayList<Integer>();
        int i = 1;
        while (i < desc.length() && desc.charAt(i) != ')') {
            int dims = 0;
            while (i < desc.length() && desc.charAt(i) == '[') { dims++; i++; }
            if (i >= desc.length()) throw new IllegalArgumentException("invalid VM-C array descriptor");
            char c = desc.charAt(i);
            int sort;
            if (c == 'L') {
                int semi = desc.indexOf(';', i + 1);
                if (semi < 0) throw new IllegalArgumentException("invalid VM-C object descriptor");
                sort = dims > 0 ? 9 : 10;
                i = semi + 1;
            } else {
                switch (c) {
                    case 'Z': sort = 1; break; case 'C': sort = 2; break; case 'B': sort = 3; break;
                    case 'S': sort = 4; break; case 'I': sort = 5; break; case 'F': sort = 6; break;
                    case 'J': sort = 7; break; case 'D': sort = 8; break;
                    default: throw new IllegalArgumentException("invalid VM-C parameter descriptor: " + c);
                }
                if (dims > 0) sort = 9;
                i++;
            }
            sorts.add(Integer.valueOf(sort));
        }
        if (i >= desc.length() || desc.charAt(i) != ')') throw new IllegalArgumentException("invalid VM-C method descriptor");
        i++;
        if (i >= desc.length()) throw new IllegalArgumentException("invalid VM-C return descriptor");
        int dims = 0;
        while (i < desc.length() && desc.charAt(i) == '[') { dims++; i++; }
        if (i >= desc.length()) throw new IllegalArgumentException("invalid VM-C array return descriptor");
        int ret;
        char r = desc.charAt(i);
        if (r == 'L') {
            int semi = desc.indexOf(';', i + 1);
            if (semi != desc.length() - 1) throw new IllegalArgumentException("invalid VM-C object return descriptor");
            ret = dims > 0 ? 9 : 10;
        } else {
            switch (r) {
                case 'V': ret = 0; break; case 'Z': ret = 1; break; case 'C': ret = 2; break;
                case 'B': ret = 3; break; case 'S': ret = 4; break; case 'I': ret = 5; break;
                case 'F': ret = 6; break; case 'J': ret = 7; break; case 'D': ret = 8; break;
                default: throw new IllegalArgumentException("invalid VM-C return descriptor: " + r);
            }
            if (i != desc.length() - 1) throw new IllegalArgumentException("trailing VM-C return descriptor");
            if (dims > 0) ret = 9;
        }
        int[] out = new int[sorts.size() + 1];
        for (int j = 0; j < sorts.size(); j++) out[j] = sorts.get(j).intValue();
        out[sorts.size()] = ret;
        return out;
    }
}