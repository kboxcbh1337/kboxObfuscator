package com.kbox.runtime;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;

/**
 * NextGen1219 VMP ISA v2 interpreter.
 *
 * <p>Independent from V1: fixed 16-byte records, a 32-byte authenticated
 * container header, explicit category-aware operand cells, record-index
 * branches, validated constant/exception pools and fail-closed execution for
 * object construction and monitors. Instructions whose JVM semantics cannot
 * be reproduced faithfully by this interpreter are rejected instead of being
 * emulated approximately.
 */
public final class VmpInterpreterV2 {
    private VmpInterpreterV2() {}

    public static final int VERSION = 2;
    public static final int MAGIC = 0x4B425632;
    public static final int CONTAINER_MAGIC = 0x4B425832;
    public static final int CONTAINER_HEADER_BYTES = 32;
    public static final int HEADER_BYTES = 20;
    public static final int RECORD_BYTES = 16;

    public static final int NOP = 0x01, ACONST_NULL = 0x02, ICONST = 0x03, LCONST = 0x04,
            FCONST = 0x05, DCONST = 0x06, STRING = 0x07, CLASS = 0x08;
    public static final int ILOAD = 0x10, LLOAD = 0x11, FLOAD = 0x12, DLOAD = 0x13, ALOAD = 0x14,
            ISTORE = 0x18, LSTORE = 0x19, FSTORE = 0x1A, DSTORE = 0x1B, ASTORE = 0x1C, IINC = 0x1D;
    public static final int POP = 0x20, POP2 = 0x21, DUP = 0x22, DUP_X1 = 0x23, DUP_X2 = 0x24,
            DUP2 = 0x25, DUP2_X1 = 0x26, DUP2_X2 = 0x27, SWAP = 0x28;
    public static final int IADD = 0x30, ISUB = 0x31, IMUL = 0x32, IDIV = 0x33, IREM = 0x34,
            INEG = 0x35, ISHL = 0x36, ISHR = 0x37, IUSHR = 0x38, IAND = 0x39, IOR = 0x3A,
            IXOR = 0x3B, I2L = 0x3C, I2F = 0x3D, I2D = 0x3E, L2I = 0x3F, L2F = 0x40,
            L2D = 0x41, F2I = 0x42, F2L = 0x43, F2D = 0x44, D2I = 0x45, D2L = 0x46,
            D2F = 0x47, I2B = 0x48, I2C = 0x49, I2S = 0x4A;
    public static final int LADD = 0x50, LSUB = 0x51, LMUL = 0x52, LDIV = 0x53, LREM = 0x54,
            LNEG = 0x55, LSHL = 0x56, LSHR = 0x57, LUSHR = 0x58, LAND = 0x59, LOR = 0x5A,
            LXOR = 0x5B, LCMP = 0x5C;
    public static final int FADD = 0x60, FSUB = 0x61, FMUL = 0x62, FDIV = 0x63, FREM = 0x64,
            FNEG = 0x65, DADD = 0x66, DSUB = 0x67, DMUL = 0x68, DDIV = 0x69, DREM = 0x6A,
            DNEG = 0x6B, FCMPL = 0x6C, FCMPG = 0x6D, DCMPL = 0x6E, DCMPG = 0x6F;
    public static final int GETSTATIC = 0x70, PUTSTATIC = 0x71, GETFIELD = 0x72, PUTFIELD = 0x73,
            INVOKEVIRTUAL = 0x74, INVOKESPECIAL = 0x75, INVOKESTATIC = 0x76, INVOKEINTERFACE = 0x77,
            NEW = 0x78, NEWARRAY = 0x79, ANEWARRAY = 0x7A, ARRAYLENGTH = 0x7B, CHECKCAST = 0x7C,
            INSTANCEOF = 0x7D, NEWARRAY_DIM2 = 0x7E;
    public static final int AALOAD = 0x80, AASTORE = 0x81, BALOAD = 0x82, BASTORE = 0x83,
            CALOAD = 0x84, CASTORE = 0x85, SALOAD = 0x86, SASTORE = 0x87, IALOAD = 0x88,
            IASTORE = 0x89, LALOAD = 0x8A, LASTORE = 0x8B, FALOAD = 0x8C, FASTORE = 0x8D,
            DALOAD = 0x8E, DASTORE = 0x8F;
    public static final int IFEQ = 0x90, IFNE = 0x91, IFLT = 0x92, IFGE = 0x93, IFGT = 0x94,
            IFLE = 0x95, IF_ICMPEQ = 0x96, IF_ICMPNE = 0x97, IF_ICMPLT = 0x98, IF_ICMPGE = 0x99,
            IF_ICMPGT = 0x9A, IF_ICMPLE = 0x9B, IF_ACMPEQ = 0x9C, IF_ACMPNE = 0x9D,
            IFNULL = 0x9E, IFNONNULL = 0x9F, GOTO = 0xA0;
    public static final int MONITORENTER = 0xB0, MONITOREXIT = 0xB1, ATHROW = 0xB2,
            IRETURN = 0xB3, LRETURN = 0xB4, FRETURN = 0xB5, DRETURN = 0xB6, ARETURN = 0xB7,
            RETURN = 0xB8, END = 0xEF;

    /** Internal fail-closed fault. Never delivered to interpreted exception handlers. */
    private static final class Fault extends RuntimeException {
        Fault(String msg) { super(msg); }
    }

    /** Immutable method descriptor supplied by the injector. */
    public static final class V2Method {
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
        volatile Class<?> ownerClass;

        public V2Method(byte[] cipher, byte[] wrappedKey, byte[] nonce, byte[] tag,
                        String owner, String name, String desc,
                        int maxLocals, int maxStack, int argCount, int retSort, int[] argSorts) {
            if (cipher == null || wrappedKey == null || nonce == null || tag == null
                    || owner == null || name == null || desc == null || argSorts == null) {
                throw new IllegalArgumentException("V2Method metadata must not be null");
            }
            if (nonce.length != 12 || tag.length != 16) throw new IllegalArgumentException("V2Method nonce/tag length invalid");
            if (maxLocals < 0 || maxStack < 0 || argCount < 0 || argSorts.length != argCount) {
                throw new IllegalArgumentException("V2Method frame metadata invalid");
            }
            if (retSort < 0 || retSort > 10) throw new IllegalArgumentException("V2Method return sort invalid");
            for (int s : argSorts) if (s < 1 || s > 10) throw new IllegalArgumentException("V2Method argument sort invalid: " + s);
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
        }
    }

    public static void bindOwner(V2Method m, Class<?> owner) {
        if (m == null || owner == null) throw new NullPointerException("owner");
        m.ownerClass = owner;
    }

    /** AAD binds header metadata; both build and runtime must derive identical bytes. */
    public static byte[] buildAad(String owner, String name, String desc,
                                  int maxLocals, int maxStack, int argCount, int retSort,
                                  int[] argSorts) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bo);
            d.writeInt(MAGIC);
            d.writeInt(VERSION);
            writeString(d, owner);
            writeString(d, name);
            writeString(d, desc);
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

    public static Object execute(V2Method m, Object instance, Object[] args) throws Throwable {
        if (m == null) throw new NullPointerException("method");
        if (args == null) args = new Object[0];
        if (args.length != m.argSorts.length) throw new Fault("argument count mismatch");
        ClassLoader loader = m.ownerClass != null
                ? m.ownerClass.getClassLoader() : Thread.currentThread().getContextClassLoader();
        Program p = decrypt(m, loader);
        Cell[] stack = new Cell[m.maxStack + 8];
        int sp = 0;
        Cell[] locals = new Cell[m.maxLocals];
        int li = 0;
        if (instance != null) {
            if (li >= locals.length) throw new Fault("no local slot for receiver");
            locals[li++] = Cell.cat1(instance);
        }
        for (int i = 0; i < args.length; i++) {
            int sort = m.argSorts[i];
            Object v = normalizeArg(args[i], sort);
            int cat = isCat2Sort(sort) ? 2 : 1;
            if (li + cat > locals.length) throw new Fault("argument exceeds maxLocals");
            locals[li] = Cell.of(v, cat);
            if (cat == 2) { li++; locals[li] = null; }
            li++;
        }

        int pc = 0;
        int opPc = 0;
        boolean returned = false;
        try {
            while (true) {
                if (pc < 0 || pc >= p.endIndex) throw new Fault("pc out of range: " + pc);
                int base = pc * 4;
                int op = p.rec[base], a0 = p.rec[base + 1], a1 = p.rec[base + 2], a2 = p.rec[base + 3];
                opPc = pc;
                pc++;
                try {
                    switch (op) {
                        case NOP: break;
                        case ACONST_NULL: push(stack, sp++, Cell.cat1(null)); break;
                        case ICONST: push(stack, sp++, Cell.cat1(a0)); break;
                        case LCONST: {
                            long v = ((long) a0 << 32) | (a1 & 0xffffffffL);
                            push(stack, sp++, Cell.cat2(v)); break;
                        }
                        case FCONST: push(stack, sp++, Cell.cat1(Float.intBitsToFloat(a0))); break;
                        case DCONST: {
                            long v = ((long) a0 << 32) | (a1 & 0xffffffffL);
                            push(stack, sp++, Cell.cat2(Double.longBitsToDouble(v))); break;
                        }
                        case STRING: push(stack, sp++, Cell.cat1(p.cp[a0].substring(2))); break;
                        case CLASS: push(stack, sp++, Cell.cat1(loadClass(p.cp[a0].substring(2), loader, p))); break;
                        case ILOAD: push(stack, sp++, Cell.cat1(popIntLocal(locals, a0))); break;
                        case LLOAD: push(stack, sp++, Cell.cat2(popLongLocal(locals, a0))); break;
                        case FLOAD: push(stack, sp++, Cell.cat1(popFloatLocal(locals, a0))); break;
                        case DLOAD: push(stack, sp++, Cell.cat2(popDoubleLocal(locals, a0))); break;
                        case ALOAD: push(stack, sp++, Cell.cat1(popRefLocal(locals, a0))); break;
                        case ISTORE: locals[a0] = Cell.cat1(ipop(stack, sp--)); break;
                        case LSTORE: locals[a0] = Cell.cat2(lpop(stack, sp--)); locals[a0 + 1] = null; break;
                        case FSTORE: locals[a0] = Cell.cat1(fpop(stack, sp--)); break;
                        case DSTORE: locals[a0] = Cell.cat2(dpop(stack, sp--)); locals[a0 + 1] = null; break;
                        case ASTORE: locals[a0] = Cell.cat1(refpop(stack, sp--)); break;
                        case IINC: locals[a0] = Cell.cat1(popIntLocal(locals, a0) + a1); break;

                        case POP: { requireCat1Top(stack, sp); sp--; break; }
                        case POP2: { sp = pop2(stack, sp); break; }
                        case DUP: { sp = dup1(stack, sp); break; }
                        case DUP_X1: { sp = dupX1(stack, sp); break; }
                        case DUP_X2: { sp = dupX2(stack, sp); break; }
                        case DUP2: { sp = dup2(stack, sp); break; }
                        case DUP2_X1: { sp = dup2X1(stack, sp); break; }
                        case DUP2_X2: { sp = dup2X2(stack, sp); break; }
                        case SWAP: {
                            if (sp < 2 || stack[sp - 1].cat != 1 || stack[sp - 2].cat != 1) throw new Fault("SWAP bad stack");
                            Cell tmp = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = tmp; break;
                        }
                        case IADD: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a + b); break; }
                        case ISUB: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a - b); break; }
                        case IMUL: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a * b); break; }
                        case IDIV: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a / b); break; }
                        case IREM: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a % b); break; }
                        case INEG: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(-a); break; }
                        case ISHL: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a << (b & 31)); break; }
                        case ISHR: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a >> (b & 31)); break; }
                        case IUSHR: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a >>> (b & 31)); break; }
                        case IAND: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a & b); break; }
                        case IOR: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a | b); break; }
                        case IXOR: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); stack[sp++] = Cell.cat1(a ^ b); break; }
                        case I2L: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat2((long) a); break; }
                        case I2F: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat1((float) a); break; }
                        case I2D: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat2((double) a); break; }
                        case L2I: { long a = lpop(stack, sp--); stack[sp++] = Cell.cat1((int) a); break; }
                        case L2F: { long a = lpop(stack, sp--); stack[sp++] = Cell.cat1((float) a); break; }
                        case L2D: { long a = lpop(stack, sp--); stack[sp++] = Cell.cat2((double) a); break; }
                        case F2I: { float a = fpop(stack, sp--); stack[sp++] = Cell.cat1((int) a); break; }
                        case F2L: { float a = fpop(stack, sp--); stack[sp++] = Cell.cat2((long) a); break; }
                        case F2D: { float a = fpop(stack, sp--); stack[sp++] = Cell.cat2((double) a); break; }
                        case D2I: { double a = dpop(stack, sp--); stack[sp++] = Cell.cat1((int) a); break; }
                        case D2L: { double a = dpop(stack, sp--); stack[sp++] = Cell.cat2((long) a); break; }
                        case D2F: { double a = dpop(stack, sp--); stack[sp++] = Cell.cat1((float) a); break; }
                        case I2B: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat1((int) (byte) a); break; }
                        case I2C: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat1((int) (char) a); break; }
                        case I2S: { int a = ipop(stack, sp--); stack[sp++] = Cell.cat1((int) (short) a); break; }
                        case LADD: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a + b); break; }
                        case LSUB: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a - b); break; }
                        case LMUL: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a * b); break; }
                        case LDIV: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a / b); break; }
                        case LREM: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a % b); break; }
                        case LNEG: { long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(-a); break; }
                        case LSHL: { int b = ipop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a << (b & 63)); break; }
                        case LSHR: { int b = ipop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a >> (b & 63)); break; }
                        case LUSHR: { int b = ipop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a >>> (b & 63)); break; }
                        case LAND: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a & b); break; }
                        case LOR: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a | b); break; }
                        case LXOR: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat2(a ^ b); break; }
                        case LCMP: { long b = lpop(stack, sp--); long a = lpop(stack, sp--); stack[sp++] = Cell.cat1(Long.compare(a, b)); break; }
                        case FADD: { float b = fpop(stack, sp--); float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(a + b); break; }
                        case FSUB: { float b = fpop(stack, sp--); float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(a - b); break; }
                        case FMUL: { float b = fpop(stack, sp--); float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(a * b); break; }
                        case FDIV: { float b = fpop(stack, sp--); float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(a / b); break; }
                        case FREM: { float b = fpop(stack, sp--); float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(a % b); break; }
                        case FNEG: { float a = fpop(stack, sp--); stack[sp++] = Cell.cat1(-a); break; }
                        case DADD: { double b = dpop(stack, sp--); double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(a + b); break; }
                        case DSUB: { double b = dpop(stack, sp--); double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(a - b); break; }
                        case DMUL: { double b = dpop(stack, sp--); double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(a * b); break; }
                        case DDIV: { double b = dpop(stack, sp--); double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(a / b); break; }
                        case DREM: { double b = dpop(stack, sp--); double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(a % b); break; }
                        case DNEG: { double a = dpop(stack, sp--); stack[sp++] = Cell.cat2(-a); break; }
                        case FCMPL: case FCMPG: {
                            float b = fpop(stack, sp--), a = fpop(stack, sp--);
                            int r = a < b ? -1 : (a > b ? 1 : (a == b ? 0 : (op == FCMPL ? -1 : 1)));
                            stack[sp++] = Cell.cat1(r); break;
                        }
                        case DCMPL: case DCMPG: {
                            double b = dpop(stack, sp--), a = dpop(stack, sp--);
                            int r = a < b ? -1 : (a > b ? 1 : (a == b ? 0 : (op == DCMPL ? -1 : 1)));
                            stack[sp++] = Cell.cat1(r); break;
                        }

                        case GETSTATIC: {
                            ResolvedField rf = resolveField(p, a0, loader);
                            initialize(rf.field.getDeclaringClass());
                            push(stack, sp++, fromField(rf.field.getType(), rf.field.get(null))); break;
                        }
                        case PUTSTATIC: {
                            ResolvedField rf = resolveField(p, a0, loader);
                            initialize(rf.field.getDeclaringClass());
                            Object v = stackPopAny(stack, sp--);
                            rf.field.set(null, toField(rf.field.getType(), v)); break;
                        }
                        case GETFIELD: {
                            Object obj = refpop(stack, sp--);
                            ResolvedField rf = resolveField(p, a0, loader);
                            if (obj == null) throw new NullPointerException("getfield " + rf.field.getName());
                            push(stack, sp++, fromField(rf.field.getType(), rf.field.get(obj))); break;
                        }
                        case PUTFIELD: {
                            Object val = stackPopAny(stack, sp--);
                            Object obj = refpop(stack, sp--);
                            ResolvedField rf = resolveField(p, a0, loader);
                            if (obj == null) throw new NullPointerException("putfield " + rf.field.getName());
                            rf.field.set(obj, toField(rf.field.getType(), val)); break;
                        }
                        case INVOKEVIRTUAL: case INVOKEINTERFACE: case INVOKESTATIC: {
                            if (op == INVOKESPECIAL) throw new Fault("V2 INVOKESPECIAL is not supported");
                            // JVM special-cases array clone(): its symbolic owner is
                            // the array descriptor, not a class with declared methods.
                            String memberSpec = p.cp[a0].substring(2);
                            if (op == INVOKEVIRTUAL && memberSpec.startsWith("[")) {
                                String[] q = memberSpec.split("\u0000", -1);
                                String ownerDesc = q[0];
                                if (q[1].equals("clone") && (q[2].equals("()Ljava/lang/Object;") || q[2].equals("()" + ownerDesc))) {
                                    Object arr = refpop(stack, sp--);
                                    if (arr == null) throw new NullPointerException("array clone");
                                    Class<?> ac = arr.getClass();
                                    if (!ac.isArray()) throw new Fault("array clone on non-array");
                                    int len = Array.getLength(arr);
                                    Object copy = Array.newInstance(ac.getComponentType(), len);
                                    System.arraycopy(arr, 0, copy, 0, len);
                                    push(stack, sp++, Cell.cat1(copy));
                                    break;
                                }
                                throw new Fault("unsupported array method: " + q[1]);
                            }
                            MethodRef mr = resolveCall(p, a0, loader);
                            Class<?>[] pt = mr.method.getParameterTypes();
                            Object[] callArgs = new Object[pt.length];
                            for (int i = pt.length - 1; i >= 0; i--) {
                                Object raw = stackPopAny(stack, sp--);
                                callArgs[i] = coerceArg(pt[i], normalizeArg(raw, sortOf(pt[i])));
                            }
                            Object recv = null;
                            if (op != INVOKESTATIC) {
                                recv = refpop(stack, sp--);
                                if (recv == null) throw new NullPointerException("invoke " + mr.owner.getName() + "." + mr.method.getName());
                            } else {
                                initialize(mr.method.getDeclaringClass());
                            }
                            Object result;
                            try {
                                result = mr.method.invoke(recv, callArgs);
                            } catch (InvocationTargetException ite) {
                                throw unwrap(ite);
                            }
                            if (mr.method.getReturnType() != void.class) {
                                push(stack, sp++, boxFromReflect(mr.method.getReturnType(), result));
                            }
                            break;
                        }
                        case INVOKESPECIAL: throw new Fault("V2 INVOKESPECIAL is not supported");
                        case NEW: throw new Fault("V2 NEW is not supported");
                        case NEWARRAY: {
                            int len = ipop(stack, sp--);
                            push(stack, sp++, Cell.cat1(newPrimitiveArray(a0, len))); break;
                        }
                        case ANEWARRAY: {
                            int len = ipop(stack, sp--);
                            Class<?> comp = resolveClassRef(p, a0, loader);
                            if (comp == void.class) throw new IllegalArgumentException("void array");
                            push(stack, sp++, Cell.cat1(Array.newInstance(comp, len))); break;
                        }
                        case NEWARRAY_DIM2: {
                            int count2 = ipop(stack, sp--);
                            int count1 = ipop(stack, sp--);
                            if (count1 < 0 || count2 < 0) throw new NegativeArraySizeException("dimensions " + count1 + "x" + count2);
                            if (a0 == -1) {
                                Class<?> row = resolveClassRef(p, a1, loader);
                                if (row == void.class) throw new Fault("void array");
                                Object outer = Array.newInstance(Array.newInstance(row, 0).getClass(), count1);
                                for (int i = 0; i < count1; i++) Array.set(outer, i, Array.newInstance(row, count2));
                                push(stack, sp++, Cell.cat1(outer));
                            } else {
                                if (a0 < 4 || a0 > 11) throw new Fault("bad NEWARRAY_DIM2 type " + a0);
                                Object outer = Array.newInstance(primitiveArrayClass(a0), count1);
                                for (int i = 0; i < count1; i++) Array.set(outer, i, newPrimitiveArray(a0, count2));
                                push(stack, sp++, Cell.cat1(outer));
                            }
                            break;
                        }
                        case ARRAYLENGTH: {
                            Object arr = refpop(stack, sp--);
                            if (arr == null) throw new NullPointerException("arraylength");
                            if (!arr.getClass().isArray()) throw new Fault("arraylength on non-array");
                            push(stack, sp++, Cell.cat1(Array.getLength(arr))); break;
                        }
                        case CHECKCAST: {
                            Object v = stackPopAny(stack, sp--);
                            Class<?> c = resolveClassRef(p, a0, loader);
                            if (v != null && !c.isInstance(v)) throw new ClassCastException(v.getClass().getName() + " cannot be cast to " + c.getName());
                            push(stack, sp++, Cell.cat1(v)); break;
                        }
                        case INSTANCEOF: {
                            Object v = stackPopAny(stack, sp--);
                            Class<?> c = resolveClassRef(p, a0, loader);
                            push(stack, sp++, Cell.cat1(v != null && c.isInstance(v) ? 1 : 0)); break;
                        }
                        case AALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); push(stack, sp++, Cell.cat1(Array.get(arr, idx))); break; }
                        case AASTORE: { Object val = stackPopAny(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); Array.set(arr, idx, val); break; }
                        case BALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("baload"); if (arr instanceof boolean[]) push(stack, sp++, Cell.cat1(((boolean[]) arr)[idx] ? 1 : 0)); else push(stack, sp++, Cell.cat1((int) ((byte[]) arr)[idx])); break; }
                        case BASTORE: { int val = ipop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("bastore"); if (arr instanceof boolean[]) ((boolean[]) arr)[idx] = (val & 1) != 0; else ((byte[]) arr)[idx] = (byte) val; break; }
                        case CALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("caload"); push(stack, sp++, Cell.cat1((int) ((char[]) arr)[idx])); break; }
                        case CASTORE: { int val = ipop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("castore"); ((char[]) arr)[idx] = (char) val; break; }
                        case SALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("saload"); push(stack, sp++, Cell.cat1((int) ((short[]) arr)[idx])); break; }
                        case SASTORE: { int val = ipop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("sastore"); ((short[]) arr)[idx] = (short) val; break; }
                        case IALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("iaload"); push(stack, sp++, Cell.cat1(((int[]) arr)[idx])); break; }
                        case IASTORE: { int val = ipop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("iastore"); ((int[]) arr)[idx] = val; break; }
                        case LALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("laload"); push(stack, sp++, Cell.cat2(((long[]) arr)[idx])); break; }
                        case LASTORE: { long val = lpop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("lastore"); ((long[]) arr)[idx] = val; break; }
                        case FALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("faload"); push(stack, sp++, Cell.cat1(((float[]) arr)[idx])); break; }
                        case FASTORE: { float val = fpop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("fastore"); ((float[]) arr)[idx] = val; break; }
                        case DALOAD: { int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("daload"); push(stack, sp++, Cell.cat2(((double[]) arr)[idx])); break; }
                        case DASTORE: { double val = dpop(stack, sp--); int idx = ipop(stack, sp--); Object arr = refpop(stack, sp--); if (arr == null) throw new NullPointerException("dastore"); ((double[]) arr)[idx] = val; break; }

                        case IFEQ: { if (ipop(stack, sp--) == 0) pc = a0; break; }
                        case IFNE: { if (ipop(stack, sp--) != 0) pc = a0; break; }
                        case IFLT: { if (ipop(stack, sp--) < 0) pc = a0; break; }
                        case IFGE: { if (ipop(stack, sp--) >= 0) pc = a0; break; }
                        case IFGT: { if (ipop(stack, sp--) > 0) pc = a0; break; }
                        case IFLE: { if (ipop(stack, sp--) <= 0) pc = a0; break; }
                        case IF_ICMPEQ: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a == b) pc = a0; break; }
                        case IF_ICMPNE: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a != b) pc = a0; break; }
                        case IF_ICMPLT: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a < b) pc = a0; break; }
                        case IF_ICMPGE: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a >= b) pc = a0; break; }
                        case IF_ICMPGT: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a > b) pc = a0; break; }
                        case IF_ICMPLE: { int b = ipop(stack, sp--); int a = ipop(stack, sp--); if (a <= b) pc = a0; break; }
                        case IF_ACMPEQ: { Object b = stackPopAny(stack, sp--); Object a = stackPopAny(stack, sp--); if (a == b) pc = a0; break; }
                        case IF_ACMPNE: { Object b = stackPopAny(stack, sp--); Object a = stackPopAny(stack, sp--); if (a != b) pc = a0; break; }
                        case IFNULL: { if (stackPopAny(stack, sp--) == null) pc = a0; break; }
                        case IFNONNULL: { if (stackPopAny(stack, sp--) != null) pc = a0; break; }
                        case GOTO: pc = a0; break;

                        case MONITORENTER: case MONITOREXIT: throw new Fault("V2 monitor instructions are not supported");
                        case ATHROW: {
                            Object t = stackPopAny(stack, sp--);
                            if (t == null) throw new NullPointerException("athrow null");
                            if (!(t instanceof Throwable)) throw new Fault("athrow non-Throwable");
                            throw (Throwable) t;
                        }
                        case IRETURN: {
                            int v = ipop(stack, sp--);
                            returned = true;
                            return coerceReturnInt(v, m.retSort);
                        }
                        case LRETURN: {
                            if (m.retSort != 7 && m.retSort != 8) throw new Fault("LRETURN return sort mismatch " + m.retSort);
                            returned = true;
                            return lpop(stack, sp--);
                        }
                        case FRETURN: {
                            if (m.retSort != 6) throw new Fault("FRETURN return sort mismatch " + m.retSort);
                            returned = true;
                            return fpop(stack, sp--);
                        }
                        case DRETURN: {
                            if (m.retSort != 8) throw new Fault("DRETURN return sort mismatch " + m.retSort);
                            returned = true;
                            return dpop(stack, sp--);
                        }
                        case ARETURN: {
                            if (m.retSort != 9 && m.retSort != 10) throw new Fault("ARETURN return sort mismatch " + m.retSort);
                            returned = true;
                            return stackPopAny(stack, sp--);
                        }
                        case RETURN: {
                            if (m.retSort != 0) throw new Fault("RETURN return sort mismatch " + m.retSort);
                            returned = true;
                            return null;
                        }
                        case END: throw new Fault("V2 fell into END marker");
                        default: throw new Fault("unknown V2 opcode 0x" + Integer.toHexString(op));
                    }
                } catch (Fault f) {
                    throw f;
                } catch (Throwable t) {
                    Throwable unwrapped = unwrap(t);
                    if (unwrapped instanceof VirtualMachineError) throw unwrapped;
                    int handler = findHandler(p, opPc, unwrapped, loader);
                    if (handler < 0) throw unwrapped;
                    sp = 0;
                    stack[sp++] = Cell.cat1(unwrapped);
                    pc = handler;
                }
            }
        } finally {
            if (!returned) {
                // No JVM state is shared with the host: all cells are local to this frame.
            }
        }
    }

    // ---------------- stack / local helpers ----------------
    private static void push(Cell[] stack, int idx, Cell c) {
        if (idx < 0 || idx >= stack.length) throw new Fault("stack overflow");
        stack[idx] = c;
        if (c != null && c.cat == 2) {
            if (idx + 1 >= stack.length) throw new Fault("stack overflow (cat2)");
            stack[idx + 1] = null;
        }
    }
    private static Cell topCat1(Cell[] s, int sp) {
        if (sp < 1 || s[sp - 1] == null || s[sp - 1].cat != 1) throw new Fault("expected category-1 top");
        return s[sp - 1];
    }
    private static void requireCat1Top(Cell[] s, int sp) { topCat1(s, sp); }
    private static int ipop(Cell[] s, int sp) {
        Object v = topCat1(s, sp).v;
        if (!(v instanceof Integer)) throw new Fault("expected int on stack");
        return (Integer) v;
    }
    private static float fpop(Cell[] s, int sp) {
        Object v = topCat1(s, sp).v;
        if (!(v instanceof Float)) throw new Fault("expected Float on stack");
        return (Float) v;
    }
    private static Object refpop(Cell[] s, int sp) {
        Object v = topCat1(s, sp).v;
        if (v instanceof Cell) throw new Fault("unexpected cell on stack");
        return v;
    }
    private static long lpop(Cell[] s, int sp) {
        if (sp < 1 || s[sp - 1] == null || s[sp - 1].cat != 2 || !(s[sp - 1].v instanceof Long)) throw new Fault("expected Long on stack");
        return (Long) s[sp - 1].v;
    }
    private static double dpop(Cell[] s, int sp) {
        if (sp < 1 || s[sp - 1] == null || s[sp - 1].cat != 2 || !(s[sp - 1].v instanceof Double)) throw new Fault("expected Double on stack");
        return (Double) s[sp - 1].v;
    }
    private static Object stackPopAny(Cell[] s, int sp) {
        if (sp < 1 || s[sp - 1] == null) throw new Fault("stack underflow");
        return s[sp - 1].v;
    }
    private static int popIntLocal(Cell[] l, int slot) {
        if (slot < 0 || slot >= l.length || l[slot] == null || l[slot].cat != 1 || !(l[slot].v instanceof Integer)) throw new Fault("expected int local " + slot);
        return (Integer) l[slot].v;
    }
    private static float popFloatLocal(Cell[] l, int slot) {
        if (slot < 0 || slot >= l.length || l[slot] == null || l[slot].cat != 1 || !(l[slot].v instanceof Float)) throw new Fault("expected float local " + slot);
        return (Float) l[slot].v;
    }
    private static Object popRefLocal(Cell[] l, int slot) {
        if (slot < 0 || slot >= l.length || l[slot] == null || l[slot].cat != 1) throw new Fault("expected ref local " + slot);
        return l[slot].v;
    }
    private static long popLongLocal(Cell[] l, int slot) {
        if (slot < 0 || slot + 1 >= l.length || l[slot] == null || l[slot].cat != 2 || !(l[slot].v instanceof Long)) throw new Fault("expected long local " + slot);
        return (Long) l[slot].v;
    }
    private static double popDoubleLocal(Cell[] l, int slot) {
        if (slot < 0 || slot + 1 >= l.length || l[slot] == null || l[slot].cat != 2 || !(l[slot].v instanceof Double)) throw new Fault("expected double local " + slot);
        return (Double) l[slot].v;
    }
    private static int pop2(Cell[] s, int sp) {
        if (sp < 1) throw new Fault("POP2 underflow");
        if (s[sp - 1].cat == 2) return sp - 1;
        if (sp >= 2 && s[sp - 1].cat == 1 && s[sp - 2].cat == 1) return sp - 2;
        throw new Fault("POP2 needs one cat2 or two cat1");
    }
    private static int dup1(Cell[] s, int sp) {
        topCat1(s, sp); ensure(sp + 1 <= s.length, "DUP overflow");
        s[sp] = s[sp - 1]; return sp + 1;
    }
    private static int dupX1(Cell[] s, int sp) {
        Cell v1 = topCat1(s, sp); Cell v2 = topCat1(s, sp - 1);
        ensure(sp + 1 <= s.length, "DUP_X1 overflow");
        s[sp - 2] = v1; s[sp - 1] = v2; s[sp] = v1; return sp + 1;
    }
    private static int dupX2(Cell[] s, int sp) {
        Cell v1 = topCat1(s, sp);
        ensure(sp >= 3, "DUP_X2 underflow");
        if (s[sp - 2].cat == 2) {
            ensure(sp + 1 <= s.length, "DUP_X2 overflow");
            Cell v2 = s[sp - 2];
            s[sp - 3] = v1; s[sp - 2] = v2; s[sp - 1] = null; s[sp] = v1; return sp + 1;
        }
        Cell v2 = topCat1(s, sp - 1), v3 = topCat1(s, sp - 2);
        ensure(sp + 1 <= s.length, "DUP_X2 overflow");
        s[sp - 3] = v1; s[sp - 2] = v3; s[sp - 1] = v2; s[sp] = v1; return sp + 1;
    }
    private static int dup2(Cell[] s, int sp) {
        ensure(sp >= 1, "DUP2 underflow");
        if (s[sp - 1].cat == 2) {
            ensure(sp + 2 <= s.length, "DUP2 overflow");
            s[sp] = s[sp - 1]; s[sp + 1] = null; return sp + 2;
        }
        Cell v1 = topCat1(s, sp), v2 = topCat1(s, sp - 1);
        ensure(sp + 2 <= s.length, "DUP2 overflow");
        s[sp] = v2; s[sp + 1] = v1; return sp + 2;
    }
    private static int dup2X1(Cell[] s, int sp) {
        ensure(sp >= 2, "DUP2_X1 underflow");
        if (s[sp - 1].cat == 2) {
            Cell v1 = s[sp - 1]; Cell v2 = topCat1(s, sp - 2);
            ensure(sp + 2 <= s.length, "DUP2_X1 overflow");
            s[sp - 3] = v1; s[sp - 2] = null; s[sp - 1] = v2; s[sp] = v1; s[sp + 1] = null; return sp + 2;
        }
        Cell v1 = topCat1(s, sp), v2 = topCat1(s, sp - 1), v3 = topCat1(s, sp - 2);
        ensure(sp + 2 <= s.length, "DUP2_X1 overflow");
        s[sp - 3] = v2; s[sp - 2] = v1; s[sp - 1] = v3; s[sp] = v2; s[sp + 1] = v1; return sp + 2;
    }
    private static int dup2X2(Cell[] s, int sp) {
        ensure(sp >= 2, "DUP2_X2 underflow");
        boolean topCat2 = s[sp - 1].cat == 2;
        int topCells = topCat2 ? 1 : 2;
        int topStart = sp - topCells;
        if (topStart < 1) throw new Fault("DUP2_X2 underflow");
        boolean belowCat2 = s[topStart - 1].cat == 2;
        int belowStart = belowCat2 ? topStart - 1 : topStart - 2;
        if (belowStart < 0) throw new Fault("DUP2_X2 underflow");
        ensure(sp + topCells <= s.length, "DUP2_X2 overflow");
        Cell[] out = new Cell[topCells + (topStart - belowStart) + topCells];
        int o = 0;
        for (int i = 0; i < topCells; i++) out[o++] = s[topStart + i];
        for (int i = belowStart; i < topStart; i++) out[o++] = s[i];
        for (int i = 0; i < topCells; i++) out[o++] = s[topStart + i];
        for (int i = 0; i < out.length; i++) s[belowStart + i] = out[i];
        if (sp + topCells > belowStart + out.length) s[belowStart + out.length] = null;
        return belowStart + out.length;
    }

    // ---------------- decryption and validation ----------------
    private static Program decrypt(V2Method m, ClassLoader loader) {
        try {
            byte[] key = HardwareKeyRing.aesGcmDecrypt(HardwareKeyRing.vmpMaster(), m.wrappedKey);
            if (key == null || key.length != 32) throw new Fault("V2 key unwrap failed");
            try {
                byte[] aad = buildAad(m.owner, m.name, m.desc, m.maxLocals, m.maxStack, m.argCount, m.retSort, m.argSorts);
                byte[] cipher = m.cipher;
                if (cipher.length < CONTAINER_HEADER_BYTES) throw new Fault("V2 container truncated");
                byte[] plain = new byte[cipher.length];
                boolean ok = ChaCha20Poly1305.open(key, m.nonce, aad, 0, aad.length,
                        cipher, 0, cipher.length, m.tag, 0, plain, 0);
                if (!ok) throw new Fault("V2 AEAD authentication failed");
                try {
                    return parseAndValidate(plain, m, loader);
                } finally {
                    Arrays.fill(plain, (byte) 0);
                }
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        } catch (Fault f) {
            throw f;
        } catch (Throwable t) {
            throw new Fault("V2 decode failed: " + t);
        }
    }

    private static Program parseAndValidate(byte[] data, V2Method m, ClassLoader loader) {
        if (data.length < CONTAINER_HEADER_BYTES) throw new Fault("V2 container header truncated");
        ByteBuffer b = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int cmagic = b.getInt(), cver = b.getInt(), payloadLen = b.getInt(), cflags = b.getInt();
        int cpLen = b.getInt(), exCount = b.getInt(), exLen = b.getInt(), reserved = b.getInt();
        if (cmagic != CONTAINER_MAGIC || cver != VERSION) throw new Fault("V2 container magic/version invalid");
        if (cflags != 0 || reserved != 0) throw new Fault("V2 container flags/reserved invalid");
        if (payloadLen < HEADER_BYTES + RECORD_BYTES || cpLen < 4 || exLen < 0 || exCount < 0) throw new Fault("V2 section length invalid");
        if ((long) exCount * 16L != exLen) throw new Fault("V2 exception section length mismatch");
        long total = (long) CONTAINER_HEADER_BYTES + payloadLen + cpLen + exLen;
        if (total != data.length) throw new Fault("V2 container length mismatch");
        int payloadOff = CONTAINER_HEADER_BYTES;
        int cpOff = payloadOff + payloadLen;
        int exOff = cpOff + cpLen;

        // Program header.
        int magic = readInt(data, payloadOff), version = readInt(data, payloadOff + 4);
        int count = readInt(data, payloadOff + 8), flags = readInt(data, payloadOff + 12), crc = readInt(data, payloadOff + 16);
        if (magic != MAGIC || version != VERSION || flags != 0) throw new Fault("V2 program header invalid");
        if (count <= 1 || count > 8_000_000) throw new Fault("V2 record count invalid");
        long expectedPayload = HEADER_BYTES + (long) count * RECORD_BYTES;
        if (expectedPayload != payloadLen) throw new Fault("V2 program payload length mismatch");
        int[] rec = new int[count * 4];
        int ro = payloadOff + HEADER_BYTES;
        for (int i = 0; i < rec.length; i++) { rec[i] = readInt(data, ro); ro += 4; }
        CRC32 c32 = new CRC32();
        c32.update(data, payloadOff + HEADER_BYTES, count * RECORD_BYTES);
        if ((int) c32.getValue() != crc) throw new Fault("V2 program CRC mismatch");

        Program p = new Program();
        p.rec = rec;
        p.endIndex = count - 1;
        if (rec[p.endIndex * 4] != END || rec[p.endIndex * 4 + 1] != 0 || rec[p.endIndex * 4 + 2] != 0 || rec[p.endIndex * 4 + 3] != 0) {
            throw new Fault("V2 END marker invalid");
        }
        for (int i = 0; i < count - 1; i++) {
            if (rec[i * 4] == END) throw new Fault("V2 END marker before final record");
        }

        // Constant pool: int cpCount; cpCount * (int kind, int byteLen, byte[] utf8).
        int cpCount = readInt(data, cpOff);
        if (cpCount < 0 || cpCount > 2_000_000) throw new Fault("V2 CP count invalid");
        int pos = cpOff + 4;
        int cpEnd = cpOff + cpLen;
        CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        p.cp = new String[cpCount];
        for (int i = 0; i < cpCount; i++) {
            if (pos + 8 > cpEnd) throw new Fault("V2 CP truncated");
            int kind = readInt(data, pos); pos += 4;
            int n = readInt(data, pos); pos += 4;
            if (n < 0 || pos + (long) n > cpEnd) throw new Fault("V2 CP string length invalid");
            String s;
            try {
                s = dec.reset().decode(ByteBuffer.wrap(data, pos, n)).toString();
            } catch (CharacterCodingException e) {
                throw new Fault("V2 CP UTF-8 malformed at index " + i);
            }
            pos += n;
            if (s.isEmpty() && kind != 1) throw new Fault("V2 CP entry empty at index " + i);
            if (kind == 1) p.cp[i] = "S:" + s;
            else if (kind == 2) p.cp[i] = "C:" + s;
            else if (kind == 3) p.cp[i] = "M:" + s;
            else throw new Fault("V2 CP kind invalid at index " + i);
            if (kind != 1) validateCpPayload(kind, s, i);
        }
        if (pos != cpEnd) throw new Fault("V2 CP section length mismatch");

        // Exception table.
        if (exCount > 1_000_000) throw new Fault("V2 exception count invalid");
        p.ex = new int[exCount][4];
        int epos = exOff;
        for (int i = 0; i < exCount; i++) {
            for (int j = 0; j < 4; j++) { p.ex[i][j] = readInt(data, epos); epos += 4; }
            int s0 = p.ex[i][0], e0 = p.ex[i][1], h0 = p.ex[i][2], c0 = p.ex[i][3];
            if (s0 < 0 || e0 < s0 || e0 > p.endIndex || h0 < 0 || h0 >= p.endIndex) throw new Fault("V2 exception table range invalid at row " + i);
            if (c0 != -1) {
                if (c0 < 0 || c0 >= cpCount || p.cp[c0].charAt(0) != 'C') throw new Fault("V2 exception catch CP invalid at row " + i);
            }
        }
        if (epos != data.length) throw new Fault("V2 container trailing bytes");

        for (int i = 0; i < count - 1; i++) validateRecord(rec, i, p, m);
        return p;
    }

    private static void validateCpPayload(int kind, String s, int index) {
        if (kind == 2) {
            if (!validInternalNameOrDescriptor(s)) throw new Fault("V2 class CP invalid at index " + index);
            return;
        }
        String[] q = s.split("\u0000", -1);
        if (q.length != 3) throw new Fault("V2 member CP invalid at index " + index);
        String owner = q[0];
        if (!validInternalName(owner) && !validFieldDesc(owner)) {
            throw new Fault("V2 member CP owner invalid at index " + index);
        }
        if (q[1].isEmpty() || q[1].indexOf('.') >= 0 || q[1].indexOf(';') >= 0
                || q[1].indexOf('[') >= 0 || q[1].indexOf('/') >= 0) {
            throw new Fault("V2 member CP owner/name invalid at index " + index);
        }
        String desc = q[2];
        if (desc.startsWith("(")) {
            if (!validMethodDesc(desc)) throw new Fault("V2 method descriptor invalid at index " + index);
        } else if (!validFieldDesc(desc)) {
            throw new Fault("V2 field descriptor invalid at index " + index);
        }
        if (q[1].equals("<init>") || q[1].equals("<clinit>")) {
            // Allowed as CP metadata only when no instruction references it unsupported.
        }
    }

    private static boolean validInternalName(String n) {
        if (n == null || n.isEmpty() || n.startsWith("/") || n.endsWith("/") || n.contains("//")) return false;
        for (int i = 0; i < n.length(); i++) {
            char c = n.charAt(i);
            if (c == '.' || c == ';' || c == '[' || c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\u0000') return false;
        }
        return true;
    }
    private static boolean validInternalNameOrDescriptor(String s) {
        if (s.startsWith("[")) return validFieldDesc(s);
        if (validInternalName(s)) return true;
        if (s.length() == 1 && "ZBCSIJFD".indexOf(s.charAt(0)) >= 0) return true;
        return false;
    }

    private static int readInt(byte[] data, int off) {
        if (off < 0 || off + 4 > data.length) throw new Fault("V2 data truncated");
        return (data[off] & 0xff) | ((data[off + 1] & 0xff) << 8) | ((data[off + 2] & 0xff) << 16) | ((data[off + 3] & 0xff) << 24);
    }
    private static void ensure(boolean c, String msg) { if (!c) throw new Fault(msg); }

    private static void validateRecord(int[] rec, int i, Program p, V2Method m) {
        int base = i * 4, op = rec[base], a0 = rec[base + 1], a1 = rec[base + 2], a2 = rec[base + 3];
        if (a2 != 0) throw new Fault("V2 operand a2 must be zero at record " + i);
        switch (op) {
            case NOP: case ACONST_NULL: case POP: case POP2: case DUP: case DUP_X1: case DUP_X2:
            case DUP2: case DUP2_X1: case DUP2_X2: case SWAP: case IADD: case ISUB: case IMUL:
            case IDIV: case IREM: case INEG: case ISHL: case ISHR: case IUSHR: case IAND: case IOR:
            case IXOR: case I2L: case I2F: case I2D: case L2I: case L2F: case L2D: case F2I: case F2L:
            case F2D: case D2I: case D2L: case D2F: case I2B: case I2C: case I2S: case LADD: case LSUB:
            case LMUL: case LDIV: case LREM: case LNEG: case LSHL: case LSHR: case LUSHR: case LAND:
            case LOR: case LXOR: case LCMP: case FADD: case FSUB: case FMUL: case FDIV: case FREM:
            case FNEG: case DADD: case DSUB: case DMUL: case DDIV: case DREM: case DNEG: case FCMPL:
            case FCMPG: case DCMPL: case DCMPG: case ARRAYLENGTH:
            case ATHROW: case IRETURN: case LRETURN: case FRETURN: case DRETURN: case ARETURN: case RETURN:
                if (a0 != 0 || a1 != 0) throw new Fault("V2 unused operand non-zero at record " + i);
                return;
            case ICONST: case FCONST:
                if (a1 != 0) throw new Fault("V2 const operand a1 non-zero at record " + i);
                return;
            case LCONST: case DCONST:
                return;
            case STRING: case CLASS: {
                if (a0 < 0 || a0 >= p.cp.length || p.cp[a0].charAt(0) != (op == STRING ? 'S' : 'C')) throw new Fault("V2 CP index invalid at record " + i);
                if (a1 != 0) throw new Fault("V2 CP operand a1 non-zero at record " + i);
                return;
            }
            case ILOAD: case FLOAD: case ALOAD: case ISTORE: case FSTORE: case ASTORE: {
                if (a0 < 0 || a0 >= m.maxLocals) throw new Fault("V2 local out of range at record " + i);
                if (a1 != 0) throw new Fault("V2 local operand a1 non-zero at record " + i);
                return;
            }
            case IINC: {
                if (a0 < 0 || a0 >= m.maxLocals) throw new Fault("V2 IINC local out of range at record " + i);
                return;
            }
            case LLOAD: case DLOAD: case LSTORE: case DSTORE: {
                if (a0 < 0 || a0 + 1 >= m.maxLocals) throw new Fault("V2 wide local out of range at record " + i);
                if (a1 != 0) throw new Fault("V2 wide local operand a1 non-zero at record " + i);
                return;
            }
            case GETSTATIC: case PUTSTATIC: case GETFIELD: case PUTFIELD: case INVOKEVIRTUAL:
            case INVOKESTATIC: case INVOKEINTERFACE: {
                if (a0 < 0 || a0 >= p.cp.length || p.cp[a0].charAt(0) != 'M') throw new Fault("V2 member CP invalid at record " + i);
                if (a1 != 0) throw new Fault("V2 member operand a1 non-zero at record " + i);
                boolean methodOp = op == INVOKEVIRTUAL || op == INVOKESTATIC || op == INVOKEINTERFACE;
                String desc = p.cp[a0].substring(2).split("\u0000", -1)[2];
                if (methodOp != desc.startsWith("(")) throw new Fault("V2 member kind mismatch at record " + i);
                return;
            }
            case INVOKESPECIAL: throw new Fault("V2 INVOKESPECIAL is not supported (record " + i + ")");
            case NEW: throw new Fault("V2 NEW is not supported (record " + i + ")");
            case ANEWARRAY: case CHECKCAST: case INSTANCEOF: {
                if (a0 < 0 || a0 >= p.cp.length || p.cp[a0].charAt(0) != 'C') throw new Fault("V2 class CP invalid at record " + i);
                if (a1 != 0) throw new Fault("V2 class operand a1 non-zero at record " + i);
                return;
            }
            case NEWARRAY:
                if (a0 < 4 || a0 > 11 || a1 != 0) throw new Fault("V2 NEWARRAY invalid at record " + i);
                return;
            case NEWARRAY_DIM2:
                if (a0 >= 4 && a0 <= 11) {
                    if (a1 != 0) throw new Fault("V2 primitive NEWARRAY_DIM2 operand invalid at record " + i);
                    return;
                }
                if (a0 == -1 && a1 >= 0 && a1 < p.cp.length && p.cp[a1].charAt(0) == 'C') return;
                throw new Fault("V2 NEWARRAY_DIM2 invalid at record " + i);
            case IFEQ: case IFNE: case IFLT: case IFGE: case IFGT: case IFLE: case IF_ICMPEQ:
            case IF_ICMPNE: case IF_ICMPLT: case IF_ICMPGE: case IF_ICMPGT: case IF_ICMPLE:
            case IF_ACMPEQ: case IF_ACMPNE: case IFNULL: case IFNONNULL: case GOTO:
                if (a0 < 0 || a0 >= p.endIndex || a1 != 0) throw new Fault("V2 branch target invalid at record " + i);
                return;
            case AALOAD: case AASTORE: case BALOAD: case BASTORE: case CALOAD: case CASTORE:
            case SALOAD: case SASTORE: case IALOAD: case IASTORE: case LALOAD: case LASTORE:
            case FALOAD: case FASTORE: case DALOAD: case DASTORE:
                if (a0 != 0 || a1 != 0) throw new Fault("V2 array opcode operand non-zero at record " + i);
                return;
            case MONITORENTER: case MONITOREXIT: throw new Fault("V2 monitor instructions are not supported (record " + i + ")");
            case END: throw new Fault("V2 END marker before final record at " + i);
            default: throw new Fault("V2 unknown opcode 0x" + Integer.toHexString(op) + " at record " + i);
        }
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
            if ("ZBCSIJFD".indexOf(c) >= 0) { i++; }
            else if (c == 'L') {
                int semi = d.indexOf(';', i + 1);
                if (semi < 0) return false;
                if (!validInternalName(d.substring(i + 1, semi))) return false;
                i = semi + 1;
            } else return false;
            if (i - start > 256) return false;
        }
        if (i >= d.length() || d.charAt(i) != ')') return false;
        i++;
        if (i == d.length() - 1 && d.charAt(i) == 'V') return true;
        return validFieldDesc(d.substring(i));
    }

    private static Throwable unwrap(Throwable t) {
        while (t instanceof InvocationTargetException && t.getCause() != null) t = t.getCause();
        return t;
    }
    private static int findHandler(Program p, int pc, Throwable t, ClassLoader loader) {
        for (int[] row : p.ex) if (pc >= row[0] && pc < row[1]) {
            if (row[3] == -1) return row[2];
            Class<?> c = resolveClassRef(p, row[3], loader);
            if (c.isInstance(t)) return row[2];
        }
        return -1;
    }
    private static Object coerceReturnInt(int v, int sort) {
        switch (sort) {
            case 1: return Boolean.valueOf(v != 0);
            case 2: return Character.valueOf((char) v);
            case 3: return Byte.valueOf((byte) v);
            case 4: return Short.valueOf((short) v);
            case 5: return Integer.valueOf(v);
            default: throw new Fault("IRETURN return sort mismatch " + sort);
        }
    }

    // ---------------- model / reflection helpers ----------------
    private static final class Cell {
        final Object v; final int cat;
        private Cell(Object v, int cat) { this.v = v; this.cat = cat; }
        static Cell cat1(Object v) { return new Cell(v, 1); }
        static Cell cat2(Object v) { return new Cell(v, 2); }
        static Cell of(Object v, int c) { return new Cell(v, c == 2 ? 2 : 1); }
    }
    private static final class Program {
        int[] rec; int endIndex; String[] cp; int[][] ex = new int[0][];
    }
    private static final class ResolvedField {
        final Field field;
        ResolvedField(Field f) { field = f; }
    }
    private static final class MethodRef {
        final Class<?> owner; final Method method;
        MethodRef(Class<?> o, Method m) { owner = o; method = m; }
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
            default: throw new Fault("bad array type " + code);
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
            default: throw new Fault("bad array type " + code);
        }
    }

    private static Class<?> loadClass(String spec, ClassLoader loader, Program p) {
        if (loader == null) loader = ClassLoader.getSystemClassLoader();
        String name = spec;
        if (name.startsWith("[")) {
            try { return classForDescriptor(name, loader); }
            catch (Throwable t) { throw new Fault("class load failed: " + name); }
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
        catch (Throwable t) { throw new Fault("class load failed: " + name); }
    }
    private static Class<?> resolveClassRef(Program p, int idx, ClassLoader loader) {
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
        Class.forName(c.getName(), true, c.getClassLoader());
    }

    private static ResolvedField resolveField(Program p, int idx, ClassLoader loader) {
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        Class<?> owner = loadClass(q[0], loader, p);
        Field f = findField(owner, q[1], q[2]);
        if (f == null) throw new NoSuchFieldError(owner.getName() + "." + q[1] + ":" + q[2]);
        // V2 interprets real bytecode of a user class, so private/protected
        // fields declared in that class are legal JVM accesses. Grant access on
        // the reflective handle; module-protected JDK internals fail closed as
        // Fault (never silently alter semantics).
        if (!Modifier.isPublic(f.getModifiers()) || !Modifier.isPublic(f.getDeclaringClass().getModifiers())) {
            try {
                f.setAccessible(true);
            } catch (Throwable t) {
                throw new Fault("V2 inaccessible field " + owner.getName() + "." + q[1] + ": " + t.getClass().getSimpleName());
            }
        }
        return new ResolvedField(f);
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

    private static MethodRef resolveCall(Program p, int idx, ClassLoader loader) {
        String[] q = p.cp[idx].substring(2).split("\u0000", -1);
        Class<?> owner = loadClass(q[0], loader, p);
        if (q[1].equals("<init>") || q[1].equals("<clinit>")) throw new Fault("V2 constructor calls are not supported");
        Method m = findMethod(owner, q[1], q[2]);
        if (m == null) throw new NoSuchMethodError(q[0] + "." + q[1] + q[2]);
        if (!Modifier.isPublic(m.getModifiers()) || !Modifier.isPublic(m.getDeclaringClass().getModifiers())) {
            try {
                m.setAccessible(true);
            } catch (Throwable t) {
                throw new Fault("V2 inaccessible method " + owner.getName() + "." + q[1] + ": " + t.getClass().getSimpleName());
            }
        }
        return new MethodRef(owner, m);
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
    private static Cell boxFromReflect(Class<?> c, Object v) {
        if (c == long.class) return Cell.cat2(v == null ? 0L : ((Number) v).longValue());
        if (c == double.class) return Cell.cat2(v == null ? 0d : ((Number) v).doubleValue());
        if (c == float.class) return Cell.cat1(v == null ? Float.valueOf(0f) : Float.valueOf(((Number) v).floatValue()));
        if (c == boolean.class) return Cell.cat1(v == null ? 0 : (((Boolean) v) ? 1 : 0));
        if (c == byte.class) return Cell.cat1(v == null ? 0 : (int) ((Byte) v));
        if (c == char.class) return Cell.cat1(v == null ? 0 : (int) ((Character) v));
        if (c == short.class) return Cell.cat1(v == null ? 0 : (int) ((Short) v));
        if (c == int.class) return Cell.cat1(v == null ? 0 : ((Number) v).intValue());
        return Cell.cat1(v);
    }
    private static Cell fromField(Class<?> c, Object v) { return boxFromReflect(c, v); }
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
            default: throw new Fault("invalid argument sort " + sort);
        }
        throw new Fault("argument value does not match declared sort " + sort + ": " + (v == null ? "null" : v.getClass().getName()));
    }
    private static Object coerceArg(Class<?> c, Object v) { return toField(c, v); }
}
