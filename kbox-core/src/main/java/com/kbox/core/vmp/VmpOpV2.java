package com.kbox.core.vmp;

/**
 * NextGen1219 VMP ISA v2 opcode space.
 *
 * <p>This is a fixed-record, 32-bit operand ISA. Every opcode number is chosen in
 * its own namespace and intentionally does not share V1's {@link VmpOp} numeric
 * values. All opcodes carry four 32-bit fields in the wire record; fields not
 * used by an instruction must be zero. This makes decoding record-aligned and
 * lets branch/exception targets be expressed directly as record indices.
 */
public final class VmpOpV2 {
    private VmpOpV2() {}

    public static final int VERSION = 2;
    public static final int HEADER_BYTES = 20;
    public static final int RECORD_BYTES = 16;
    public static final int MAGIC = 0x4B425632; // "KBV2"

    // Constants / loads
    public static final int NOP = 0x01;
    public static final int ACONST_NULL = 0x02;
    public static final int ICONST = 0x03;
    public static final int LCONST = 0x04;
    public static final int FCONST = 0x05;
    public static final int DCONST = 0x06;
    public static final int STRING = 0x07;
    public static final int CLASS = 0x08;

    // Locals (arg0 = slot)
    public static final int ILOAD = 0x10;
    public static final int LLOAD = 0x11;
    public static final int FLOAD = 0x12;
    public static final int DLOAD = 0x13;
    public static final int ALOAD = 0x14;
    public static final int ISTORE = 0x18;
    public static final int LSTORE = 0x19;
    public static final int FSTORE = 0x1A;
    public static final int DSTORE = 0x1B;
    public static final int ASTORE = 0x1C;
    public static final int IINC = 0x1D; // arg0=slot, arg1=delta

    // Stack / arithmetic (arg0..arg2 = 0)
    public static final int POP = 0x20;
    public static final int POP2 = 0x21;
    public static final int DUP = 0x22;
    public static final int DUP_X1 = 0x23;
    public static final int DUP_X2 = 0x24;
    public static final int DUP2 = 0x25;
    public static final int DUP2_X1 = 0x26;
    public static final int DUP2_X2 = 0x27;
    public static final int SWAP = 0x28;
    public static final int IADD = 0x30;
    public static final int ISUB = 0x31;
    public static final int IMUL = 0x32;
    public static final int IDIV = 0x33;
    public static final int IREM = 0x34;
    public static final int INEG = 0x35;
    public static final int ISHL = 0x36;
    public static final int ISHR = 0x37;
    public static final int IUSHR = 0x38;
    public static final int IAND = 0x39;
    public static final int IOR = 0x3A;
    public static final int IXOR = 0x3B;
    public static final int I2L = 0x3C;
    public static final int I2F = 0x3D;
    public static final int I2D = 0x3E;
    public static final int L2I = 0x3F;
    public static final int L2F = 0x40;
    public static final int L2D = 0x41;
    public static final int F2I = 0x42;
    public static final int F2L = 0x43;
    public static final int F2D = 0x44;
    public static final int D2I = 0x45;
    public static final int D2L = 0x46;
    public static final int D2F = 0x47;
    public static final int I2B = 0x48;
    public static final int I2C = 0x49;
    public static final int I2S = 0x4A;
    public static final int LADD = 0x50;
    public static final int LSUB = 0x51;
    public static final int LMUL = 0x52;
    public static final int LDIV = 0x53;
    public static final int LREM = 0x54;
    public static final int LNEG = 0x55;
    public static final int LSHL = 0x56;
    public static final int LSHR = 0x57;
    public static final int LUSHR = 0x58;
    public static final int LAND = 0x59;
    public static final int LOR = 0x5A;
    public static final int LXOR = 0x5B;
    public static final int LCMP = 0x5C;
    public static final int FADD = 0x60;
    public static final int FSUB = 0x61;
    public static final int FMUL = 0x62;
    public static final int FDIV = 0x63;
    public static final int FREM = 0x64;
    public static final int FNEG = 0x65;
    public static final int DADD = 0x66;
    public static final int DSUB = 0x67;
    public static final int DMUL = 0x68;
    public static final int DDIV = 0x69;
    public static final int DREM = 0x6A;
    public static final int DNEG = 0x6B;
    public static final int FCMPL = 0x6C;
    public static final int FCMPG = 0x6D;
    public static final int DCMPL = 0x6E;
    public static final int DCMPG = 0x6F;

    // References
    public static final int GETSTATIC = 0x70;
    public static final int PUTSTATIC = 0x71;
    public static final int GETFIELD = 0x72;
    public static final int PUTFIELD = 0x73;
    public static final int INVOKEVIRTUAL = 0x74;
    public static final int INVOKESPECIAL = 0x75;
    public static final int INVOKESTATIC = 0x76;
    public static final int INVOKEINTERFACE = 0x77;
    public static final int NEW = 0x78;
    public static final int NEWARRAY = 0x79;
    public static final int ANEWARRAY = 0x7A;
    public static final int NEWARRAY_DIM2 = 0x7E; // e.g. [[I: eager two-dimensional allocation
    public static final int ARRAYLENGTH = 0x7B;
    public static final int CHECKCAST = 0x7C;
    public static final int INSTANCEOF = 0x7D;
    public static final int AALOAD = 0x80;
    public static final int AASTORE = 0x81;
    public static final int BALOAD = 0x82;
    public static final int BASTORE = 0x83;
    public static final int CALOAD = 0x84;
    public static final int CASTORE = 0x85;
    public static final int SALOAD = 0x86;
    public static final int SASTORE = 0x87;
    public static final int IALOAD = 0x88;
    public static final int IASTORE = 0x89;
    public static final int LALOAD = 0x8A;
    public static final int LASTORE = 0x8B;
    public static final int FALOAD = 0x8C;
    public static final int FASTORE = 0x8D;
    public static final int DALOAD = 0x8E;
    public static final int DASTORE = 0x8F;

    // Branches (arg0 = absolute record target)
    public static final int IFEQ = 0x90;
    public static final int IFNE = 0x91;
    public static final int IFLT = 0x92;
    public static final int IFGE = 0x93;
    public static final int IFGT = 0x94;
    public static final int IFLE = 0x95;
    public static final int IF_ICMPEQ = 0x96;
    public static final int IF_ICMPNE = 0x97;
    public static final int IF_ICMPLT = 0x98;
    public static final int IF_ICMPGE = 0x99;
    public static final int IF_ICMPGT = 0x9A;
    public static final int IF_ICMPLE = 0x9B;
    public static final int IF_ACMPEQ = 0x9C;
    public static final int IF_ACMPNE = 0x9D;
    public static final int IFNULL = 0x9E;
    public static final int IFNONNULL = 0x9F;
    public static final int GOTO = 0xA0;

    // Synchronization / exceptions / returns
    public static final int MONITORENTER = 0xB0;
    public static final int MONITOREXIT = 0xB1;
    public static final int ATHROW = 0xB2;
    public static final int IRETURN = 0xB3;
    public static final int LRETURN = 0xB4;
    public static final int FRETURN = 0xB5;
    public static final int DRETURN = 0xB6;
    public static final int ARETURN = 0xB7;
    public static final int RETURN = 0xB8;
    /** End of a V2 program; must be the final record and carries no operands. */
    public static final int END = 0xEF;
}
