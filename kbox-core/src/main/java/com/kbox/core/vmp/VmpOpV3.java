package com.kbox.core.vmp;

/**
 * NextGen1219 VMP ISA v3: an independent register-machine ISA.
 *
 * <p>Unlike V2's stack machine, operands name VM registers directly. JVM local
 * slot {@code i} maps to register {@code i}, and JVM operand-stack physical
 * slot {@code s} maps to register {@code maxLocals + s}. Category-2 values use
 * two consecutive physical registers. Scratch registers start at
 * {@code maxLocals + maxStack}.
 *
 * <p>Wire format is structurally separate from V2: 32-byte program header,
 * 24-byte fixed records with six 32-bit fields, and a 48-byte KBX3 container
 * header. Stack manipulation opcodes are deliberately absent: the translator
 * lowers DUP/SWAP families into explicit register moves.
 */
public final class VmpOpV3 {
    private VmpOpV3() {}

    public static final int VERSION = 3;
    public static final int MAGIC = 0x4B425633;          // "KBV3"
    public static final int CONTAINER_MAGIC = 0x4B425833; // "KBX3"
    public static final int HEADER_BYTES = 32;
    public static final int RECORD_BYTES = 24;
    public static final int CONTAINER_HEADER_BYTES = 48;

    // Constants and typed moves. dst = destination register.
    public static final int NOP = 0x01;
    public static final int ACONST_NULL = 0x02;
    public static final int ICONST = 0x03;
    public static final int LCONST = 0x04;
    public static final int FCONST = 0x05;
    public static final int DCONST = 0x06;
    public static final int STRING = 0x07;
    public static final int CLASS = 0x08;
    public static final int MOVE = 0x09;                 // dst, srcA (same width)
    public static final int MOVE_WIDE = 0x0A;            // dst, srcA (two-register move)

    // Local/register loads and stores (register-oriented; kept distinct for
    // frame verification and narrower audit/debug reports).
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
    public static final int IINC = 0x1D;                 // dst/srcA=same register, imm=delta

    // Integer arithmetic: dst = srcA op srcB.
    public static final int IADD = 0x30, ISUB = 0x31, IMUL = 0x32, IDIV = 0x33;
    public static final int IREM = 0x34, INEG = 0x35, ISHL = 0x36, ISHR = 0x37;
    public static final int IUSHR = 0x38, IAND = 0x39, IOR = 0x3A, IXOR = 0x3B;
    public static final int I2L = 0x3C, I2F = 0x3D, I2D = 0x3E, L2I = 0x3F;
    public static final int L2F = 0x40, L2D = 0x41, F2I = 0x42, F2L = 0x43;
    public static final int F2D = 0x44, D2I = 0x45, D2L = 0x46, D2F = 0x47;
    public static final int I2B = 0x48, I2C = 0x49, I2S = 0x4A;

    // Long arithmetic: dst = srcA op srcB (srcB may be cat1 for shifts).
    public static final int LADD = 0x50, LSUB = 0x51, LMUL = 0x52, LDIV = 0x53;
    public static final int LREM = 0x54, LNEG = 0x55, LSHL = 0x56, LSHR = 0x57;
    public static final int LUSHR = 0x58, LAND = 0x59, LOR = 0x5A, LXOR = 0x5B;
    public static final int LCMP = 0x5C;

    // Floating point.
    public static final int FADD = 0x60, FSUB = 0x61, FMUL = 0x62, FDIV = 0x63;
    public static final int FREM = 0x64, FNEG = 0x65, DADD = 0x66, DSUB = 0x67;
    public static final int DMUL = 0x68, DDIV = 0x69, DREM = 0x6A, DNEG = 0x6B;
    public static final int FCMPL = 0x6C, FCMPG = 0x6D, DCMPL = 0x6E, DCMPG = 0x6F;

    // References. imm = constant-pool member/class index; srcA = receiver/base;
    // srcB = first value/argument register; aux = argument-register count.
    public static final int GETSTATIC = 0x70;
    public static final int PUTSTATIC = 0x71;
    public static final int GETFIELD = 0x72;
    public static final int PUTFIELD = 0x73;
    public static final int INVOKEVIRTUAL = 0x74;
    public static final int INVOKESPECIAL = 0x75;
    public static final int INVOKESTATIC = 0x76;
    public static final int INVOKEINTERFACE = 0x77;
    public static final int INVOKEDYNAMIC = 0x78;
    public static final int NEW = 0xC0;
    public static final int CONSTRUCTOR = 0xC1;
    public static final int NEWARRAY = 0x79;
    public static final int ANEWARRAY = 0x7A;
    public static final int ARRAYLENGTH = 0x7B;
    public static final int CHECKCAST = 0x7C;
    public static final int INSTANCEOF = 0x7D;
    public static final int NEWARRAY_DIM2 = 0x7E;

    // Array loads/stores: dst/srcA, base, index/value in registers.
    public static final int AALOAD = 0x80, AASTORE = 0x81, BALOAD = 0x82, BASTORE = 0x83;
    public static final int CALOAD = 0x84, CASTORE = 0x85, SALOAD = 0x86, SASTORE = 0x87;
    public static final int IALOAD = 0x88, IASTORE = 0x89, LALOAD = 0x8A, LASTORE = 0x8B;
    public static final int FALOAD = 0x8C, FASTORE = 0x8D, DALOAD = 0x8E, DASTORE = 0x8F;

    // Branches compare srcA (and srcB for binary forms); aux = absolute record target.
    public static final int IFEQ = 0x90, IFNE = 0x91, IFLT = 0x92, IFGE = 0x93;
    public static final int IFGT = 0x94, IFLE = 0x95, IF_ICMPEQ = 0x96, IF_ICMPNE = 0x97;
    public static final int IF_ICMPLT = 0x98, IF_ICMPGE = 0x99, IF_ICMPGT = 0x9A;
    public static final int IF_ICMPLE = 0x9B, IF_ACMPEQ = 0x9C, IF_ACMPNE = 0x9D;
    public static final int IFNULL = 0x9E, IFNONNULL = 0x9F, GOTO = 0xA0;

    public static final int ATHROW = 0xB2;
    public static final int IRETURN = 0xB3, LRETURN = 0xB4, FRETURN = 0xB5;
    public static final int DRETURN = 0xB6, ARETURN = 0xB7, RETURN = 0xB8;
    public static final int END = 0xEF;

    public static final int CATCH_ANY = -1;
}
