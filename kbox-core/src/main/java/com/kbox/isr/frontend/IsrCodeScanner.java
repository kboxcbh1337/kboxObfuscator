package com.kbox.isr.frontend;

import java.util.ArrayList;
import java.util.List;

/**
 * Independent bytecode scanner over a raw {@code Code} array.
 *
 * <p>ASM's tree model does not retain bytecode offsets. ISR-X needs an exact
 * instruction-index -> BCI mapping for semantic contracts, so this scanner
 * decodes the instruction stream itself (JVMS §6) and returns every opcode with
 * its offset. The caller cross-checks this sequence against ASM's instruction
 * list; a mismatch is reported instead of being hidden.</p>
 *
 * <p>Reserved opcodes (0xCA..0xFF) and malformed {@code wide}/{@code switch}
 * forms are hard errors.</p>
 */
public final class IsrCodeScanner {

    private static final byte[] FIXED_SIZE = new byte[256];

    static {
        for (int i = 0; i < FIXED_SIZE.length; i++) {
            FIXED_SIZE[i] = -1;
        }
        for (int op = 0x00; op <= 0x0F; op++) {
            FIXED_SIZE[op] = 1;
        }
        FIXED_SIZE[0x10] = 2; // bipush
        FIXED_SIZE[0x11] = 3; // sipush
        FIXED_SIZE[0x12] = 2; // ldc
        FIXED_SIZE[0x13] = 3; // ldc_w
        FIXED_SIZE[0x14] = 3; // ldc2_w
        for (int op = 0x15; op <= 0x19; op++) {
            FIXED_SIZE[op] = 2; // iload..aload
        }
        for (int op = 0x1A; op <= 0x35; op++) {
            FIXED_SIZE[op] = 1; // iload_0..saload
        }
        for (int op = 0x36; op <= 0x3A; op++) {
            FIXED_SIZE[op] = 2; // istore..astore
        }
        for (int op = 0x3B; op <= 0x83; op++) {
            FIXED_SIZE[op] = 1; // istore_0..lxor
        }
        FIXED_SIZE[0x84] = 3; // iinc
        for (int op = 0x85; op <= 0x98; op++) {
            FIXED_SIZE[op] = 1; // conversions / comparisons
        }
        for (int op = 0x99; op <= 0xA8; op++) {
            FIXED_SIZE[op] = 3; // if* / goto / jsr
        }
        FIXED_SIZE[0xA9] = 2; // ret
        // 0xAA tableswitch / 0xAB lookupswitch are variable
        for (int op = 0xAC; op <= 0xB1; op++) {
            FIXED_SIZE[op] = 1; // returns
        }
        for (int op = 0xB2; op <= 0xB8; op++) {
            FIXED_SIZE[op] = 3; // get/put/invoke(virtual|special|static)
        }
        FIXED_SIZE[0xB9] = 5; // invokeinterface
        FIXED_SIZE[0xBA] = 5; // invokedynamic
        FIXED_SIZE[0xBB] = 3; // new
        FIXED_SIZE[0xBC] = 2; // newarray
        FIXED_SIZE[0xBD] = 3; // anewarray
        FIXED_SIZE[0xBE] = 1; // arraylength
        FIXED_SIZE[0xBF] = 1; // athrow
        FIXED_SIZE[0xC0] = 3; // checkcast
        FIXED_SIZE[0xC1] = 3; // instanceof
        FIXED_SIZE[0xC2] = 1; // monitorenter
        FIXED_SIZE[0xC3] = 1; // monitorexit
        // 0xC4 wide is variable
        FIXED_SIZE[0xC5] = 4; // multianewarray
        FIXED_SIZE[0xC6] = 3; // ifnull
        FIXED_SIZE[0xC7] = 3; // ifnonnull
        FIXED_SIZE[0xC8] = 5; // goto_w
        FIXED_SIZE[0xC9] = 5; // jsr_w
        // 0xCA..0xFF stay -1 (reserved / implementation dependent)
    }

    /** Decoded instruction stream. */
    public static final class Result {
        private final int[] offsets;
        private final int[] opcodes;

        Result(int[] offsets, int[] opcodes) {
            this.offsets = offsets;
            this.opcodes = opcodes;
        }

        public int getInstructionCount() {
            return offsets.length;
        }

        public int getOffset(int index) {
            return offsets[index];
        }

        public int getOpcode(int index) {
            return opcodes[index];
        }

        public int[] getOffsets() {
            int[] copy = new int[offsets.length];
            System.arraycopy(offsets, 0, copy, 0, offsets.length);
            return copy;
        }

        public int[] getOpcodes() {
            int[] copy = new int[opcodes.length];
            System.arraycopy(opcodes, 0, copy, 0, opcodes.length);
            return copy;
        }
    }

    private IsrCodeScanner() {
    }

    public static Result scan(byte[] code) throws IsrClassFormatException {
        if (code == null) {
            throw new IsrClassFormatException("Code array is null");
        }
        List<Integer> offsets = new ArrayList<Integer>();
        List<Integer> opcodes = new ArrayList<Integer>();
        List<Integer> targets = new ArrayList<Integer>();
        int p = 0;
        while (p < code.length) {
            int op = code[p] & 0xFF;
            if (op >= 0xCA) {
                throw new IsrClassFormatException("Reserved opcode 0x"
                        + Integer.toHexString(op) + " at code offset " + p);
            }
            offsets.add(Integer.valueOf(p));
            // The "wide" prefix is reported with its effective opcode, which is
            // the form ASM exposes through MethodVisitor.visitVarInsn/visitIincInsn.
            int recordedOpcode = op;
            int size;
            if (op == 0xAA) {
                size = tableSwitchSize(code, p, targets);
            } else if (op == 0xAB) {
                size = lookupSwitchSize(code, p, targets);
            } else if (op == 0xC4) {
                size = wideSize(code, p);
                recordedOpcode = code[p + 1] & 0xFF;
            } else {
                size = FIXED_SIZE[op];
                if (size < 0) {
                    throw new IsrClassFormatException("Unknown opcode 0x"
                            + Integer.toHexString(op) + " at code offset " + p);
                }
                if (op >= 0x99 && op <= 0xA8) {
                    targets.add(Integer.valueOf(p + s2(code, p + 1)));
                } else if (op == 0xC6 || op == 0xC7) {
                    targets.add(Integer.valueOf(p + s2(code, p + 1)));
                } else if (op == 0xC8 || op == 0xC9) {
                    targets.add(Integer.valueOf(p + s4(code, p + 1)));
                }
            }
            if (size <= 0 || p + size > code.length) {
                throw new IsrClassFormatException("Instruction at offset " + p
                        + " overruns code (size " + size + ", code "
                        + code.length + ")");
            }
            opcodes.add(Integer.valueOf(recordedOpcode));
            p += size;
        }
        if (p != code.length) {
            throw new IsrClassFormatException("Code scan ended at " + p
                    + " of " + code.length);
        }

        boolean[] starts = new boolean[code.length];
        for (Integer off : offsets) {
            starts[off.intValue()] = true;
        }
        for (Integer target : targets) {
            int t = target.intValue();
            if (t < 0 || t >= code.length || !starts[t]) {
                throw new IsrClassFormatException("Branch target " + t
                        + " is not an instruction boundary");
            }
        }

        int n = offsets.size();
        int[] offs = new int[n];
        int[] ops = new int[n];
        for (int i = 0; i < n; i++) {
            offs[i] = offsets.get(i).intValue();
            ops[i] = opcodes.get(i).intValue();
        }
        return new Result(offs, ops);
    }

    private static int tableSwitchSize(byte[] code, int p, List<Integer> targets)
            throws IsrClassFormatException {
        int pad = (4 - ((p + 1) & 3)) & 3;
        int base = p + 1 + pad;
        need(code, base, 12, "tableswitch header at " + p);
        targets.add(Integer.valueOf(p + s4(code, base)));
        int low = s4(code, base + 4);
        int high = s4(code, base + 8);
        if (high < low) {
            throw new IsrClassFormatException("tableswitch low > high at " + p);
        }
        long count = (long) high - (long) low + 1L;
        long size = 1L + pad + 12L + count * 4L;
        if (size > code.length - p) {
            throw new IsrClassFormatException("tableswitch overruns code at " + p);
        }
        for (int i = 0; i < count; i++) {
            targets.add(Integer.valueOf(p + s4(code, base + 12 + i * 4)));
        }
        return (int) size;
    }

    private static int lookupSwitchSize(byte[] code, int p, List<Integer> targets)
            throws IsrClassFormatException {
        int pad = (4 - ((p + 1) & 3)) & 3;
        int base = p + 1 + pad;
        need(code, base, 8, "lookupswitch header at " + p);
        targets.add(Integer.valueOf(p + s4(code, base)));
        int pairs = s4(code, base + 4);
        if (pairs < 0) {
            throw new IsrClassFormatException("Negative lookupswitch pair count at " + p);
        }
        long size = 1L + pad + 8L + (long) pairs * 8L;
        if (size > code.length - p) {
            throw new IsrClassFormatException("lookupswitch overruns code at " + p);
        }
        int previous = Integer.MIN_VALUE;
        for (int i = 0; i < pairs; i++) {
            int key = s4(code, base + 8 + i * 8);
            if (i > 0 && key <= previous) {
                throw new IsrClassFormatException("lookupswitch keys not sorted at " + p);
            }
            previous = key;
            targets.add(Integer.valueOf(p + s4(code, base + 12 + i * 8)));
        }
        return (int) size;
    }

    private static int wideSize(byte[] code, int p) throws IsrClassFormatException {
        need(code, p, 2, "wide at " + p);
        int op = code[p + 1] & 0xFF;
        if (op == 0x84) {
            return 6; // wide iinc
        }
        if ((op >= 0x15 && op <= 0x19) || (op >= 0x36 && op <= 0x3A) || op == 0xA9) {
            return 4;
        }
        throw new IsrClassFormatException("Invalid wide opcode 0x"
                + Integer.toHexString(op) + " at " + p);
    }

    private static void need(byte[] b, int off, int len, String what)
            throws IsrClassFormatException {
        if (off < 0 || len < 0 || off + len > b.length) {
            throw new IsrClassFormatException("Truncated " + what);
        }
    }

    private static int s2(byte[] b, int off) throws IsrClassFormatException {
        need(b, off, 2, "s2 at " + off);
        return (short) (((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF));
    }

    private static int s4(byte[] b, int off) throws IsrClassFormatException {
        need(b, off, 4, "s4 at " + off);
        return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
    }
}
