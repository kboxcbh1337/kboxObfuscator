package com.kbox.core.verification;

import com.kbox.core.vmp.VmpOp;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import static com.kbox.core.verification.SmtVerifier.Status.*;

/** Bounded proofs only: identity, closed integer expressions, neutral prefixes. */
final class VmpEquivalenceVerifier {
    private VmpEquivalenceVerifier() {}

    static SmtVerifier.VerificationResult verify(byte[] before, Object[] beforeCp,
            int[][] beforeEx, byte[] after, Object[] afterCp, int[][] afterEx) {
        try {
            List<Integer> left = decode(before);
            List<Integer> right = decode(after);
            validateMetadata(before, left, beforeEx);
            validateMetadata(after, right, afterEx);
            if (!Arrays.deepEquals(beforeCp, afterCp))
                return result(UNKNOWN, "constant pools differ", 1);
            if (Arrays.equals(before, after) && sameExceptions(beforeEx, afterEx))
                return result(PROVED, "identical code and metadata", 2);
            if (neutralPrefixes(before, left, beforeEx, after, afterEx))
                return result(PROVED, "neutral prefixes; branches and handlers preserved", 3);
            // Closed, total integer expressions have no reads, writes, calls or exceptions.
            if (empty(beforeEx) && empty(afterEx)) {
                Integer a = closedInt(before, left), b = closedInt(after, right);
                if (a != null && b != null)
                    return result(a.equals(b) ? PROVED : DISPROVED,
                            "closed integer results: " + a + " vs " + b, 3);
            }
            return result(UNKNOWN, "outside bounded proof domain", 3);
        } catch (IllegalArgumentException malformed) {
            return result(UNKNOWN, "malformed program: " + malformed.getMessage(), 1);
        }
    }

    private static SmtVerifier.VerificationResult result(SmtVerifier.Status s, String d, int n) {
        return new SmtVerifier.VerificationResult(s, d, n);
    }

    private static List<Integer> decode(byte[] code) {
        if (code == null || code.length == 0) throw new IllegalArgumentException("empty code");
        List<Integer> offsets = new ArrayList<>();
        for (int pc = 0; pc < code.length;) {
            offsets.add(pc);
            int operands = VmpOp.operandBytes(code[pc] & 255);
            if (operands < 0 || operands > code.length - pc - 1)
                throw new IllegalArgumentException("unknown/truncated instruction at " + pc);
            pc += operands + 1;
        }
        return offsets;
    }

    private static boolean branch(int op) {
        return (op >= 0x30 && op <= 0x3F) || op == 0xC9;
    }

    private static void validateMetadata(byte[] code, List<Integer> offsets, int[][] ex) {
        boolean[] boundary = new boolean[code.length + 1];
        for (int pc : offsets) boundary[pc] = true;
        boundary[code.length] = true;
        for (int pc : offsets) {
            if (branch(code[pc] & 255)) {
                int target = readInt(code, pc + 1);
                if (target < 0 || target >= code.length || !boundary[target])
                    throw new IllegalArgumentException("invalid branch at " + pc);
            }
        }
        if (ex == null) return;
        for (int[] row : ex) {
            if (row == null || row.length != 4 || row[0] < 0 || row[0] >= row[1]
                    || row[1] > code.length || row[2] < 0 || row[2] >= code.length
                    || !boundary[row[0]] || !boundary[row[1]] || !boundary[row[2]])
                throw new IllegalArgumentException("invalid exception table");
        }
    }

    private static boolean empty(int[][] rows) { return rows == null || rows.length == 0; }
    private static boolean sameExceptions(int[][] a, int[][] b) {
        return (empty(a) && empty(b)) || Arrays.deepEquals(a, b);
    }

    /** Independently checks the exact 19-byte, always-taken, stack-neutral prefix. */
    private static boolean prefix(byte[] code, int pc) {
        return code.length - pc >= 19 && code[pc] == VmpOp.ICONST
                && readInt(code, pc + 1) == 0 && code[pc + 5] == VmpOp.IFEQ
                && readInt(code, pc + 6) == pc + 19
                && code[pc + 10] == VmpOp.DUP && code[pc + 11] == VmpOp.POP
                && code[pc + 12] == VmpOp.DUP && code[pc + 13] == VmpOp.POP
                && code[pc + 14] == VmpOp.GOTO && readInt(code, pc + 15) == pc + 19;
    }

    private static boolean neutralPrefixes(byte[] before, List<Integer> offsets, int[][] ex,
                                           byte[] after, int[][] afterEx) {
        Map<Integer, Integer> map = new HashMap<>();
        int next = 0;
        for (int pc : offsets) {
            while (prefix(after, next)) next += 19;
            int len = VmpOp.operandBytes(before[pc] & 255) + 1;
            if (len > after.length - next || before[pc] != after[next]) return false;
            map.put(pc, next);
            if (!branch(before[pc] & 255)) {
                for (int i = 1; i < len; i++) if (before[pc + i] != after[next + i]) return false;
            }
            next += len;
        }
        if (next != after.length) return false;
        map.put(before.length, after.length);
        for (int pc : offsets) {
            if (branch(before[pc] & 255)) {
                Integer target = map.get(readInt(before, pc + 1));
                if (target == null || target != readInt(after, map.get(pc) + 1)) return false;
            }
        }
        if (empty(ex) || empty(afterEx)) return empty(ex) && empty(afterEx);
        if (ex.length != afterEx.length) return false;
        for (int i = 0; i < ex.length; i++) {
            for (int j = 0; j < 3; j++) {
                Integer mapped = map.get(ex[i][j]);
                if (mapped == null || mapped != afterEx[i][j]) return false;
            }
            if (ex[i][3] != afterEx[i][3]) return false;
        }
        return true;
    }

    /** No locals, branches, heap access or non-integer instructions are evaluated. */
    private static Integer closedInt(byte[] code, List<Integer> offsets) {
        int[] stack = new int[offsets.size()];
        int sp = 0;
        Integer value = null;
        for (int pc : offsets) {
            int op = code[pc] & 255;
            if (value != null) {
                if (op != (VmpOp.END & 255) && op != VmpOp.NOP) return null;
            } else if (op == VmpOp.ICONST) stack[sp++] = readInt(code, pc + 1);
            else if (op == VmpOp.NOP) { /* no effect */ }
            else if (op == VmpOp.INEG) {
                if (sp < 1) return null;
                stack[sp - 1] = -stack[sp - 1];
            } else if (op >= VmpOp.IADD && op <= VmpOp.IXOR) {
                if (sp < 2) return null;
                int b = stack[--sp], a = stack[sp - 1];
                if ((op == VmpOp.IDIV || op == VmpOp.IREM) && b == 0) return null;
                switch (op) {
                    case VmpOp.IADD: a += b; break;
                    case VmpOp.ISUB: a -= b; break;
                    case VmpOp.IMUL: a *= b; break;
                    case VmpOp.IDIV: a /= b; break;
                    case VmpOp.IREM: a %= b; break;
                    case VmpOp.ISHL: a <<= b; break;
                    case VmpOp.ISHR: a >>= b; break;
                    case VmpOp.IUSHR: a >>>= b; break;
                    case VmpOp.IAND: a &= b; break;
                    case VmpOp.IOR: a |= b; break;
                    case VmpOp.IXOR: a ^= b; break;
                    default: return null;
                }
                stack[sp - 1] = a;
            } else if (op == (VmpOp.IRETURN & 255) && sp == 1) value = stack[0];
            else return null;
        }
        return value;
    }

    private static int readInt(byte[] code, int pc) {
        return ((code[pc] & 255) << 24) | ((code[pc + 1] & 255) << 16)
                | ((code[pc + 2] & 255) << 8) | (code[pc + 3] & 255);
    }
}
