package com.kbox.core.vmp;

import com.kbox.core.KBoxException;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.zip.CRC32;

/**
 * Encodes a V3 {@link VmpTranslator.Result} into the complete KBX3 plaintext
 * container expected by {@code VmpInterpreterV3}.
 *
 * <p>KBX3 is deliberately not a KBX2 extension. Its container header is
 * 48 bytes (12 little-endian ints), the program uses 32-byte headers and
 * 24-byte register records, and every exception row is expanded from the
 * translator's compact four-int form into six ints carrying the dedicated
 * exception register and flags.
 *
 * <pre>
 *  48-byte KBX3 header
 *  program payload (32-byte program header + 24-byte register records)
 *  typed constant pool (int count, then [int kind, int len, UTF-8 bytes])
 *  exception table (int count rows of 6 ints = 24 bytes each)
 * </pre>
 */
public final class VmpV3Container {
    private VmpV3Container() {}

    private static final int KIND_STRING = 1;
    private static final int KIND_CLASS = 2;
    private static final int KIND_MEMBER = 3;
    private static final int KIND_INDY = 4;
    private static final int MAX_RECORDS = 8_000_000;
    private static final int MAX_REGISTERS = 2_000_000;
    private static final int MAX_CP_ENTRIES = 2_000_000;
    private static final int MAX_EXCEPTIONS = 1_000_000;
    private static final int EXPECTED_SCRATCH = VmpTranslatorV3.SCRATCH_REGISTERS;

    /** Encodes the complete KBX3 plaintext. Never returns a partial container. */
    public static byte[] encode(VmpTranslator.Result r) {
        if (r == null) throw new KBoxException("V3 container: result is null");
        if (r.isaVersion != VmpOpV3.VERSION) {
            throw new KBoxException("V3 container: unexpected ISA version " + r.isaVersion);
        }
        byte[] program = r.code;
        if (program == null || program.length < VmpOpV3.HEADER_BYTES + VmpOpV3.RECORD_BYTES) {
            throw new KBoxException("V3 container: program payload too short");
        }
        ByteBuffer pb = ByteBuffer.wrap(program).order(ByteOrder.LITTLE_ENDIAN);
        int magic = pb.getInt(0);
        int version = pb.getInt(4);
        int recordCount = pb.getInt(8);
        int programFlags = pb.getInt(12);
        int programCrc = pb.getInt(16);
        int registerCount = pb.getInt(20);
        int headerMaxLocals = pb.getInt(24);
        int headerMaxStack = pb.getInt(28);
        if (magic != VmpOpV3.MAGIC || version != VmpOpV3.VERSION) {
            throw new KBoxException("V3 container: unexpected program header magic/version");
        }
        if (programFlags != 0) throw new KBoxException("V3 container: program flags must be zero");
        if (recordCount <= 1 || recordCount > MAX_RECORDS) {
            throw new KBoxException("V3 container: invalid record count " + recordCount);
        }
        long expected = (long) VmpOpV3.HEADER_BYTES + (long) recordCount * VmpOpV3.RECORD_BYTES;
        if (expected != (long) program.length) {
            throw new KBoxException("V3 container: payload length does not match record count");
        }
        CRC32 crc = new CRC32();
        crc.update(program, VmpOpV3.HEADER_BYTES, program.length - VmpOpV3.HEADER_BYTES);
        if ((int) crc.getValue() != programCrc) {
            throw new KBoxException("V3 container: program CRC mismatch");
        }
        if (headerMaxLocals < 0 || headerMaxStack < 0 || headerMaxLocals > MAX_REGISTERS
                || headerMaxStack > MAX_REGISTERS) {
            throw new KBoxException("V3 container: invalid program frame dimensions");
        }
        long expectedRegisters = (long) headerMaxLocals + headerMaxStack + EXPECTED_SCRATCH;
        if (expectedRegisters > MAX_REGISTERS) {
            throw new KBoxException("V3 container: register frame exceeds limit");
        }
        if (headerMaxLocals != r.maxLocals || headerMaxStack != r.maxStack
                || registerCount != expectedRegisters || r.registerCount != registerCount) {
            throw new KBoxException("V3 container: translated and header frame metadata disagree");
        }
        if (pb.getInt(VmpOpV3.HEADER_BYTES + (recordCount - 1) * VmpOpV3.RECORD_BYTES) != VmpOpV3.END) {
            throw new KBoxException("V3 container: final record is not END");
        }

        Object[] cp = r.cpRaw == null ? new Object[0] : r.cpRaw;
        if (cp.length > MAX_CP_ENTRIES) {
            throw new KBoxException("V3 container: constant pool has too many entries");
        }
        int[] kinds = new int[cp.length];
        byte[][] encoded = new byte[cp.length][];
        long cpSize = 4L;
        for (int i = 0; i < cp.length; i++) {
            Object item = cp[i];
            if (!(item instanceof String)) {
                throw new KBoxException("V3 container: CP entry " + i + " is not a String");
            }
            String s = (String) item;
            if (s.length() < 2 || s.charAt(1) != ':') {
                throw new KBoxException("V3 container: CP entry " + i + " has no kind prefix");
            }
            char tag = s.charAt(0);
            String payload = s.substring(2);
            if (tag == 'S') {
                kinds[i] = KIND_STRING;
            } else if (tag == 'C') {
                kinds[i] = KIND_CLASS;
                validateClassOrDescriptor(payload, i);
            } else if (tag == 'M') {
                kinds[i] = KIND_MEMBER;
                validateMember(payload, i);
            } else if (tag == 'I') {
                kinds[i] = KIND_INDY;
            } else {
                throw new KBoxException("V3 container: unknown CP kind '" + tag + "' at " + i);
            }
            encoded[i] = payload.getBytes(StandardCharsets.UTF_8);
            cpSize += 8L + encoded[i].length;
            if (cpSize > Integer.MAX_VALUE - 8) {
                throw new KBoxException("V3 container: constant pool overflows int");
            }
        }
        ByteBuffer cpb = ByteBuffer.allocate((int) cpSize).order(ByteOrder.LITTLE_ENDIAN);
        cpb.putInt(cp.length);
        for (int i = 0; i < cp.length; i++) {
            cpb.putInt(kinds[i]);
            cpb.putInt(encoded[i].length);
            cpb.put(encoded[i]);
        }
        byte[] cpSection = cpb.array();

        int[][] ex = r.exceptions;
        int exCount = ex == null ? 0 : ex.length;
        if (exCount > MAX_EXCEPTIONS) {
            throw new KBoxException("V3 container: exception table has too many rows");
        }
        int endIndex = recordCount - 1;
        byte[] exSection = new byte[exCount * 24];
        ByteBuffer eb = ByteBuffer.wrap(exSection).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < exCount; i++) {
            if (ex[i] == null || ex[i].length != 4) {
                throw new KBoxException("V3 container: exception row " + i + " must have 4 ints");
            }
            int start = ex[i][0];
            int end = ex[i][1];
            int handler = ex[i][2];
            int catchCp = ex[i][3];
            if (start < 0 || end < start || end > endIndex || handler < 0 || handler >= endIndex) {
                throw new KBoxException("V3 container: exception range invalid at row " + i);
            }
            if (catchCp != VmpOpV3.CATCH_ANY) {
                if (catchCp < 0 || catchCp >= cp.length || kinds[catchCp] != KIND_CLASS) {
                    throw new KBoxException("V3 container: exception catch CP invalid at row " + i);
                }
            }
            eb.putInt(start);
            eb.putInt(end);
            eb.putInt(handler);
            eb.putInt(catchCp);
            eb.putInt(headerMaxLocals); // dedicated exception register: first operand-stack slot
            eb.putInt(0);               // exception-row flags
        }

        long total = (long) VmpOpV3.CONTAINER_HEADER_BYTES
                + program.length + cpSection.length + exSection.length;
        if (total > Integer.MAX_VALUE - 8) {
            throw new KBoxException("V3 container: encoded size overflows int");
        }
        ByteBuffer out = ByteBuffer.allocate((int) total).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(VmpOpV3.CONTAINER_MAGIC);
        out.putInt(VmpOpV3.VERSION);
        out.putInt(program.length);
        out.putInt(0);                 // container flags
        out.putInt(cpSection.length);
        out.putInt(exCount);
        out.putInt(exSection.length);
        out.putInt(0);                 // reserved
        out.putInt(recordCount);       // cross-check metadata
        out.putInt(registerCount);
        out.putInt(headerMaxLocals);
        out.putInt(headerMaxStack);
        out.put(program);
        out.put(cpSection);
        out.put(exSection);
        return out.array();
    }

    private static void validateClassOrDescriptor(String payload, int index) {
        if (payload == null || payload.isEmpty()) {
            throw new KBoxException("V3 container: empty class CP at " + index);
        }
        if (payload.charAt(0) == '[') {
            if (!validFieldDesc(payload)) {
                throw new KBoxException("V3 container: array class CP invalid at " + index);
            }
            return;
        }
        if (payload.charAt(0) == 'L' && payload.endsWith(";")) {
            if (!validFieldDesc(payload)) {
                throw new KBoxException("V3 container: reference class CP invalid at " + index);
            }
            return;
        }
        if (payload.length() == 1 && "ZBCSIJFDV".indexOf(payload.charAt(0)) >= 0) return;
        if (!validInternalName(payload)) {
            throw new KBoxException("V3 container: class/internal name invalid at " + index);
        }
    }

    private static void validateMember(String payload, int index) {
        String[] q = payload.split("\u0000", -1);
        if (q.length != 3) throw new KBoxException("V3 container: member CP shape invalid at " + index);
        String owner = q[0];
        if (!validInternalName(owner) && !validFieldDesc(owner)) {
            throw new KBoxException("V3 container: member owner invalid at " + index);
        }
        String name = q[1];
        if (name.isEmpty() || !validMemberName(name)) {
            throw new KBoxException("V3 container: member name invalid at " + index);
        }
        String desc = q[2];
        if (desc.startsWith("(")) {
            if (!validMethodDesc(desc)) {
                throw new KBoxException("V3 container: method descriptor invalid at " + index);
            }
        } else if (!validFieldDesc(desc)) {
            throw new KBoxException("V3 container: field descriptor invalid at " + index);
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
        if (n.indexOf('.') >= 0 || n.indexOf(';') >= 0 || n.indexOf('[') >= 0 || n.indexOf('\u0000') >= 0) return false;
        if (n.indexOf("//") >= 0 || n.startsWith("/") || n.endsWith("/")) return false;
        for (String part : n.split("/", -1)) if (part.isEmpty()) return false;
        return true;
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
            if ("ZBCSIJFD".indexOf(c) >= 0) {
                i++;
            } else if (c == 'L') {
                int semi = d.indexOf(';', i + 1);
                if (semi < 0) return false;
                if (!validInternalName(d.substring(i + 1, semi))) return false;
                i = semi + 1;
            } else {
                return false;
            }
            if (i - start > 255) return false;
        }
        if (i >= d.length() || d.charAt(i) != ')') return false;
        i++;
        if (i == d.length() - 1 && d.charAt(i) == 'V') return true;
        return validFieldDesc(d.substring(i));
    }
}
