package com.kbox.core.vmp;

import com.kbox.core.KBoxException;
import com.kbox.runtime.VmpInterpreterV2;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Encodes a V2 {@link VmpTranslator.Result} into the complete KBX2 plaintext
 * container expected by {@link VmpInterpreterV2}.
 *
 * <p>Layout (all integers little-endian):
 * <pre>
 *  32-byte container header
 *  program payload  (20-byte program header + 16-byte records)
 *  constant pool    (int count, then [int kind, int len, UTF-8 bytes])
 *  exception table  (int count rows of 4 ints = 16 bytes each)
 * </pre>
 */
public final class VmpV2Container {
    private VmpV2Container() {}

    private static final int KIND_STRING = 1;
    private static final int KIND_CLASS = 2;
    private static final int KIND_MEMBER = 3;

    /** Encodes the complete authenticated-container plaintext. Never returns null. */
    public static byte[] encode(VmpTranslator.Result r) {
        if (r == null) throw new KBoxException("V2 container: result is null");
        byte[] program = r.code;
        if (program == null || program.length < VmpInterpreterV2.HEADER_BYTES) {
            throw new KBoxException("V2 container: program payload too short");
        }
        ByteBuffer pb = ByteBuffer.wrap(program).order(ByteOrder.LITTLE_ENDIAN);
        int magic = pb.getInt(0);
        int version = pb.getInt(4);
        int recordCount = pb.getInt(8);
        if (magic != VmpInterpreterV2.MAGIC || version != VmpInterpreterV2.VERSION) {
            throw new KBoxException("V2 container: unexpected program header magic/version");
        }
        if (recordCount <= 1 || recordCount > 8_000_000) {
            throw new KBoxException("V2 container: invalid record count " + recordCount);
        }
        long expected = (long) VmpInterpreterV2.HEADER_BYTES
                + (long) recordCount * VmpInterpreterV2.RECORD_BYTES;
        if (expected != (long) program.length) {
            throw new KBoxException("V2 container: payload length does not match record count");
        }

        Object[] cp = r.cpRaw == null ? new Object[0] : r.cpRaw;
        int[] kinds = new int[cp.length];
        byte[][] encoded = new byte[cp.length][];
        long cpSize = 4L;
        for (int i = 0; i < cp.length; i++) {
            Object item = cp[i];
            if (!(item instanceof String)) {
                throw new KBoxException("V2 container: CP entry " + i + " is not a String");
            }
            String s = (String) item;
            if (s.length() < 2 || s.charAt(1) != ':') {
                throw new KBoxException("V2 container: CP entry " + i + " has no kind prefix");
            }
            char tag = s.charAt(0);
            if (tag == 'S') kinds[i] = KIND_STRING;
            else if (tag == 'C') kinds[i] = KIND_CLASS;
            else if (tag == 'M') kinds[i] = KIND_MEMBER;
            else throw new KBoxException("V2 container: unknown CP kind '" + tag + "'");
            encoded[i] = s.substring(2).getBytes(StandardCharsets.UTF_8);
            cpSize += 8L + encoded[i].length;
            if (cpSize > Integer.MAX_VALUE - 8) {
                throw new KBoxException("V2 container: constant pool overflows int");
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
        byte[] exSection = new byte[exCount * 16];
        ByteBuffer eb = ByteBuffer.wrap(exSection).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < exCount; i++) {
            if (ex[i] == null || ex[i].length != 4) {
                throw new KBoxException("V2 container: exception row " + i + " must have 4 ints");
            }
            for (int j = 0; j < 4; j++) eb.putInt(ex[i][j]);
        }

        long total = (long) VmpInterpreterV2.CONTAINER_HEADER_BYTES
                + program.length + cpSection.length + exSection.length;
        if (total > Integer.MAX_VALUE - 8) {
            throw new KBoxException("V2 container: encoded size overflows int");
        }
        ByteBuffer out = ByteBuffer.allocate((int) total).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(VmpInterpreterV2.CONTAINER_MAGIC);
        out.putInt(VmpInterpreterV2.VERSION);
        out.putInt(program.length);
        out.putInt(0); // container flags
        out.putInt(cpSection.length);
        out.putInt(exCount);
        out.putInt(exSection.length);
        out.putInt(0); // reserved
        out.put(program);
        out.put(cpSection);
        out.put(exSection);
        return out.array();
    }
}
