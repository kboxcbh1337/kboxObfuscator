package com.kbox.core.vmp;

import com.kbox.core.KBoxException;
import com.kbox.core.log.KBoxLog;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.InsnList;
import org.objectweb.asm.tree.LabelNode;
import org.objectweb.asm.tree.LineNumberNode;
import org.objectweb.asm.tree.LocalVariableNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.TryCatchBlockNode;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.security.SecureRandom;
import java.util.Map;
import java.util.HashMap;

/**
 * Rewrites a class so that each VMP-eligible method body is:
 * <ol>
 *   <li>Translated to a {@code byte[]} VMP program (via {@link VmpTranslator}).</li>
 *   <li>Stored in a synthetic {@code static byte[]} field named {@code $vmp_<n>}.
 *       plus a sibling {@code Object[]} field holding the constant-pool spec.</li>
 *   <li>The original method body is replaced with a stub that builds a
 *       {@link com.kbox.runtime.VmpInterpreter.VmpMethod} on first call (cached in a
 *       static {@code $vmpmethod_<n>} field), wraps primitive args in their
 *       boxed types, then calls {@code VmpInterpreter.execute(...)}.</li>
 * </ol>
 *
 * Methods that fail translation fall back to obfuscation (logged).
 */
public final class VmpMethodInjector {

    private static final String TAG = "vmp";
    private static final String INTERPRETER = "com/kbox/runtime/VmpInterpreter";
    private static final String INTERPRETER_METHOD = "com/kbox/runtime/VmpInterpreter$VmpMethod";
    private static final String INTERPRETER_V2 = "com/kbox/runtime/VmpInterpreterV2";
    private static final String INTERPRETER_V2_METHOD = "com/kbox/runtime/VmpInterpreterV2$V2Method";
    private static final String INTERPRETER_V3 = "com/kbox/runtime/VmpInterpreterV3";
    private static final String INTERPRETER_V3_METHOD = "com/kbox/runtime/VmpInterpreterV3$V3Method";
    private static final String HETERO_RUNTIME = "com/kbox/runtime/HeteroVmpRuntime";
    private static final String HETERO_METHOD = "com/kbox/runtime/HeteroVmpRuntime$HeteroMethod";
    private static final String[] HETERO_ROLE_METHODS = {
            "executeBusiness", "executeData", "executeState", "executeScheduler",
            "executeToken", "executeHybrid", "executeHelper"
    };
    private static final SecureRandom VMP_RNG = new SecureRandom();

    /** BrainfuckShield 强度（0=off）。>0 时每个 VMP 方法的密文流被重编码成磁带程序。 */
    private final int bfLevel;
    /** 每构建随机 buildSalt（与每方法 K 共同派生私有方言）。 */
    private final int bfBuildSalt;

    public VmpMethodInjector() {
        this(0, 0);
    }

    public VmpMethodInjector(int bfLevel, int bfBuildSalt) {
        this.bfLevel = Math.max(0, Math.min(3, bfLevel));
        this.bfBuildSalt = bfBuildSalt;
    }

    /**
     * Per-method opcode twin (double-state dispatch mask). Derived from the
     * method's 32-byte key K so both the build (masking) and the runtime
     * (VmpInterpreter dispatch) agree WITHOUT extra fields. Nonzero.
     */
    static int opcodeTwin(byte[] key) {
        int t = (key != null && key.length > 0) ? (key[0] & 0xFF) : 0;
        if (t == 0 && key != null && key.length > 1) t = key[key.length - 1] & 0xFF;
        return (t == 0) ? 0xB1 : t;
    }

    /**
     * Deterministic slot permutation derived from K. Both the build and the runtime
     * derive the SAME permutation (no field emitted). The constant-pool is stored
     * with {@code encCp[perm[i]] = encrypt(logical[i])}, so the VM's natural slot
     * index i maps to physical slot perm[i] — a static dump cannot tell which slot
     * holds which constant.
     */
    static int[] slotPerm(byte[] K, int n) {
        int[] p = new int[n];
        for (int i = 0; i < n; i++) p[i] = i;
        if (n <= 1) return p;
        long s = 0x6A09E667F3BCC909L;
        byte[] kb = (K == null) ? new byte[0] : K;
        for (byte b : kb) s = ((s ^ (b & 0xFF)) * 0x100000001B3L);
        for (int i = n - 1; i > 0; i--) {
            s ^= s >>> 12; s ^= s << 25; s ^= s >>> 27; s *= 0x2545F4914F6CDD1DL;
            int j = (int) (Long.remainderUnsigned(s, i + 1L));
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        return p;
    }

    /**
     * Deterministic per-method 256-entry opcode permutation derived from K. Maps
     * the REAL opcode to the STORED opcode: {@code stored = perm[real] ^ twin}.
     * The interpreter inverts it at dispatch time with {@code invPerm[stored ^ twin]}
     * (= {@code real}). Because K is randomly generated per method per build, every
     * KBox build gets a different virtual opcode mapping — no two builds share a
     * byte-identical VMP instruction stream. MUST match VmpInterpreter.opcodePerm.
     */
    static int[] opcodePerm(byte[] K) {
        int[] p = new int[256];
        for (int i = 0; i < 256; i++) p[i] = i;
        long s = 0x243F6A8885A308D3L;   // distinct domain constant from slotPerm
        byte[] kb = (K == null) ? new byte[0] : K;
        for (byte b : kb) s = ((s ^ (b & 0xFF)) * 0x100000001B3L);
        for (int i = 255; i > 0; i--) {
            s ^= s >>> 12; s ^= s << 25; s ^= s >>> 27; s *= 0x2545F4914F6CDD1DL;
            int j = (int) (Long.remainderUnsigned(s, i + 1L));
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        return p;
    }

    /**
     * Deterministic per-method 256-entry micro-operation permutation derived from
     * K. Independent domain from {@link #opcodePerm} (different seed constant).
     *
     * <p>The VMP interpreter's DISPATCH is data-driven: after the twin-mask
     * collapse the stored opcode byte is mapped straight to a micro-operation
     * slot {@code mo} in a per-method handler table via the composite permutation
     * ({@code microPerm ∘ invPerm}) — the real VmpOp is NEVER materialized in a
     * register, and every method/build lays its handler table out differently.
     * Because K is random per method per build, no two builds share a byte-identical
     * dispatch layout. MUST match VmpInterpreter.VmpMethod.microPerm.
     */
    static int[] microPerm(byte[] K) {
        int[] p = new int[256];
        for (int i = 0; i < 256; i++) p[i] = i;
        long s = 0xA4093822299F31D0L;   // distinct domain constant from slotPerm/opcodePerm
        byte[] kb = (K == null) ? new byte[0] : K;
        for (byte b : kb) s = ((s ^ (b & 0xFF)) * 0x100000001B3L);
        for (int i = 255; i > 0; i--) {
            s ^= s >>> 12; s ^= s << 25; s ^= s >>> 27; s *= 0x2545F4914F6CDD1DL;
            int j = (int) (Long.remainderUnsigned(s, i + 1L));
            int t = p[i]; p[i] = p[j]; p[j] = t;
        }
        return p;
    }

    /** Inverse of a permutation array. */
    static int[] inversePerm(int[] perm) {
        int[] inv = new int[perm.length];
        for (int i = 0; i < perm.length; i++) inv[perm[i]] = i;
        return inv;
    }

    /**
     * Composite dispatch permutation: {@code composite[t] = microPerm[invPerm[t]]}.
     * At runtime {@code mo = composite[storedOpcode ^ twin]} yields the handler slot
     * without ever revealing the real VmpOp. The build logs its fingerprint for
     * cross-build ISA-polymorphism verification (see {@code kbox.vmp.permDump}).
     */
    static int[] compositePerm(int[] opcodePerm, int[] microPerm) {
        int[] inv = inversePerm(opcodePerm);
        int[] c = new int[256];
        for (int t = 0; t < 256; t++) c[t] = microPerm[inv[t]];
        return c;
    }

    /** FNV-1a 32-bit fingerprint of a permutation array (for permDump logging). */
    static String fnvHex(int[] a) {
        int h = 0x811c9dc5;
        for (int v : a) {
            h ^= (v & 0xFF); h *= 0x01000193;
            h ^= (v >>> 8) & 0xFF; h *= 0x01000193;
        }
        return String.format("%08x", h);
    }

    /*
     * VMP operand length (bytes after the opcode) for the interpreter's current
     * instruction set. MUST match VmpInterpreter's per-opcode pc advance. Used by
     * {@link #applyOpcodeMask} to locate every opcode byte so the per-method twin
     * can be XORed into them (delivering per-method opcode disorder).
     */
    static final int[] OP_LEN = new int[256];
    static {
        opLen(0x01, 0);              // ACONST_NULL
        opLen(0x02, 4); opLen(0x03, 8); opLen(0x04, 4); opLen(0x05, 8); // consts
        opLen(0x06, 4); opLen(0x07, 4);                                 // STRING/CLASS
        opLen(0x10, 2); opLen(0x11, 2); opLen(0x12, 2); opLen(0x13, 2); opLen(0x14, 2); // loads
        opLen(0x18, 2); opLen(0x19, 2); opLen(0x1A, 2); opLen(0x1B, 2); opLen(0x1C, 2); // stores
        for (int op = 0x2C; op <= 0x2C; op++) opLen(op, 6);             // IINC
        for (int op = 0x30; op <= 0x3F; op++) opLen(op, 4);             // IF*/GOTO (incl 0x3E)
        opLen(0x50, 4); opLen(0x51, 4); opLen(0x52, 4); opLen(0x53, 4); // GET/PUT STATIC/FIELD
        opLen(0x60, 4); opLen(0x61, 4); opLen(0x62, 4); opLen(0x63, 4); // invoke
        opLen(0x70, 4); opLen(0x71, 4); opLen(0x72, 4);                 // NEW/NEWARRAY/ANEWARRAY
        opLen(0x78, 4); opLen(0x79, 4);                                 // CHECKCAST/INSTANCEOF
        opLen(0xC9, 4);                                                 // IF_ACMPNE
    }
    private static void opLen(int op, int len) { OP_LEN[op] = len; }
    private static int operandLen(int op) { return (op >= 0 && op < 256) ? OP_LEN[op] : 0; }

    /**
     * Applies the per-method opcode permutation + twin mask to the program:
     * each opcode byte becomes {@code perm[real] ^ twin}. The interpreter recovers
     * the real opcode via its two-state dispatch {@code (st1 ^ st2) == twin}
     * followed by {@code invPerm[stored ^ twin]}. Only opcode bytes are touched;
     * operands are untouched. {@code perm} maps the ORIGINAL opcode to the stored
     * value; the walker uses the original opcode to advance, so the permutation
     * never perturbs the layout.
     */
    static void applyOpcodeMask(byte[] code, int[] perm, int twin) {
        int n = code.length;
        int pc = 0;
        while (pc < n) {
            int op = code[pc] & 0xFF;
            code[pc] = (byte) ((perm[op] ^ twin) & 0xFF);
            if (op == 0xFF) break; // END
            pc += 1 + operandLen(op);
        }
    }

    /** Encrypts a VMP program byte array with a random key. Returns encrypted bytes + wrapped key. */
    static class EncryptedProgram {
        final byte[] code;
        final Object[] cpRaw;
        final byte[] wrappedK;   // K wrapped (AES-GCM) under the product master — NEVER bare
        final int maxLocals;
        final int maxStack;
        final int argCount;
        final int retSort;
        final int[][] exceptions;
        EncryptedProgram(byte[] code, Object[] cpRaw, byte[] wrappedK,
                         int maxLocals, int maxStack, int argCount, int retSort, int[][] exceptions) {
            this.code = code; this.cpRaw = cpRaw; this.wrappedK = wrappedK;
            this.maxLocals = maxLocals; this.maxStack = maxStack;
            this.argCount = argCount; this.retSort = retSort; this.exceptions = exceptions;
        }
    }

    /** Encrypted KBX2 container plus every descriptor needed to rebuild V2Method. */
    static final class EncryptedV2Program {
        final byte[] cipher;
        final byte[] wrappedKey;
        final byte[] nonce;
        final byte[] tag;
        final String owner;
        final String name;
        final String desc;
        final int maxLocals;
        final int maxStack;
        final int argCount;
        final int retSort;
        final int[] argSorts;
        EncryptedV2Program(byte[] cipher, byte[] wrappedKey, byte[] nonce, byte[] tag,
                           String owner, String name, String desc,
                           int maxLocals, int maxStack, int argCount, int retSort, int[] argSorts) {
            this.cipher = cipher; this.wrappedKey = wrappedKey; this.nonce = nonce; this.tag = tag;
            this.owner = owner; this.name = name; this.desc = desc;
            this.maxLocals = maxLocals; this.maxStack = maxStack;
            this.argCount = argCount; this.retSort = retSort; this.argSorts = argSorts;
        }
    }

    /**
     * Encrypts the complete KBX2 plaintext container with ChaCha20-Poly1305.
     * The 32-byte data key is random per method and wrapped with AES-GCM under
     * the per-build product master; only the wrapped key ships in the class.
     * AAD binds owner/name/desc/frame metadata so any relocation or metadata
     * edit fails authentication before parsing.
     */
    static EncryptedV2Program encryptV2(VmpTranslator.Result r, String owner, String name, String desc) {
        if (r.isaVersion != VmpOpV2.VERSION) {
            throw new KBoxException("encryptV2 received ISA " + r.isaVersion);
        }
        byte[] plain = VmpV2Container.encode(r);
        byte[] key = new byte[32];
        VMP_RNG.nextBytes(key);
        byte[] nonce = new byte[com.kbox.runtime.ChaCha20Poly1305.NONCE_LEN];
        VMP_RNG.nextBytes(nonce);
        byte[] wrappedKey = com.kbox.runtime.HardwareKeyRing.aesGcmEncrypt(
                com.kbox.runtime.HardwareKeyRing.vmpMaster(), key);
        if (wrappedKey == null) {
            java.util.Arrays.fill(key, (byte) 0);
            java.util.Arrays.fill(plain, (byte) 0);
            throw new KBoxException("V2 key wrapping failed (AES-GCM unavailable)");
        }
        Type[] argTypes = Type.getArgumentTypes(desc);
        int[] argSorts = new int[argTypes.length];
        for (int i = 0; i < argTypes.length; i++) argSorts[i] = argTypes[i].getSort();
        byte[] aad = com.kbox.runtime.VmpInterpreterV2.buildAad(
                owner, name, desc, r.maxLocals, r.maxStack, r.argCount, r.retSort, argSorts);
        byte[] cipher = new byte[plain.length];
        byte[] tag = new byte[com.kbox.runtime.ChaCha20Poly1305.TAG_LEN];
        try {
            com.kbox.runtime.ChaCha20Poly1305.seal(key, nonce, aad, 0, aad.length,
                    plain, 0, plain.length, cipher, 0, tag, 0);
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
            java.util.Arrays.fill(plain, (byte) 0);
        }
        return new EncryptedV2Program(cipher, wrappedKey, nonce, tag, owner, name, desc,
                r.maxLocals, r.maxStack, r.argCount, r.retSort, argSorts);
    }

    /** Encrypted KBX3 container plus every descriptor needed to rebuild V3Method. */
    static final class EncryptedV3Program {
        final byte[] cipher;
        final byte[] wrappedKey;
        final byte[] nonce;
        final byte[] tag;
        final String owner;
        final String name;
        final String desc;
        final int maxLocals;
        final int maxStack;
        final int argCount;
        final int retSort;
        final int[] argSorts;
        final int registerCount;
        EncryptedV3Program(byte[] cipher, byte[] wrappedKey, byte[] nonce, byte[] tag,
                           String owner, String name, String desc,
                           int maxLocals, int maxStack, int argCount, int retSort,
                           int[] argSorts, int registerCount) {
            this.cipher = cipher; this.wrappedKey = wrappedKey; this.nonce = nonce; this.tag = tag;
            this.owner = owner; this.name = name; this.desc = desc;
            this.maxLocals = maxLocals; this.maxStack = maxStack;
            this.argCount = argCount; this.retSort = retSort;
            this.argSorts = argSorts; this.registerCount = registerCount;
        }
    }

    /** Seals a KBX3 register-machine container and binds frame metadata by AEAD AAD. */
    static EncryptedV3Program encryptV3(VmpTranslator.Result r, String owner, String name, String desc) {
        if (r.isaVersion != VmpOpV3.VERSION) {
            throw new KBoxException("encryptV3 received ISA " + r.isaVersion);
        }
        if (r.registerCount != r.maxLocals + r.maxStack + VmpTranslatorV3.SCRATCH_REGISTERS) {
            throw new KBoxException("V3 registerCount metadata disagrees with frame");
        }
        byte[] plain = VmpV3Container.encode(r);
        byte[] key = new byte[32];
        VMP_RNG.nextBytes(key);
        byte[] nonce = new byte[com.kbox.runtime.ChaCha20Poly1305.NONCE_LEN];
        VMP_RNG.nextBytes(nonce);
        byte[] wrappedKey = com.kbox.runtime.HardwareKeyRing.aesGcmEncrypt(
                com.kbox.runtime.HardwareKeyRing.vmpMaster(), key);
        if (wrappedKey == null) {
            java.util.Arrays.fill(key, (byte) 0);
            java.util.Arrays.fill(plain, (byte) 0);
            throw new KBoxException("V3 key wrapping failed (AES-GCM unavailable)");
        }
        Type[] argTypes = Type.getArgumentTypes(desc);
        int[] argSorts = new int[argTypes.length];
        for (int i = 0; i < argTypes.length; i++) {
            argSorts[i] = V3Sort.fromAsmType(argTypes[i]);
        }
        int retSort = V3Sort.fromAsmReturnType(Type.getReturnType(desc));
        byte[] aad = com.kbox.runtime.VmpInterpreterV3.buildAad(
                owner, name, desc, r.registerCount, r.maxLocals, r.maxStack,
                r.argCount, retSort, argSorts);
        byte[] cipher = new byte[plain.length];
        byte[] tag = new byte[com.kbox.runtime.ChaCha20Poly1305.TAG_LEN];
        try {
            com.kbox.runtime.ChaCha20Poly1305.seal(key, nonce, aad, 0, aad.length,
                    plain, 0, plain.length, cipher, 0, tag, 0);
        } finally {
            java.util.Arrays.fill(key, (byte) 0);
            java.util.Arrays.fill(plain, (byte) 0);
        }
        return new EncryptedV3Program(cipher, wrappedKey, nonce, tag, owner, name, desc,
                r.maxLocals, r.maxStack, r.argCount, retSort, argSorts, r.registerCount);
    }

    /**
     * V3 runtime type-sort vocabulary: ASM's primitive and reference sorts
     * align (ARRAY=9, OBJECT=10), while VOID=0 remains valid only for return
     * metadata. Keeping conversion at the injector boundary makes metadata
     * and the AEAD AAD agree with the runtime validator.
     */
    static final class V3Sort {
        private V3Sort() {}

        static int fromAsmType(Type t) {
            if (t == null) throw new IllegalArgumentException("V3 sort type is null");
            switch (t.getSort()) {
                case Type.BOOLEAN: return 1;
                case Type.CHAR: return 2;
                case Type.BYTE: return 3;
                case Type.SHORT: return 4;
                case Type.INT: return 5;
                case Type.FLOAT: return 6;
                case Type.LONG: return 7;
                case Type.DOUBLE: return 8;
                case Type.ARRAY: return 9;
                case Type.OBJECT: return 10;
                default: throw new IllegalArgumentException("unsupported V3 sort " + t.getSort() + " for " + t);
            }
        }

        static int fromAsmReturnType(Type t) {
            if (t == null) throw new IllegalArgumentException("V3 return type is null");
            if (t.getSort() == Type.VOID) return 0;
            return fromAsmType(t);
        }
    }

    static EncryptedProgram encrypt(VmpTranslator.Result r) {
        return encrypt(r, 0, 0, "");
    }

    static EncryptedProgram encrypt(VmpTranslator.Result r, int bfLevel, int bfBuildSalt) {
        return encrypt(r, bfLevel, bfBuildSalt, "");
    }

    static EncryptedProgram encrypt(VmpTranslator.Result r, int bfLevel, int bfBuildSalt, String key) {
        // Per-method random 32-byte key K (stream seed, NOT stored bare).
        byte[] K = new byte[32];
        VMP_RNG.nextBytes(K);
        int twin = opcodeTwin(K);
        int[] perm = opcodePerm(K);
        int[] micro = microPerm(K);
        // Per-method opcode disorder: permute each opcode through a K-derived
        // bijection, then XOR with the twin. Because K is random per method per
        // build, no two builds share a byte-identical VMP instruction stream.
        byte[] pc2 = r.code.clone();
        applyOpcodeMask(pc2, perm, twin);
        // ISA-polymorphism fingerprint: the interpreter's data-driven dispatch layout
        // (micro-permutation composed over the twin-collapse) recorded here proves —
        // without decrypting classes.bf.rle — that the L2 ISA is re-keyed per method
        // per build. Log each method's invPerm/microPerm/composite digest so two builds
        // can be compared byte-for-byte.
        if (System.getProperty("kbox.vmp.permDump") != null) {
            int[] inv = inversePerm(perm);
            int[] comp = compositePerm(perm, micro);
            StringBuilder hex = new StringBuilder();
            for (byte b : K) hex.append(String.format("%02x", b & 0xFF));
            KBoxLog.info(TAG, "ISA permDump K=" + hex
                    + " twin=0x" + String.format("%02X", twin)
                    + " invPerm=" + fnvHex(inv)
                    + " microPerm=" + fnvHex(micro)
                    + " composite=" + fnvHex(comp));
        }
        // Encrypt bytecode with a ChaCha20 keystream derived from K (byte[] secret).
        com.kbox.runtime.ChaCha20.Keystream ks =
                new com.kbox.runtime.ChaCha20.Keystream(K);
        byte[] encCode = new byte[r.code.length];
        for (int i = 0; i < r.code.length; i++) {
            encCode[i] = (byte)((pc2[i] & 0xFF) ^ ks.at(i));
        }
        // BrainfuckShield（二次虚拟化）: 把 VMP 密文流重编码成每方法私有方言磁带程序。
        // 运行期 VmpMethod 构造时由 BfInterpreter.decodeIfTape 先回放解码回 encCode。
        if (bfLevel > 0) {
            byte[] rawEnc = encCode;
            encCode = com.kbox.core.brainfuckshield.BfMethodInjector.shield(
                    rawEnc, K, bfBuildSalt, bfLevel);
            // P0-2：回环校验**默认开启**——它是 BfDialect ↔ BfInterpreter 双镜像一致性的
            // 唯一护栏（两侧靠人肉同步，任一侧改动会静默破功）。需要跳过时显式
            // -Dkbox.bf.verify=false。
            if (!"false".equalsIgnoreCase(System.getProperty("kbox.bf.verify"))) {
                if (!com.kbox.core.brainfuckshield.BfMethodInjector.verifyRoundTrip(
                        rawEnc, K, bfBuildSalt, bfLevel)) {
                    throw new KBoxException("BrainfuckShield round-trip verify failed");
                }
            }
            if (System.getProperty("kbox.bf.dump") != null) {
                com.kbox.core.brainfuckshield.BfMethodInjector.log(
                        -1, rawEnc, encCode, key);
            }
        }
        // Encrypt CP strings (Object[] → XOR each String entry in the same stream)
        // and STORE them in PERMUTED physical order so the VM's logical slot i lives
        // at physical slot perm[i]. The keystream offset uses the PHYSICAL index so
        // the runtime (which also computes perm) recovers each slot exactly.
        int[] slotP = slotPerm(K, r.cpRaw.length);
        Object[] encCp = new Object[r.cpRaw.length];
        for (int i = 0; i < r.cpRaw.length; i++) {
            int phys = slotP[i];   // logical i placed at physical phys
            if (r.cpRaw[i] instanceof String) {
                String s = (String) r.cpRaw[i];
                byte[] sb = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                byte[] enc = new byte[sb.length];
                for (int j = 0; j < sb.length; j++) {
                    enc[j] = (byte)((sb[j] & 0xFF) ^ ks.at(j + r.code.length + phys * 256));
                }
                encCp[phys] = new String(enc, java.nio.charset.StandardCharsets.ISO_8859_1);
            } else {
                encCp[phys] = r.cpRaw[i];
            }
        }
        // Wrap K under the per-build product master. This hides the key from a
        // constant-pool scan; it does not provide hardware binding.
        byte[] wrappedK = com.kbox.runtime.HardwareKeyRing.aesGcmEncrypt(
                com.kbox.runtime.HardwareKeyRing.vmpMaster(), K);
        if (wrappedK == null) {
            // AES-GCM is universally available on the JVM; a null here is a hard
            // environment fault — fail cleanly so the build falls back.
            throw new KBoxException("Key wrapping failed (AES-GCM unavailable)");
        }
        return new EncryptedProgram(encCode, encCp, wrappedK, r.maxLocals, r.maxStack, r.argCount, r.retSort, r.exceptions);
    }

    public java.util.Set<String> rewrite(ClassNode cn, Map<String, VmpTranslator.Result> perMethod) {
        java.util.Set<String> injected = new java.util.HashSet<>();
        // Interfaces cannot host the mutable `$vmp_*` state this pass injects:
        // every interface field MUST be `public static final` (JVMS 4.5).
        if ((cn.access & (Opcodes.ACC_INTERFACE | 0x2000 /* ACC_ANNOTATION */)) != 0) {
            perMethod.keySet().removeIf(k -> k.startsWith(cn.name + "#"));
            return injected;
        }

        // Pre-validation: drop methods that can never be rewritten safely so a
        // single ineligible method cannot force the whole class to roll back.
        for (MethodNode mn : new java.util.ArrayList<>(cn.methods)) {
            String key = cn.name + "#" + mn.name + "#" + mn.desc;
            VmpTranslator.Result r = perMethod.get(key);
            if (r == null) continue;
            if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
                perMethod.remove(key);
                continue;
            }
            if (r.isaVersion == 2) {
                String reason = v2IneligibleReason(mn);
                if (reason != null) {
                    KBoxLog.warn(TAG, "V2 VMP ineligible for " + key + ": " + reason);
                    perMethod.remove(key);
                }
            }
            if (r.isaVersion == 3) {
                String reason = v3IneligibleReason(cn, mn);
                if (reason != null) {
                    KBoxLog.warn(TAG, "V3 VMP ineligible for " + key + ": " + reason);
                    perMethod.remove(key);
                }
            }
        }

        // Class-level transaction snapshot: fields, method list and every
        // method's code attribute. Any injection failure restores the whole
        // class so no half-virtualized class is ever emitted.
        java.util.List<FieldNode> origFields = new java.util.ArrayList<>(cn.fields);
        java.util.List<MethodNode> origMethods = new java.util.ArrayList<>(cn.methods);
        java.util.List<MethodSnapshot> snapshots = new java.util.ArrayList<>();
        for (MethodNode m : origMethods) snapshots.add(new MethodSnapshot(m));

        @SuppressWarnings("unchecked")
        java.util.List<MethodNode> snapshot = new java.util.ArrayList<>(cn.methods);
        // V3 method metadata is initialized by prepending code to the class
        // <clinit>. The <clinit> shell itself clears that method before
        // re-installing its own metadata prefix, so it must be injected before
        // any ordinary method/constructor in the same class. Otherwise the
        // earlier method's $vmpv3m_* initialization is erased and its first
        // invocation fails with a null method descriptor.
        snapshot.sort((a, b) -> Boolean.compare("<clinit>".equals(b.name),
                "<clinit>".equals(a.name)));
        int idx = 0;
        boolean rollback = false;
        String failedKey = null;
        String failure = null;
        for (MethodNode mn : snapshot) {
            String key = cn.name + "#" + mn.name + "#" + mn.desc;
            VmpTranslator.Result r = perMethod.get(key);
            if (r == null) continue;
            if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
                perMethod.remove(key);
                continue;
            }
            try {
                if (r.heteroPlan != null) {
                    if (bfLevel > 0) {
                        throw new KBoxException("BrainfuckShield is incompatible with heterogeneous VMP");
                    }
                    if (r.isaVersion != VmpOpV3.VERSION) {
                        throw new KBoxException("Heterogeneous VMP requires V3 translation, got ISA "
                                + r.isaVersion);
                    }
                    String reason = v3IneligibleReason(cn, mn);
                    if (reason != null) throw new KBoxException(reason);
                    if (r.registerCount != r.maxLocals + r.maxStack + VmpTranslatorV3.SCRATCH_REGISTERS) {
                        throw new KBoxException("V3 registerCount metadata disagrees with frame");
                    }
                    if ("<init>".equals(mn.name)) {
                        injectV3ConstructorShell(cn, mn, r, idx);
                    } else if ("<clinit>".equals(mn.name)) {
                        injectV3ClinitShell(cn, mn, r, idx);
                    } else {
                        HeteroVmpProgram hp = HeteroVmpProgram.fromIndependent(
                                r, cn.name, mn.name, mn.desc, r.heteroPlan);
                        injectHetero(cn, mn, hp, idx);
                    }
                    injected.add(key);
                    idx++;
                    continue;
                }
                if (r.isaVersion == 1) {
                    EncryptedProgram ep = encrypt(r, bfLevel, bfBuildSalt, key);
                    inject(cn, mn, ep, idx);
                } else if (r.isaVersion == 2) {
                    if (bfLevel > 0) {
                        throw new KBoxException("BrainfuckShield is only compatible with VMP ISA 1");
                    }
                    String reason = v2IneligibleReason(mn);
                    if (reason != null) throw new KBoxException(reason);
                    EncryptedV2Program ep = encryptV2(r, cn.name, mn.name, mn.desc);
                    injectV2(cn, mn, ep, idx);
                } else if (r.isaVersion == 3) {
                    if (bfLevel > 0) {
                        throw new KBoxException("BrainfuckShield is only compatible with VMP ISA 1");
                    }
                    String reason = v3IneligibleReason(cn, mn);
                    if (reason != null) throw new KBoxException(reason);
                    if (r.registerCount != r.maxLocals + r.maxStack + VmpTranslatorV3.SCRATCH_REGISTERS) {
                        throw new KBoxException("V3 registerCount metadata disagrees with frame");
                    }
                    if ("<init>".equals(mn.name)) {
                        injectV3ConstructorShell(cn, mn, r, idx);
                    } else if ("<clinit>".equals(mn.name)) {
                        injectV3ClinitShell(cn, mn, r, idx);
                    } else {
                        EncryptedV3Program ep = encryptV3(r, cn.name, mn.name, mn.desc);
                        injectV3(cn, mn, ep, idx);
                    }
                } else {
                    throw new KBoxException("Unsupported VMP ISA version " + r.isaVersion);
                }
                injected.add(key);
                idx++;
            } catch (Throwable e) {
                rollback = true;
                failedKey = key;
                failure = e.getClass().getSimpleName() + ": " + e.getMessage();
                break;
            }
        }
        if (rollback) {
            KBoxLog.warn(TAG, "VMP class transaction rolled back for " + cn.name
                    + " at " + failedKey + ": " + failure);
            // Restore fields and methods list first, then each code attribute.
            cn.fields.clear();
            cn.fields.addAll(origFields);
            cn.methods.clear();
            cn.methods.addAll(origMethods);
            for (MethodSnapshot snap : snapshots) snap.restore();
            injected.clear();
            perMethod.keySet().removeIf(k -> k.startsWith(cn.name + "#"));
        }
        return injected;
    }

    private static String v2IneligibleReason(MethodNode mn) {
        if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) {
            return "V2 cannot virtualize constructors or class initializers";
        }
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
            return "native/abstract method has no Code attribute";
        }
        String key = mn.name + mn.desc;
        try {
            if (!VmpTranslatorV2.isSupported(mn)) {
                return "method uses an instruction outside the V2 ISA support matrix";
            }
        } catch (Throwable t) {
            return "V2 support analysis failed: " + t.getMessage();
        }
        return null;
    }

    private static String v3IneligibleReason(ClassNode cn, MethodNode mn) {
        if ((mn.access & (Opcodes.ACC_NATIVE | Opcodes.ACC_ABSTRACT)) != 0) {
            return "native/abstract method has no Code attribute";
        }
        try {
            if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
                if ("<clinit>".equals(mn.name) && VmpTranslatorV3.hasStaticFinalWrite(cn, mn)) {
                    return "V3 class-initializer static-final writes remain unsupported";
                }
                String reason = VmpTranslatorV3.shellIneligibilityReason(cn.name, cn.superName, mn);
                return reason == null ? null : "V3 shell ineligible: " + reason;
            }
            String reason = VmpTranslatorV3.ineligibilityReason(mn);
            return reason == null ? null : "V3 ineligible: " + reason;
        } catch (Throwable t) {
            return "V3 support analysis failed: " + t.getMessage();
        }
    }

    /** Transactional snapshot of a single method's Code attribute. */
    private static final class MethodSnapshot {
        private final MethodNode mn;
        private final AbstractInsnNode[] insns;
        private final TryCatchBlockNode[] tryCatch;
        private final java.util.List<LocalVariableNode> localVars;
        private final int maxStack;
        private final int maxLocals;
        private final java.util.List<org.objectweb.asm.tree.AnnotationNode> visibleAnnotations;
        private final java.util.List<org.objectweb.asm.tree.AnnotationNode> invisibleAnnotations;
        private final java.util.List<org.objectweb.asm.tree.TypeAnnotationNode> visibleTypeAnnotations;
        private final java.util.List<org.objectweb.asm.tree.TypeAnnotationNode> invisibleTypeAnnotations;
        private final java.util.List<org.objectweb.asm.tree.LocalVariableAnnotationNode> visibleLocalVariableAnnotations;
        private final java.util.List<org.objectweb.asm.tree.LocalVariableAnnotationNode> invisibleLocalVariableAnnotations;

        MethodSnapshot(MethodNode mn) {
            this.mn = mn;
            int n = 0;
            for (AbstractInsnNode node = mn.instructions.getFirst(); node != null; node = node.getNext()) n++;
            this.insns = new AbstractInsnNode[n];
            int k = 0;
            for (AbstractInsnNode node = mn.instructions.getFirst(); node != null; node = node.getNext()) {
                this.insns[k++] = node;
            }
            int tc = mn.tryCatchBlocks == null ? 0 : mn.tryCatchBlocks.size();
            this.tryCatch = new TryCatchBlockNode[tc];
            for (int i = 0; i < tc; i++) this.tryCatch[i] = mn.tryCatchBlocks.get(i);
            this.localVars = mn.localVariables == null ? null : new java.util.ArrayList<>(mn.localVariables);
            this.maxStack = mn.maxStack;
            this.maxLocals = mn.maxLocals;
            this.visibleAnnotations = copy(mn.visibleAnnotations);
            this.invisibleAnnotations = copy(mn.invisibleAnnotations);
            this.visibleTypeAnnotations = copy(mn.visibleTypeAnnotations);
            this.invisibleTypeAnnotations = copy(mn.invisibleTypeAnnotations);
            this.visibleLocalVariableAnnotations = copy(mn.visibleLocalVariableAnnotations);
            this.invisibleLocalVariableAnnotations = copy(mn.invisibleLocalVariableAnnotations);
        }

        private static <T> java.util.List<T> copy(java.util.List<T> source) {
            return source == null ? null : new java.util.ArrayList<T>(source);
        }

        void restore() {
            // Restore the original instruction nodes and their original labels.
            // Reusing the same nodes keeps every LabelNode reference held by
            // try/catch blocks, line numbers and stack-map frames consistent.
            mn.instructions.clear();
            for (AbstractInsnNode node : insns) mn.instructions.add(node);
            if (mn.tryCatchBlocks == null) mn.tryCatchBlocks = new java.util.ArrayList<>();
            mn.tryCatchBlocks.clear();
            for (TryCatchBlockNode block : tryCatch) mn.tryCatchBlocks.add(block);
            mn.localVariables = localVars == null ? null : new java.util.ArrayList<>(localVars);
            mn.visibleAnnotations = visibleAnnotations;
            mn.invisibleAnnotations = invisibleAnnotations;
            mn.visibleTypeAnnotations = visibleTypeAnnotations;
            mn.invisibleTypeAnnotations = invisibleTypeAnnotations;
            mn.visibleLocalVariableAnnotations = visibleLocalVariableAnnotations;
            mn.invisibleLocalVariableAnnotations = invisibleLocalVariableAnnotations;
            mn.maxStack = maxStack;
            mn.maxLocals = maxLocals;
        }
    }

    private void inject(ClassNode cn, MethodNode mn, EncryptedProgram ep, int idx) throws IOException {
        String fieldName = "$vmp_" + idx;
        String cpFieldName = "$vmpcp_" + idx;
        String methodFieldName = "$vmpm_" + idx;
        String keyFieldName = "$vmpkey_" + idx;
        cn.fields.add(field(cn, fieldName, "[B", true));
        cn.fields.add(field(cn, cpFieldName, "[Ljava/lang/Object;", true));
        cn.fields.add(field(cn, methodFieldName, "L" + INTERPRETER_METHOD + ";", true));
        // Store the WRAPPED key (K under AES-GCM product master), never the bare key.
        cn.fields.add(field(cn, keyFieldName, "[B", true));

        // Add initialization code to <clinit>. The VmpMethod construction is
        // built into a scratch buffer and PREPENDED to the start of <clinit>
        // (NOT appended at the end): javac emits enum <clinit> that calls the
        // virtualized private $values() to build the $VALUES field, so every
        // $vmpm_* field must be initialized before ANY of the original
        // <clinit> body runs — otherwise $values() executes with a null
        // VmpMethod and the native interpreter crashes on GetIntField(NULL).
        MethodNode clinit = findOrCreateClinit(cn);
        MethodNode initBuf = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        emitByteArrayInit(initBuf, cn.name, fieldName, ep.code);
        emitObjectArrayInit(initBuf, cn.name, cpFieldName, ep.cpRaw);
        // Store the wrapped key in a byte[] field for runtime unwrapping.
        emitByteArrayInit(initBuf, cn.name, keyFieldName, ep.wrappedK);
        // Construct the VmpMethod object eagerly in <clinit> and cache it.
        // NEW + DUP create the uninitialized object reference that <init> consumes.
        initBuf.visitTypeInsn(Opcodes.NEW, INTERPRETER_METHOD);
        initBuf.visitInsn(Opcodes.DUP);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, fieldName, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, cpFieldName, "[Ljava/lang/Object;");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, keyFieldName, "[B");
        pushInt(initBuf, ep.maxLocals);
        pushInt(initBuf, ep.maxStack);
        pushInt(initBuf, ep.argCount);
        pushInt(initBuf, ep.retSort);
        if (ep.exceptions == null) {
            initBuf.visitInsn(Opcodes.ACONST_NULL);
        } else {
            pushInt(initBuf, ep.exceptions.length);
            initBuf.visitTypeInsn(Opcodes.ANEWARRAY, "[I");
            for (int i = 0; i < ep.exceptions.length; i++) {
                initBuf.visitInsn(Opcodes.DUP);
                pushInt(initBuf, i);
                pushInt(initBuf, ep.exceptions[i].length);
                initBuf.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
                for (int j = 0; j < ep.exceptions[i].length; j++) {
                    initBuf.visitInsn(Opcodes.DUP);
                    pushInt(initBuf, j);
                    pushInt(initBuf, ep.exceptions[i][j]);
                    initBuf.visitInsn(Opcodes.IASTORE);
                }
                initBuf.visitInsn(Opcodes.AASTORE);
            }
        }
        initBuf.visitMethodInsn(Opcodes.INVOKESPECIAL, INTERPRETER_METHOD, "<init>",
                "([B[Ljava/lang/Object;[BIIII[[I)V", false);
        initBuf.visitFieldInsn(Opcodes.PUTSTATIC, cn.name, methodFieldName, "L" + INTERPRETER_METHOD + ";");
        // Bind the defining class so the interpreter resolves referenced classes
        // through this class' own loader (TCCL may be a different loader).
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodFieldName, "L" + INTERPRETER_METHOD + ";");
        initBuf.visitLdcInsn(Type.getObjectType(cn.name));
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, "com/kbox/runtime/VmpInterpreter", "bindOwner",
                "(L" + INTERPRETER_METHOD + ";Ljava/lang/Class;)V", false);
        clinit.instructions.insert(initBuf.instructions);
        // maxStack must cover: 5 args (byte[], Object[], 3 ints) + exceptions-array
        // construction which peaks at ~6 deeper, so 16 is a safe lower bound.
        clinit.maxStack = Math.max(clinit.maxStack, 16);

        // Replace the original method body with a thin stub.
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;

        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;

        // Load VmpMethod + receiver + args array.
        mn.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodFieldName, "L" + INTERPRETER_METHOD + ";");
        if (isStatic) {
            mn.visitInsn(Opcodes.ACONST_NULL);
        } else {
            mn.visitVarInsn(Opcodes.ALOAD, 0);
        }
        pushInt(mn, argTypes.length);
        mn.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int localIdx = isStatic ? 0 : 1;
        for (int i = 0; i < argTypes.length; i++) {
            mn.visitInsn(Opcodes.DUP);
            pushInt(mn, i);
            loadAndBox(mn, argTypes[i], localIdx);
            localIdx += argTypes[i].getSize();
            mn.visitInsn(Opcodes.AASTORE);
        }
        mn.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER, "execute",
                "(L" + INTERPRETER_METHOD + ";Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        // Wrap the result in a try/catch for Throwable -> re-throw as the actual exception.
        // VmpInterpreter.execute returns Object; if it threw, the Throwable propagated.
        unboxReturn(mn, retType);
        mn.maxStack = 8 + argTypes.length;
        mn.maxLocals = Math.max(mn.maxLocals, localIdx + 2);
    }

    /**
     * Injects one V2-virtualized method: stores cipher/wrappedKey/nonce/tag as
     * static byte[] fields, constructs a V2Method in <clinit> (prepended, so
     * enum/static-init code sees initialized fields), then replaces the body
     * with a receiver+args boxing stub that calls VmpInterpreterV2.execute.
     */
    private void injectV2(ClassNode cn, MethodNode mn, EncryptedV2Program ep, int idx) throws IOException {
        String cipherField = "$vmpv2_" + idx;
        String keyField = "$vmpv2key_" + idx;
        String nonceField = "$vmpv2nonce_" + idx;
        String tagField = "$vmpv2tag_" + idx;
        String methodField = "$vmpv2m_" + idx;
        cn.fields.add(field(cn, cipherField, "[B", true));
        cn.fields.add(field(cn, keyField, "[B", true));
        cn.fields.add(field(cn, nonceField, "[B", true));
        cn.fields.add(field(cn, tagField, "[B", true));
        cn.fields.add(field(cn, methodField, "L" + INTERPRETER_V2_METHOD + ";", true));

        MethodNode clinit = findOrCreateClinit(cn);
        MethodNode initBuf = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        emitByteArrayInit(initBuf, cn.name, cipherField, ep.cipher);
        emitByteArrayInit(initBuf, cn.name, keyField, ep.wrappedKey);
        emitByteArrayInit(initBuf, cn.name, nonceField, ep.nonce);
        emitByteArrayInit(initBuf, cn.name, tagField, ep.tag);

        // NEW V2Method + DUP + 12 constructor arguments.
        initBuf.visitTypeInsn(Opcodes.NEW, INTERPRETER_V2_METHOD);
        initBuf.visitInsn(Opcodes.DUP);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, cipherField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, keyField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, nonceField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, tagField, "[B");
        initBuf.visitLdcInsn(ep.owner);
        initBuf.visitLdcInsn(ep.name);
        initBuf.visitLdcInsn(ep.desc);
        pushInt(initBuf, ep.maxLocals);
        pushInt(initBuf, ep.maxStack);
        pushInt(initBuf, ep.argCount);
        pushInt(initBuf, ep.retSort);
        pushInt(initBuf, ep.argSorts.length);
        initBuf.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
        for (int i = 0; i < ep.argSorts.length; i++) {
            initBuf.visitInsn(Opcodes.DUP);
            pushInt(initBuf, i);
            pushInt(initBuf, ep.argSorts[i]);
            initBuf.visitInsn(Opcodes.IASTORE);
        }
        initBuf.visitMethodInsn(Opcodes.INVOKESPECIAL, INTERPRETER_V2_METHOD, "<init>",
                "([B[B[B[BLjava/lang/String;Ljava/lang/String;Ljava/lang/String;IIII[I)V", false);
        initBuf.visitFieldInsn(Opcodes.PUTSTATIC, cn.name, methodField, "L" + INTERPRETER_V2_METHOD + ";");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V2_METHOD + ";");
        initBuf.visitLdcInsn(Type.getObjectType(cn.name));
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V2, "bindOwner",
                "(L" + INTERPRETER_V2_METHOD + ";Ljava/lang/Class;)V", false);
        clinit.instructions.insert(initBuf.instructions);
        clinit.maxStack = Math.max(clinit.maxStack, 20);

        // Stub.
        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;
        mn.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V2_METHOD + ";");
        if (isStatic) mn.visitInsn(Opcodes.ACONST_NULL);
        else mn.visitVarInsn(Opcodes.ALOAD, 0);
        pushInt(mn, argTypes.length);
        mn.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int localIdx = isStatic ? 0 : 1;
        for (int i = 0; i < argTypes.length; i++) {
            mn.visitInsn(Opcodes.DUP);
            pushInt(mn, i);
            loadAndBox(mn, argTypes[i], localIdx);
            localIdx += argTypes[i].getSize();
            mn.visitInsn(Opcodes.AASTORE);
        }
        mn.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V2, "execute",
                "(L" + INTERPRETER_V2_METHOD + ";Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        unboxReturn(mn, retType);
        mn.maxStack = 8 + argTypes.length;
        mn.maxLocals = Math.max(mn.maxLocals, localIdx + 2);
    }

    /** Injects a constructor shell + extracted V3 body method. */
    private void injectV3ConstructorShell(ClassNode cn, MethodNode ctor,
                                          VmpTranslator.Result bodyResult, int idx) throws IOException {
        MethodNode body = VmpTranslatorV3.constructorBodyNode(cn.name, cn.superName, ctor);
        if (body == null) throw new KBoxException("constructor shell extraction failed");
        String bodyName = "$kboxv3ctor_" + idx;
        body.name = bodyName;
        cn.methods.add(body);
        if (bodyResult.heteroPlan != null) {
            injectHetero(cn, body, HeteroVmpProgram.fromIndependent(
                    bodyResult, cn.name, body.name, body.desc, bodyResult.heteroPlan), idx);
        } else {
            EncryptedV3Program ep = encryptV3(bodyResult, cn.name, body.name, body.desc);
            injectV3(cn, body, ep, idx);
        }

        // Rebuild the real constructor: verifier-required prefix through the
        // super/this call, then invoke the V3 body static method and return.
        InsnList shell = new InsnList();
        Map<LabelNode, LabelNode> labelMap = new HashMap<>();
        for (AbstractInsnNode n = ctor.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n instanceof LabelNode) labelMap.put((LabelNode) n, new LabelNode());
        }
        int initIndex = VmpTranslatorV3.findConstructorInitCall(ctor, cn.name, cn.superName);
        if (initIndex < 0) throw new KBoxException("constructor shell prefix missing");
        for (int i = 0; i <= initIndex; i++) {
            AbstractInsnNode n = ctor.instructions.get(i);
            if (n instanceof FrameNode || n instanceof LineNumberNode) continue;
            shell.add(n.clone(labelMap));
        }
        shell.add(new org.objectweb.asm.tree.VarInsnNode(Opcodes.ALOAD, 0));
        Type[] args = Type.getArgumentTypes(ctor.desc);
        int slot = 1;
        for (Type t : args) {
            shell.add(new org.objectweb.asm.tree.VarInsnNode(loadOpcode(t), slot));
            slot += t.getSize();
        }
        shell.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKESTATIC,
                cn.name, bodyName, body.desc, false));
        shell.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
        ctor.instructions.clear();
        if (ctor.tryCatchBlocks != null) ctor.tryCatchBlocks.clear();
        ctor.instructions.add(shell);
        int argSlots = 0;
        for (Type t : args) argSlots += t.getSize();
        ctor.maxLocals = Math.max(ctor.maxLocals, 1 + argSlots);
        // The verifier-visible shell pushes receiver + every constructor
        // argument before INVOKESTATIC body. Category-2 args occupy two slots.
        ctor.maxStack = Math.max(ctor.maxStack, 1 + argSlots);
    }

    /** Injects a class-initializer shell + extracted V3 static body method. */
    private void injectV3ClinitShell(ClassNode cn, MethodNode clinit,
                                     VmpTranslator.Result bodyResult, int idx) throws IOException {
        MethodNode body = VmpTranslatorV3.clinitBodyNode(cn.name, clinit);
        if (body == null) throw new KBoxException("class-initializer shell extraction failed");
        String bodyName = "$kboxv3clinit_" + idx;
        body.name = bodyName;
        cn.methods.add(body);

        // Make the real clinit an empty shell first. injectV3 will prepend its
        // V3Method metadata initialization to this real <clinit>, then the
        // shell invokes the separately virtualized body method.
        clinit.instructions.clear();
        clinit.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
        clinit.tryCatchBlocks.clear();
        clinit.localVariables = null;

        if (bodyResult.heteroPlan != null) {
            injectHetero(cn, body, HeteroVmpProgram.fromIndependent(
                    bodyResult, cn.name, body.name, body.desc, bodyResult.heteroPlan), idx);
        } else {
            EncryptedV3Program ep = encryptV3(bodyResult, cn.name, body.name, body.desc);
            injectV3(cn, body, ep, idx);
        }
        // injectV3 prepended metadata init to clinit; add the body invocation
        // immediately before the final RETURN.
        AbstractInsnNode ret = clinit.instructions.getLast();
        while (ret != null && ret.getOpcode() < 0) ret = ret.getPrevious();
        if (ret == null || ret.getOpcode() != Opcodes.RETURN) {
            throw new KBoxException("class-initializer shell return missing");
        }
        InsnList call = new InsnList();
        call.add(new org.objectweb.asm.tree.MethodInsnNode(Opcodes.INVOKESTATIC,
                cn.name, bodyName, body.desc, false));
        clinit.instructions.insertBefore(ret, call);
        clinit.maxLocals = Math.max(clinit.maxLocals, 1);
        clinit.maxStack = Math.max(clinit.maxStack, 2);
    }

    private static int loadOpcode(Type t) {
        switch (t.getSort()) {
            case Type.BOOLEAN: case Type.BYTE: case Type.CHAR: case Type.SHORT: case Type.INT: return Opcodes.ILOAD;
            case Type.FLOAT: return Opcodes.FLOAD;
            case Type.LONG: return Opcodes.LLOAD;
            case Type.DOUBLE: return Opcodes.DLOAD;
            default: return Opcodes.ALOAD;
        }
    }

    /** Replaces one method body with an authenticated V3 register-machine stub. */
    private void injectV3(ClassNode cn, MethodNode mn, EncryptedV3Program ep, int idx) throws IOException {
        String cipherField = "$vmpv3_" + idx;
        String keyField = "$vmpv3key_" + idx;
        String nonceField = "$vmpv3nonce_" + idx;
        String tagField = "$vmpv3tag_" + idx;
        String methodField = "$vmpv3m_" + idx;
        cn.fields.add(field(cn, cipherField, "[B", true));
        cn.fields.add(field(cn, keyField, "[B", true));
        cn.fields.add(field(cn, nonceField, "[B", true));
        cn.fields.add(field(cn, tagField, "[B", true));
        cn.fields.add(field(cn, methodField, "L" + INTERPRETER_V3_METHOD + ";", true));

        MethodNode clinit = findOrCreateClinit(cn);
        MethodNode initBuf = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        emitByteArrayInit(initBuf, cn.name, cipherField, ep.cipher);
        emitByteArrayInit(initBuf, cn.name, keyField, ep.wrappedKey);
        emitByteArrayInit(initBuf, cn.name, nonceField, ep.nonce);
        emitByteArrayInit(initBuf, cn.name, tagField, ep.tag);

        // V3Method(cipher, wrappedKey, nonce, tag, owner, name, desc,
        //           maxLocals, maxStack, argCount, retSort, argSorts, registerCount)
        initBuf.visitTypeInsn(Opcodes.NEW, INTERPRETER_V3_METHOD);
        initBuf.visitInsn(Opcodes.DUP);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, cipherField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, keyField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, nonceField, "[B");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, tagField, "[B");
        initBuf.visitLdcInsn(ep.owner);
        initBuf.visitLdcInsn(ep.name);
        initBuf.visitLdcInsn(ep.desc);
        pushInt(initBuf, ep.maxLocals);
        pushInt(initBuf, ep.maxStack);
        pushInt(initBuf, ep.argCount);
        pushInt(initBuf, ep.retSort);
        pushInt(initBuf, ep.argSorts.length);
        initBuf.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_INT);
        for (int i = 0; i < ep.argSorts.length; i++) {
            initBuf.visitInsn(Opcodes.DUP);
            pushInt(initBuf, i);
            pushInt(initBuf, ep.argSorts[i]);
            initBuf.visitInsn(Opcodes.IASTORE);
        }
        pushInt(initBuf, ep.registerCount);
        initBuf.visitMethodInsn(Opcodes.INVOKESPECIAL, INTERPRETER_V3_METHOD, "<init>",
                "([B[B[B[BLjava/lang/String;Ljava/lang/String;Ljava/lang/String;IIII[II)V", false);
        initBuf.visitFieldInsn(Opcodes.PUTSTATIC, cn.name, methodField, "L" + INTERPRETER_V3_METHOD + ";");
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V3_METHOD + ";");
        initBuf.visitLdcInsn(Type.getObjectType(cn.name));
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V3, "bindOwner",
                "(L" + INTERPRETER_V3_METHOD + ";Ljava/lang/Class;)V", false);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V3_METHOD + ";");
        initBuf.visitLdcInsn(cn.name);
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V3, "bindOwnerName",
                "(L" + INTERPRETER_V3_METHOD + ";Ljava/lang/String;)V", false);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V3_METHOD + ";");
        initBuf.visitLdcInsn(Type.getObjectType(cn.name));
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        initBuf.visitInsn(Opcodes.SWAP);
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V3, "bindOwnerLookup",
                "(L" + INTERPRETER_V3_METHOD + ";Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/Class;)V", false);
        clinit.instructions.insert(initBuf.instructions);
        clinit.maxStack = Math.max(clinit.maxStack, 24);

        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;
        mn.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + INTERPRETER_V3_METHOD + ";");
        if (isStatic) mn.visitInsn(Opcodes.ACONST_NULL);
        else mn.visitVarInsn(Opcodes.ALOAD, 0);
        pushInt(mn, argTypes.length);
        mn.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int localIdx = isStatic ? 0 : 1;
        for (int i = 0; i < argTypes.length; i++) {
            mn.visitInsn(Opcodes.DUP);
            pushInt(mn, i);
            loadAndBox(mn, argTypes[i], localIdx);
            localIdx += argTypes[i].getSize();
            mn.visitInsn(Opcodes.AASTORE);
        }
        mn.visitMethodInsn(Opcodes.INVOKESTATIC, INTERPRETER_V3, "execute",
                "(L" + INTERPRETER_V3_METHOD + ";Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        unboxReturn(mn, retType);
        mn.maxStack = 8 + argTypes.length;
        mn.maxLocals = Math.max(mn.maxLocals, localIdx + 2);
    }

    /** Replaces one method with a heterogeneous VMP stub. */
    private void injectHetero(ClassNode cn, MethodNode mn,
                              HeteroVmpProgram hp, int idx) throws IOException {
        String payloadField = "$vmphet_" + idx;
        String methodField = "$vmphetm_" + idx;
        cn.fields.add(field(cn, payloadField, "[B", true));
        cn.fields.add(field(cn, methodField, "L" + HETERO_METHOD + ";", true));

        MethodNode clinit = findOrCreateClinit(cn);
        MethodNode initBuf = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        emitByteArrayInit(initBuf, cn.name, payloadField, hp.envelope);
        initBuf.visitTypeInsn(Opcodes.NEW, HETERO_METHOD);
        initBuf.visitInsn(Opcodes.DUP);
        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, payloadField, "[B");
        initBuf.visitLdcInsn(hp.plan);
        initBuf.visitMethodInsn(Opcodes.INVOKESPECIAL, HETERO_METHOD, "<init>",
                "([BLjava/lang/String;)V", false);
        initBuf.visitFieldInsn(Opcodes.PUTSTATIC, cn.name, methodField, "L" + HETERO_METHOD + ";");

        initBuf.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + HETERO_METHOD + ";");
        initBuf.visitLdcInsn(Type.getObjectType(cn.name));
        initBuf.visitLdcInsn(cn.name);
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/invoke/MethodHandles", "lookup",
                "()Ljava/lang/invoke/MethodHandles$Lookup;", false);
        initBuf.visitLdcInsn(mn.name);
        initBuf.visitLdcInsn(mn.desc);
        initBuf.visitMethodInsn(Opcodes.INVOKESTATIC, HETERO_RUNTIME, "bindOwner",
                "(L" + HETERO_METHOD
                        + ";Ljava/lang/Class;Ljava/lang/String;Ljava/lang/invoke/MethodHandles$Lookup;"
                        + "Ljava/lang/String;Ljava/lang/String;)L"
                        + HETERO_METHOD + ";", false);
        initBuf.visitInsn(Opcodes.POP);
        clinit.instructions.insert(initBuf.instructions);
        clinit.maxStack = Math.max(clinit.maxStack, 24);

        int role = hp.meta == null ? 0 : hp.meta.role;
        if (role < 0 || role >= HETERO_ROLE_METHODS.length) role = 0;
        String roleMethod = HETERO_ROLE_METHODS[role];

        Type[] argTypes = Type.getArgumentTypes(mn.desc);
        Type retType = Type.getReturnType(mn.desc);
        boolean isStatic = (mn.access & Opcodes.ACC_STATIC) != 0;
        mn.instructions.clear();
        if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
        mn.localVariables = null;
        mn.visitFieldInsn(Opcodes.GETSTATIC, cn.name, methodField, "L" + HETERO_METHOD + ";");
        if (isStatic) mn.visitInsn(Opcodes.ACONST_NULL);
        else mn.visitVarInsn(Opcodes.ALOAD, 0);
        pushInt(mn, argTypes.length);
        mn.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        int localIdx = isStatic ? 0 : 1;
        for (int i = 0; i < argTypes.length; i++) {
            mn.visitInsn(Opcodes.DUP);
            pushInt(mn, i);
            loadAndBox(mn, argTypes[i], localIdx);
            localIdx += argTypes[i].getSize();
            mn.visitInsn(Opcodes.AASTORE);
        }
        mn.visitMethodInsn(Opcodes.INVOKESTATIC, HETERO_RUNTIME, roleMethod,
                "(L" + HETERO_METHOD + ";Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;", false);
        unboxReturn(mn, retType);
        mn.maxStack = 8 + argTypes.length;
        mn.maxLocals = Math.max(mn.maxLocals, localIdx + 2);
    }

    /** Finds the class's {@code <clinit>} or creates an empty one. */
    @SuppressWarnings("unchecked")
    private MethodNode findOrCreateClinit(ClassNode cn) {
        for (MethodNode m : (java.util.List<MethodNode>) cn.methods) {
            if (m.name.equals("<clinit>") && m.desc.equals("()V")) return m;
        }
        MethodNode clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
        clinit.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
        clinit.maxStack = 1;
        clinit.maxLocals = 0;
        cn.methods.add(clinit);
        return clinit;
    }

    /** Emits code to initialize a {@code static byte[]} field with literal bytes. */
    private void emitByteArrayInit(MethodNode clinit, String owner, String fieldName, byte[] data) {
        if (data.length <= 64) {
            pushInt(clinit, data.length);
            clinit.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
            for (int i = 0; i < data.length; i++) {
                clinit.visitInsn(Opcodes.DUP);
                pushInt(clinit, i);
                int v = data[i] & 0xFF;
                if (v >= 0 && v <= 5) clinit.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ICONST_0 + v));
                else if (v <= 127) clinit.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, v));
                else clinit.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.SIPUSH, v));
                clinit.visitInsn(Opcodes.BASTORE);
            }
            clinit.visitFieldInsn(Opcodes.PUTSTATIC, owner, fieldName, "[B");
            return;
        }
        // Large arrays: allocate directly to the static field, then fill it in
        // 2048-byte chunks using ISO-8859-1 String constants + System.arraycopy.
        // This keeps <clinit> code far below the JVM 64KB Code attribute limit.
        pushInt(clinit, data.length);
        clinit.visitIntInsn(Opcodes.NEWARRAY, Opcodes.T_BYTE);
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, owner, fieldName, "[B");
        final int chunk = 2048;
        for (int off = 0; off < data.length; off += chunk) {
            int n = Math.min(chunk, data.length - off);
            char[] chars = new char[n];
            for (int i = 0; i < n; i++) chars[i] = (char) (data[off + i] & 0xFF);
            clinit.visitLdcInsn(new String(chars));
            clinit.visitFieldInsn(Opcodes.GETSTATIC, "java/nio/charset/StandardCharsets", "ISO_8859_1",
                    "Ljava/nio/charset/Charset;");
            clinit.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/String", "getBytes",
                    "(Ljava/nio/charset/Charset;)[B", false);
            clinit.visitInsn(Opcodes.ICONST_0);
            clinit.visitFieldInsn(Opcodes.GETSTATIC, owner, fieldName, "[B");
            pushInt(clinit, off);
            pushInt(clinit, n);
            clinit.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/System", "arraycopy",
                    "(Ljava/lang/Object;ILjava/lang/Object;II)V", false);
        }
    }

    /** Emits code to initialize a {@code static Object[]} field of String literals. */
    private void emitObjectArrayInit(MethodNode clinit, String owner, String fieldName, Object[] items) {
        pushInt(clinit, items.length);
        clinit.visitTypeInsn(Opcodes.ANEWARRAY, "java/lang/Object");
        for (int i = 0; i < items.length; i++) {
            clinit.visitInsn(Opcodes.DUP);
            pushInt(clinit, i);
            clinit.visitLdcInsn(items[i]);
            clinit.visitInsn(Opcodes.AASTORE);
        }
        clinit.visitFieldInsn(Opcodes.PUTSTATIC, owner, fieldName, "[Ljava/lang/Object;");
    }

    private org.objectweb.asm.tree.FieldNode field(ClassNode cn, String name, String desc, boolean isStatic) {
        int acc = Opcodes.ACC_PRIVATE | Opcodes.ACC_STATIC;
        return new org.objectweb.asm.tree.FieldNode(acc, name, desc, null, null);
    }

    private void pushInt(MethodNode mn, int v) {
        if (v >= -1 && v <= 5) mn.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.ICONST_0 + v));
        else if (v >= Byte.MIN_VALUE && v <= Byte.MAX_VALUE)
            mn.instructions.add(new org.objectweb.asm.tree.IntInsnNode(Opcodes.BIPUSH, v));
        else if (v >= Short.MIN_VALUE && v <= Short.MAX_VALUE)
            mn.visitIntInsn(Opcodes.SIPUSH, v);
        else mn.visitLdcInsn(Integer.valueOf(v));
    }

    private void loadAndBox(MethodNode mn, Type t, int localIdx) {
        switch (t.getSort()) {
            case Type.BOOLEAN: mn.visitVarInsn(Opcodes.ILOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", false); break;
            case Type.BYTE: mn.visitVarInsn(Opcodes.ILOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Byte", "valueOf", "(B)Ljava/lang/Byte;", false); break;
            case Type.CHAR: mn.visitVarInsn(Opcodes.ILOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Character", "valueOf", "(C)Ljava/lang/Character;", false); break;
            case Type.SHORT: mn.visitVarInsn(Opcodes.ILOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Short", "valueOf", "(S)Ljava/lang/Short;", false); break;
            case Type.INT: mn.visitVarInsn(Opcodes.ILOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", false); break;
            case Type.LONG: mn.visitVarInsn(Opcodes.LLOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", false); break;
            case Type.FLOAT: mn.visitVarInsn(Opcodes.FLOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", false); break;
            case Type.DOUBLE: mn.visitVarInsn(Opcodes.DLOAD, localIdx);
                mn.visitMethodInsn(Opcodes.INVOKESTATIC, "java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", false); break;
            default: mn.visitVarInsn(Opcodes.ALOAD, localIdx);
        }
    }

    private void unboxReturn(MethodNode mn, Type t) {
        switch (t.getSort()) {
            case Type.VOID: mn.visitInsn(Opcodes.POP); mn.visitInsn(Opcodes.RETURN); break;
            case Type.BOOLEAN:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Boolean");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Boolean", "booleanValue", "()Z", false);
                mn.visitInsn(Opcodes.IRETURN); break;
            case Type.BYTE:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Byte");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Byte", "byteValue", "()B", false);
                mn.visitInsn(Opcodes.IRETURN); break;
            case Type.CHAR:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Character");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Character", "charValue", "()C", false);
                mn.visitInsn(Opcodes.IRETURN); break;
            case Type.SHORT:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Short");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Short", "shortValue", "()S", false);
                mn.visitInsn(Opcodes.IRETURN); break;
            case Type.INT:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Integer");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Integer", "intValue", "()I", false);
                mn.visitInsn(Opcodes.IRETURN); break;
            case Type.LONG:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Long");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Long", "longValue", "()J", false);
                mn.visitInsn(Opcodes.LRETURN); break;
            case Type.FLOAT:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Float");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Float", "floatValue", "()F", false);
                mn.visitInsn(Opcodes.FRETURN); break;
            case Type.DOUBLE:
                mn.visitTypeInsn(Opcodes.CHECKCAST, "java/lang/Double");
                mn.visitMethodInsn(Opcodes.INVOKEVIRTUAL, "java/lang/Double", "doubleValue", "()D", false);
                mn.visitInsn(Opcodes.DRETURN); break;
            default:
                mn.visitTypeInsn(Opcodes.CHECKCAST, t.getInternalName());
                mn.visitInsn(Opcodes.ARETURN);
        }
    }

    /** Serializes a {@link VmpTranslator.Result} into {@code byte[]} for the field initializer. */
    public static byte[] serializeProgram(VmpTranslator.Result r) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bo);
            d.write(r.code);
            d.flush();
            return bo.toByteArray();
        } catch (IOException e) {
            throw new KBoxException("VMP serialize failed", e);
        }
    }

    /** Serializes the constant-pool spec as Object[]: members are all Strings. */
    public static Object[] serializeCp(VmpTranslator.Result r) {
        return r.cpRaw;
    }
}
