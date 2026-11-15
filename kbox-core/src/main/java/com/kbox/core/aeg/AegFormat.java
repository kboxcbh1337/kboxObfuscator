package com.kbox.core.aeg;

/**
 * AEG（Aegis Encrypted Guard）容器格式常量与受保护方法体的序列化。
 *
 * <p>容器布局（小端）：
 * <pre>
 *   0   u32 magic = 'K','B','X','A'
 *   4   u16 version
 *   6   u16 flags
 *   8   u32 recordCount
 *   12  u32 manifestLen
 *   16  u32 keyBlobLen            （= KEY_LEN，遮蔽后的主密钥）
 *   20  16B keySeed               （用于遮蔽主密钥；非加密密钥本身）
 *   36  u8[keyBlobLen] keyBlob
 *   ..  u8[manifestLen] manifest   （UTF-8 JSON）
 *   ..  record*                    （见 {@link #REC_HDR_SIZE}）
 *   ..  32B containerTag           （HMAC-SHA256，覆盖 header..records）
 * </pre>
 *
 * <p><b>诚实说明：</b>离线交付时主密钥必须与程序同机存在，遮蔽只是提高
 * 静态分析成本，不构成“密钥不可提取”的保证（见方案 4.1 节的边界说明）。
 */
public final class AegFormat {

    private AegFormat() {
    }

    /** 'K','B','X','A' 小端。 */
    public static final int MAGIC = 0x4158424B;
    public static final int VERSION = 1;

    /** 固定头长度（见类注释）。 */
    public static final int HDR_FIXED = 36;
    public static final int KEY_LEN = 32;
    public static final int KEY_SEED_LEN = 16;
    public static final int NONCE_LEN = 12;
    public static final int TAG_LEN = 32;

    /** 单条方法记录头：id(4) + classHash(4) + plainLen(4) + flags(2) + reserved(2) + nonce(12)。 */
    public static final int REC_HDR_SIZE = 28;

    /** 记录标志位。 */
    public static final int REC_FLAG_NO_JIT = 1;
    public static final int REC_FLAG_INTERP_ONLY = 2;

    /** 容器 manfiest 的键名（JVM 侧与保护器共用）。 */
    public static final String MANIFEST_CLASSES = "classes";
    public static final String MANIFEST_TARGET_JAVA = "targetJava";
    public static final String MANIFEST_BUILD_ID = "buildId";

    /**
     * 受保护方法的原始 Code 属性。
     *
     * <p>只保留执行必需字段：max_stack、max_locals、code、异常表。调试属性
     * （LineNumberTable / LocalVariableTable）刻意不保留——它们只服务于
     * 逆向阅读，且会额外泄露源码结构。
     */
    public static final class CodeBody {
        public int maxStack;
        public int maxLocals;
        public byte[] code = new byte[0];
        /** 每项 = {startPc, endPc, handlerPc, catchTypeIndex}；catchTypeIndex = -1 表示 any。 */
        public int[][] exceptions = new int[0][];
    }

    public static byte[] encodeBody(CodeBody b) {
        int n = 2 + 2 + 4 + b.code.length + 2 + b.exceptions.length * 8;
        byte[] out = new byte[n];
        int p = 0;
        p = putU16(out, p, b.maxStack);
        p = putU16(out, p, b.maxLocals);
        p = putU32(out, p, b.code.length);
        System.arraycopy(b.code, 0, out, p, b.code.length);
        p += b.code.length;
        p = putU16(out, p, b.exceptions.length);
        for (int[] e : b.exceptions) {
            p = putU16(out, p, e[0]);
            p = putU16(out, p, e[1]);
            p = putU16(out, p, e[2]);
            p = putU16(out, p, e[3]);
        }
        return out;
    }

    public static CodeBody decodeBody(byte[] raw) {
        CodeBody b = new CodeBody();
        int p = 0;
        b.maxStack = getU16(raw, p); p += 2;
        b.maxLocals = getU16(raw, p); p += 2;
        int codeLen = (int) getU32(raw, p); p += 4;
        if (codeLen < 0 || p + codeLen > raw.length) {
            throw new IllegalArgumentException("AEG body: bad code length " + codeLen);
        }
        b.code = new byte[codeLen];
        System.arraycopy(raw, p, b.code, 0, codeLen);
        p += codeLen;
        if (p + 2 > raw.length) {
            throw new IllegalArgumentException("AEG body: truncated exception table");
        }
        int exc = getU16(raw, p); p += 2;
        b.exceptions = new int[exc][];
        for (int i = 0; i < exc; i++) {
            b.exceptions[i] = new int[] { getU16(raw, p), getU16(raw, p + 2),
                    getU16(raw, p + 4), getU16(raw, p + 6) };
            p += 8;
        }
        return b;
    }

    public static int putU16(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        return off + 2;
    }

    public static int putU32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
        return off + 4;
    }

    public static int getU16(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    public static long getU32(byte[] b, int off) {
        return (b[off] & 0xFFL) | ((b[off + 1] & 0xFFL) << 8)
                | ((b[off + 2] & 0xFFL) << 16) | ((b[off + 3] & 0xFFL) << 24);
    }

    /**
     * 记录绑定用的 AAD：把类/方法/描述符/长度绑进认证数据，防止密文记录被
     * 跨方法错配或整体替换。
     */
    public static byte[] aad(String className, String methodName, String desc, int plainLen) {
        return ("KBXA|" + className + "|" + methodName + "|" + desc + "|" + plainLen)
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    /** 类名稳定哈希（JVM 侧用同一算法做记录定位，避免存全名）。 */
    public static int classHash(String className) {
        int h = 0x811C9DC5;
        byte[] s = className.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        for (byte c : s) {
            h ^= (c & 0xFF);
            h *= 0x01000193;
        }
        return h;
    }
}
