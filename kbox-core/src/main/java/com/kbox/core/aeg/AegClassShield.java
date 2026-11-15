package com.kbox.core.aeg;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 把 class 中的目标方法体抽出来，换成"存根"，并生成 AEG 记录。
 *
 * <p>存根字节码固定为 {@code aconst_null; athrow}（0x01 0xBF，2 字节）：
 * 不需要向常量池新增任何条目（因此无需重排 class 文件），且任何 JVM 都会
 * 在进入方法时立刻抛 {@link NullPointerException}——普通 JVM 拿到发布包
 * 无法执行受保护实现，定制 JVM 则在加载期按 AEG 记录接管这些方法。
 *
 * <p>存根的 Code 属性保留原 {@code max_locals}（供定制 JVM 直接复用原方法
 * 的帧布局），清空异常表与全部子属性（含 StackMapTable，2 字节无分支代码
 * 不需要它）。
 *
 * <p>只重写 Code 属性，类的常量池、字段、其它方法、类级属性一律按原字节
 * 复制，避免引入与加载器/反射相关的意外差异。
 */
public final class AegClassShield {

    /** 方法筛选：返回 true 表示该方法体进入 AEG。 */
    public interface MethodFilter {
        boolean protect(String className, String methodName, String desc,
                        int access, boolean isStatic);
    }

    public static final class Result {
        public byte[] stub;
        public String className;
        public List<AegContainer.Record> records = new ArrayList<AegContainer.Record>();
        public int totalMethods;
        public int protectedMethods;
    }

    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_NATIVE = 0x0100;
    private static final int ACC_ABSTRACT = 0x0400;

    private AegClassShield() {
    }

    public static Result shield(byte[] cb, MethodFilter filter, int recordIdStart) {
        Reader r = new Reader(cb);
        if (cb.length < 8 || (r.u4() & 0xFFFFFFFFL) != 0xCAFEBABEL) {
            throw new IllegalArgumentException("not a class file: len=" + cb.length
                    + " head=" + (cb.length >= 4 ? Integer.toHexString(
                            (cb[0] & 0xFF) | ((cb[1] & 0xFF) << 8)
                            | ((cb[2] & 0xFF) << 16) | ((cb[3] & 0xFF) << 24)) : "n/a"));
        }
        r.p += 4;                                   // minor, major
        int cpCount = r.u2();
        String[] utf8 = new String[cpCount];
        int[] classRef = new int[cpCount];
        for (int i = 1; i < cpCount; i++) {
            int tag = r.u1();
            switch (tag) {
                case 1: {
                    int len = r.u2();
                    utf8[i] = new String(cb, r.p, len, StandardCharsets.UTF_8);
                    r.p += len;
                    break;
                }
                case 7:
                    classRef[i] = r.u2();
                    break;
                case 8: case 16: case 19: case 20:
                    r.p += 2;
                    break;
                case 15:
                    r.p += 3;
                    break;
                case 3: case 4: case 9: case 10: case 11: case 12: case 17: case 18:
                    r.p += 4;
                    break;
                case 5: case 6:
                    r.p += 8;
                    i++;
                    break;
                default:
                    throw new IllegalArgumentException("bad constant pool tag " + tag);
            }
        }
        int cpEnd = r.p;

        int accessFlags = r.u2();
        int thisClass = r.u2();
        int superClass = r.u2();
        int ifCount = r.u2();
        r.p += ifCount * 2;
        int fieldsCount = r.u2();
        for (int i = 0; i < fieldsCount; i++) {
            r.p += 6;
            int ac = r.u2();
            for (int k = 0; k < ac; k++) {
                r.p += 2;
                r.p += 4 + r.peekU4(r.p);
            }
        }
        int methodsStart = r.p;
        int methodsCount = r.u2();

        List<MInfo> methods = new ArrayList<MInfo>();
        for (int i = 0; i < methodsCount; i++) {
            MInfo m = new MInfo();
            m.access = r.u2();
            m.nameIdx = r.u2();
            m.descIdx = r.u2();
            int ac = r.u2();
            for (int k = 0; k < ac; k++) {
                Attr a = new Attr();
                a.nameIdx = r.u2();
                a.len = r.peekU4(r.p);
                r.p += 4;
                a.contentOff = r.p;
                if ("Code".equals(utf8[a.nameIdx])) {
                    parseCode(r, a, utf8, cb);
                }
                r.p = a.contentOff + a.len;
                m.attrs.add(a);
            }
            methods.add(m);
        }
        int methodsEnd = r.p;
        int classAttrCount = r.u2();
        int classAttrsOff = r.p;
        for (int k = 0; k < classAttrCount; k++) {
            r.p += 2;
            r.p += 4 + r.peekU4(r.p);
        }
        if (r.p != cb.length) {
            throw new IllegalArgumentException("class file length mismatch: " + r.p + " vs " + cb.length);
        }

        String className = (thisClass > 0 && thisClass < cpCount && classRef[thisClass] > 0)
                ? utf8[classRef[thisClass]] : "";
        if (className == null) {
            className = "";
        }

        Result res = new Result();
        res.className = className;
        res.totalMethods = methods.size();

        ByteArrayOutputStream out = new ByteArrayOutputStream(cb.length);
        out.write(cb, 0, cpEnd);                    // 常量池原样
        writeU2(out, accessFlags);
        writeU2(out, thisClass);
        writeU2(out, superClass);
        writeU2(out, ifCount);
        out.write(cb, cpEnd + 8, ifCount * 2);      // 接口表（access/this/super 之后）
        writeU2(out, fieldsCount);
        int fieldsOff = cpEnd + 8 + ifCount * 2 + 2;
        out.write(cb, fieldsOff, methodsStart - fieldsOff);
        writeU2(out, methodsCount);

        int nextId = recordIdStart;
        for (MInfo m : methods) {
            String name = utf8[m.nameIdx];
            String desc = utf8[m.descIdx];
            boolean stat = (m.access & ACC_STATIC) != 0;
            Attr code = m.code();
            boolean shieldable = code != null && code.codeLen >= 2
                    && (m.access & (ACC_NATIVE | ACC_ABSTRACT)) == 0
                    && filter != null && filter.protect(className, name, desc, m.access, stat);
            writeU2(out, m.access);
            writeU2(out, m.nameIdx);
            writeU2(out, m.descIdx);
            writeU2(out, m.attrs.size());
            for (Attr a : m.attrs) {
                if (a == code && shieldable) {
                    AegContainer.Record rec = new AegContainer.Record();
                    rec.id = nextId++;
                    rec.classHash = AegFormat.classHash(className);
                    rec.className = className;
                    rec.methodName = name;
                    rec.desc = desc;
                    rec.flags = AegFormat.REC_FLAG_NO_JIT | AegFormat.REC_FLAG_INTERP_ONLY;
                    AegFormat.CodeBody body = new AegFormat.CodeBody();
                    body.maxStack = a.codeMaxStack;
                    body.maxLocals = a.codeMaxLocals;
                    body.code = slice(cb, a.codeOff, a.codeLen);
                    body.exceptions = a.exceptions;
                    byte[] plain = AegFormat.encodeBody(body);
                    rec.plainLen = plain.length;
                    rec.plainForWrite = plain;
                    res.records.add(rec);
                    res.protectedMethods++;

                    // 存根 Code：nop 填充到**原 code 长度**，末尾 aconst_null; athrow。
                    // 保持 code_length / max_locals / max_stack 与原方法一致，是为了让
                    // 定制 JVM 能直接用 AEG 记录原地覆盖 ConstMethod 的字节码区。
                    // athrow 必须放在最后：若放在开头，后面全是死代码，Java 7+ 的
                    // split verifier 会要求死代码块前有 stack map frame，从而抛
                    // VerifyError("Expecting a stack map frame")。
                    int stubLen = a.codeLen;
                    writeU2(out, a.nameIdx);
                    writeU4(out, 2 + 2 + 4 + stubLen + 2 + 2);
                    writeU2(out, Math.max(1, a.codeMaxStack));   // athrow 需要 1 个栈位
                    writeU2(out, a.codeMaxLocals);
                    writeU4(out, stubLen);
                    for (int i = 0; i < stubLen - 2; i++) {
                        out.write(0x00);                         // nop
                    }
                    out.write(0x01);                             // aconst_null
                    out.write(0xBF);                             // athrow
                    // 异常表必须清空：保留 handler 目标会让 Java 7+ 的 split
                    // verifier 要求该处有 stack map frame，而存根没有任何帧。
                    // 原异常表随「整类原始字节」一起存进 AEG，由定制 JVM 在
                    // 类定义前整体替换，不依赖 ConstMethod 原地覆盖。
                    writeU2(out, 0);                             // exception_table_length
                    writeU2(out, 0);                             // attributes_count
                } else {
                    writeU2(out, a.nameIdx);
                    writeU4(out, a.len);
                    out.write(cb, a.contentOff, a.len);
                }
            }
        }
        writeU2(out, classAttrCount);
        out.write(cb, classAttrsOff, cb.length - classAttrsOff);

        res.stub = out.toByteArray();
        return res;
    }

    // ------------------------------------------------------------------

    private static void parseCode(Reader r, Attr a, String[] utf8, byte[] cb) {
        int base = a.contentOff;
        a.codeMaxStack = u2(cb, base);
        a.codeMaxLocals = u2(cb, base + 2);
        a.codeLen = (int) u4(cb, base + 4);
        a.codeOff = base + 8;
        int p = a.codeOff + a.codeLen;
        int excCount = u2(cb, p);
        p += 2;
        a.exceptions = new int[excCount][];
        for (int i = 0; i < excCount; i++) {
            a.exceptions[i] = new int[] { u2(cb, p), u2(cb, p + 2), u2(cb, p + 4),
                    u2(cb, p + 6) == 0 ? -1 : u2(cb, p + 6) };
            p += 8;
        }
        // Code 的子属性（LineNumberTable/StackMapTable 等）一律丢弃。
    }

    private static byte[] slice(byte[] b, int off, int len) {
        byte[] o = new byte[len];
        System.arraycopy(b, off, o, 0, len);
        return o;
    }

    private static void writeU2(ByteArrayOutputStream os, int v) {
        os.write((v >>> 8) & 0xFF);
        os.write(v & 0xFF);
    }

    private static void writeU4(ByteArrayOutputStream os, int v) {
        os.write((v >>> 24) & 0xFF);
        os.write((v >>> 16) & 0xFF);
        os.write((v >>> 8) & 0xFF);
        os.write(v & 0xFF);
    }

    /** class 文件为大端；AEG 容器才是小端（见 {@link AegFormat}）。 */
    private static int u2(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    private static int u4(byte[] b, int o) {
        return ((b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16)
                | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    private static final class MInfo {
        int access;
        int nameIdx;
        int descIdx;
        List<Attr> attrs = new ArrayList<Attr>();

        Attr code() {
            for (Attr a : attrs) {
                if (a.codeOff > 0) {
                    return a;
                }
            }
            return null;
        }
    }

    private static final class Attr {
        int nameIdx;
        int len;
        int contentOff;
        int codeOff = -1;
        int codeLen;
        int codeMaxStack;
        int codeMaxLocals;
        int[][] exceptions = new int[0][];
    }

    private static final class Reader {
        final byte[] b;
        int p;

        Reader(byte[] b) {
            this.b = b;
        }

        int u1() {
            return b[p++] & 0xFF;
        }

        int u2() {
            int v = ((b[p] & 0xFF) << 8) | (b[p + 1] & 0xFF);
            p += 2;
            return v;
        }

        int u4() {
            int v = ((b[p] & 0xFF) << 24) | ((b[p + 1] & 0xFF) << 16)
                    | ((b[p + 2] & 0xFF) << 8) | (b[p + 3] & 0xFF);
            p += 4;
            return v;
        }

        int peekU4(int off) {
            return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16)
                    | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
        }
    }
}
