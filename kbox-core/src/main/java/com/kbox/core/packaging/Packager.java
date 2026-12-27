package com.kbox.core.packaging;

import com.kbox.core.KBoxException;
import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.brainfuck.BfSymbolSet;
import com.kbox.core.brainfuck.BrainfuckPacker;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.log.KBoxLog;
import com.kbox.core.name.Mapping;
import com.kbox.core.resource.ResourceEncryptor;
import com.kbox.core.resource.ResourceMapping;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.commons.ClassRemapper;
import org.objectweb.asm.commons.Remapper;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FrameNode;
import org.objectweb.asm.tree.MethodNode;
import org.objectweb.asm.tree.VarInsnNode;
import org.objectweb.asm.tree.analysis.Analyzer;
import org.objectweb.asm.tree.analysis.AnalyzerException;
import org.objectweb.asm.tree.analysis.BasicInterpreter;
import org.objectweb.asm.tree.analysis.BasicValue;
import org.objectweb.asm.tree.analysis.BasicVerifier;
import org.objectweb.asm.tree.analysis.Frame;
import org.objectweb.asm.util.CheckClassAdapter;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Final assembler: writes the protected classes, copies resources (with their
 * class-name references updated), copies nested lib jars from a Spring Boot
 * input, refreshes the manifest and copies the native library next to the jar.
 *
 * <p>Layout preserved for Spring Boot fat jars:
 * {@code BOOT-INF/classes/...} + {@code BOOT-INF/lib/<original>.jar}.
 */
public final class Packager {

    private static final String TAG = "package";

    /** P3-15: config of the current write()/writeBrainfuck() run, so the
     *  runtime-class injectors can read the per-build BF rename map without
     *  threading a parameter through every call site. */
    private ProtectionConfig activeCfg;
    /** 本次打包实际写入的非运行时 .class 条目（名 -> 字节），用于完整性摘要。
     *  必须覆盖审计器/诱饵/入口桩等在 writeIntegrityHash 之后生成的类，否则
     *  运行期对整包重新求哈希时必然判定为被篡改（字符串解密全部乱码）。 */
    private static final ThreadLocal<java.util.LinkedHashMap<String, byte[]>> WRITTEN_CLASSES =
            ThreadLocal.withInitial(java.util.LinkedHashMap::new);

    private static String rtName(ProtectionConfig cfg, String internal) {
        java.util.Map<String, String> m = cfg == null ? null : cfg.getRuntimeRenameMap();
        return RuntimeRename.name(m, internal);
    }

    /**
     * 跳过深字节码校验的类体积上限（512 KB）。超过此体积不再对该类跑
     * {@code CheckClassAdapter.verify()} 的全量数据流分析——该分析在超大方法
     * （如被反编译器对抗链路膨胀的 {@code <clinit>}）上内存需求爆炸，曾在真实
     * 874 类 jar 上把整次保护运行 OOM 掉（{@code -Xmx4g} 亦复现）。仅跳过“该类”
     * 的深度校验，类的重序列化与逐类回滚保护网仍然生效。
     *
     * <p>实测反例（CtrlClient 1.8.9）：512KB 上限会让 690KB 的 Kotlin object
     * 跳过校验，其被变换后的 {@code iload} 读到未初始化局部槽位，运行期
     * {@code VerifyError: Bad local variable type}（{@code locals[5] top}）——
     * 且因为该槽位是 AEG 容器里的同一份字节，崩溃发生在客户端初始化。上限
     * 提高到 6MB 后，这类类会被正常校验并回滚，而不是被静默放行。
     */
    private static final int VERIFY_MAX_BYTES = 6 * 1024 * 1024;

    /**
     * 诊断 dump 开关。默认关闭：每次校验失败都把整类字节写盘（实测 CtrlClient
     * 全开时上百个 dump、单个几十到几百 KB）是纯粹的 I/O + 内存开销，且产物
     * 不受影响。需要事后分析坏类时显式 {@code -Dkbox.diag.dump=true} 打开；
     * 关闭时仍保留一行摘要日志。
     */
    private static final boolean DIAG_DUMP =
            "true".equalsIgnoreCase(System.getProperty("kbox.diag.dump", "false"));

    /**
     * 实例级诊断开关：{@code -Dkbox.diag.dump=true} 或配置 {@code verifyDump=true}
     * 时开启。在 {@link #write} / {@link #writeBrainfuck} 入口解析，默认关闭。
     */
    private boolean diagDump = DIAG_DUMP;

    /**
     * Verifies a serialized class byte array using ASM's CheckClassAdapter.
     * This is equivalent to the JVM verifier: it checks type safety, stack
     * map frames, exception handler types, and control flow consistency.
     *
     * <p>Library classes (Mixin, Minecraft, etc.) are skipped because they
     * reference classes not on our classpath. Only user-authored classes
     * undergo full verification.
     *
     * @return null if verification passes or is skipped, or an error message string.
     */
    static String verifyClassBytes(byte[] classBytes, String className) {
        // Fast skip: library classes whose dependencies aren't on our classpath.
        if (className.startsWith("org/spongepowered/")
                || className.startsWith("net/minecraft/")
                || className.startsWith("com/mojang/")
                || className.startsWith("java/")
                || className.startsWith("javax/")) {
            return null;
        }

        // Quick pre-scan: skip if the class references Mixin-shaded ASM
        // (org/spongepowered/asm/lib/*). These fail class-loading in the verifier.
        try {
            String cpCheck = new String(classBytes, 0, Math.min(classBytes.length, 4096),
                    java.nio.charset.StandardCharsets.ISO_8859_1);
            if (cpCheck.contains("org/spongepowered/asm/lib/")) {
                return null; // skip — Mixin-shaded ASM not on classpath
            }
        } catch (Exception ignored) {}

        // P2-3: synthetic decoys / holders are never loaded by the JVM. Running
        // the dataflow verifier on them only produces noise (and the 590 KB
        // anti-decompiler sink was previously "skipped" anonymously at the size
        // guard). Skip them explicitly instead.
        if (isNeverLoadedSynthetic(className)) return null;

        try {
            // Java 8..27 (major 52..71) + forward-compatible header masking.
            ClassReader cr = com.kbox.core.compat.ClassFileCompat.reader(classBytes);
            // memory use explodes on classes carrying very large methods (e.g. an
            // inflated <clinit> produced by the anti-decompiler chain passes). On a
            // real 874-class jar this OOM'd the ENTIRE protection run — reproduced
            // even with -Xmx4g, i.e. it is not a simple heap-sizing problem.
            // Above the threshold we skip deep verification for that class only;
            // the class is still re-serialized and the per-class rollback net
            // remains active, so a genuinely broken class still falls back to its
            // original bytes instead of aborting the whole build.
            if (classBytes.length > VERIFY_MAX_BYTES) {
                KBoxLog.warn("package", "Skipping deep bytecode verification for oversized class "
                        + className + " (" + classBytes.length + "B > " + VERIFY_MAX_BYTES + "B)");
                return null;
            }
            // Use CheckClassAdapter to verify bytecode structure and type safety.
            // The PrintWriter collects diagnostics — we only care about actual
            // bytecode corruption, not classpath limitations (Minecraft classes
            // are never on the obfuscation classpath).
            StringWriter sw = new StringWriter();
            PrintWriter pw = new PrintWriter(sw);
            CheckClassAdapter.verify(cr, false, pw);
            pw.flush();
            String result = sw.toString();
            if (!result.isEmpty()) {
                // Filter out classpath issues: Minecraft/Forge classes not on
                // our classpath. These are NOT bytecode corruption — they will
                // resolve fine at runtime with the full Minecraft classpath.
                if (result.contains("ClassNotFoundException")
                        || result.contains("TypeNotPresentException")
                        || result.contains("TypeNotPresent")) {
                    return null; // Classpath limitation, not a real verifier error
                }
                // Any OTHER warning is a real bytecode issue.
                return "[VERIFY-WARN] " + className.substring(className.lastIndexOf('/') + 1)
                        + ": " + result.trim().replaceAll("\\s+", " ");
            }
            return null; // OK
        } catch (Exception e) {
            Throwable root = e;
            while (root.getCause() != null) root = root.getCause();
            if (root instanceof ClassNotFoundException
                    || root instanceof java.lang.TypeNotPresentException) {
                return null; // Classpath limitation
            }
            return "[VERIFY-FAIL] " + className.substring(className.lastIndexOf('/') + 1)
                    + ": " + e.getMessage();
        }
    }

    /**
     * Classpath-independent corruption detector. Runs ASM's {@link Analyzer}
     * with a {@link BasicInterpreter} (which treats every reference as a plain
     * object, so NO external classpath — Minecraft/skija/viaversion — is
     * needed) and checks that every return instruction has a legal stack size.
     *
     * <p>This catches the specific corruption seen from control-flow /
     * decoy / string transforms where a value is left on the operand stack at
     * a {@code RETURN} (e.g. a dangling invokedynamic result). COMPUTE_FRAMES
     * faithfully records that non-empty stack, and the JVM then rejects the
     * method with {@code VerifyError: Instruction type does not match stack
     * map}. The structural {@link CheckClassAdapter} pass (dataflow=false)
     * does NOT catch this — only real dataflow analysis does.
     *
     * @return an error message, or {@code null} if the method stack sizes are
     *         legal.
     */
    @SuppressWarnings("unchecked")
    static String checkStackAtReturn(byte[] classBytes) {
        // 与 verifyClassBytes 同一护栏：此处的 Analyzer 数据流分析在超大方法上同样会
        // 把整次运行 OOM 掉（真实复现：procyon-0.6.0 的 com/strobel/assembler/metadata/zy
        // 868KB -> Frame.<init> OOM）。超阈值仅跳过“该类”的深度校验并告警。
        if (classBytes.length > VERIFY_MAX_BYTES) {
            KBoxLog.warn("package", "Skipping stack-at-return analysis for oversized class ("
                    + classBytes.length + "B > " + VERIFY_MAX_BYTES + "B)");
            return null;
        }
        try {
            ClassNode cn = com.kbox.core.compat.ClassFileCompat.read(classBytes, 0);
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                Frame<BasicValue>[] frames;
                try {
                    frames = new Analyzer<>(new BasicInterpreter()).analyze(cn.name, mn);
                } catch (AnalyzerException ae) {
                    return "[STACK-FAIL] " + cn.name + "." + mn.name + mn.desc
                            + ": " + ae.getMessage();
                }
                int idx = 0;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                     ins = ins.getNext(), idx++) {
                    int op = ins.getOpcode();
                    int want;
                    switch (op) {
                        case Opcodes.RETURN: want = 0; break;
                        case Opcodes.IRETURN: case Opcodes.FRETURN:
                        case Opcodes.ARETURN: want = 1; break;
                        // Frame.getStackSize() counts stack VALUES, not slots: a
                        // long/double occupies one entry (carrying size 2), so a
                        // LRETURN/DRETURN is correct with exactly 1 value. Using
                        // 2 here flagged EVERY long/double-returning method as
                        // "non-empty stack at return" — the original, unmodified
                        // jar alone shows 1911 such false positives — and rolled
                        // those classes back to unprotected bytes.
                        case Opcodes.LRETURN: case Opcodes.DRETURN: want = 1; break;
                        default: continue;
                    }
                    Frame<BasicValue> f = frames[idx];
                    if (f != null && f.getStackSize() != want) {
                        return "[STACK-FAIL] non-empty stack at return in "
                                + cn.name + "." + mn.name + " (stack=" + f.getStackSize() + ")";
                    }
                }
            }
        } catch (Exception e) {
            // Unparseable at this stage — let the structural verifier / JVM
            // decide; do not fail the build on a parse hiccup.
            return null;
        }
        return null;
    }

    /**
     * Compares the EMBEDDED stack-map frames of a serialized class against the
     * frames recomputed by ASM's data-flow {@link Analyzer}. A mismatch of
     * stack <em>size</em> at any frame position is exactly the corruption the
     * JVM rejects with {@code VerifyError: Current frame's stack size doesn't
     * match stackmap}.
     *
     * <p>{@link checkStackAtReturn} only inspects the recomputed frame at each
     * {@code RETURN} and never compares it to the embedded StackMapTable, so a
     * stale/wrong embedded frame (e.g. a frame that claims an extra object on
     * the stack after a control-flow / exception-table transform) sails
     * through undetected. This check closes that gap.
     *
     * <p>It is classpath-independent: {@link BasicInterpreter} treats every
     * reference as a plain one-slot value, so no external classpath
     * (Minecraft/skija/viaversion) is needed. The class is read with
     * {@code EXPAND_FRAMES} so every frame is a {@code F_FULL} carrying its
     * complete stack, making the stack-size comparison exact.
     *
     * @return an error message, or {@code null} if every embedded frame matches
     *         the recomputed data-flow.
     */
    @SuppressWarnings("unchecked")
    static String checkFrameConsistency(byte[] classBytes) {
        // 同护栏：EXPAND_FRAMES + Analyzer 在超大方法上内存需求爆炸。
        if (classBytes.length > VERIFY_MAX_BYTES) {
            KBoxLog.warn("package", "Skipping frame-consistency analysis for oversized class ("
                    + classBytes.length + "B > " + VERIFY_MAX_BYTES + "B)");
            return null;
        }
        try {
            ClassNode cn = com.kbox.core.compat.ClassFileCompat.read(
                    classBytes, ClassReader.EXPAND_FRAMES);
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                Frame<BasicValue>[] frames;
                try {
                    frames = new Analyzer<>(new BasicInterpreter()).analyze(cn.name, mn);
                } catch (AnalyzerException ae) {
                    return "[STACK-FAIL] " + cn.name + "." + mn.name + mn.desc
                            + ": " + ae.getMessage();
                }
                int idx = 0;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                     ins = ins.getNext(), idx++) {
                    if (!(ins instanceof FrameNode)) continue;
                    FrameNode fn = (FrameNode) ins;
                    int embeddedStack = fn.stack == null ? 0 : fn.stack.size();
                    Frame<BasicValue> f = frames[idx];
                    if (f == null) continue; // unreachable position — verifier ignores it
                    if (embeddedStack != f.getStackSize()) {
                        return "[FRAME-MISMATCH] " + cn.name + "." + mn.name + mn.desc
                                + " stackmap_stack=" + embeddedStack
                                + " != computed_stack=" + f.getStackSize();
                    }
                }
            }
        } catch (Exception e) {
            // Unparseable at this stage — let the structural verifier / JVM
            // decide; do not fail the build on a parse hiccup.
            return null;
        }
        return null;
    }

    /**
     * Combined stack-at-return + embedded-frame consistency check. Both checks
     * need the same {@link Analyzer} data-flow result; running them separately
     * parsed and analyzed every method twice, which dominated packaging time on
     * large jars. This method reads the class once (EXPAND_FRAMES) and runs one
     * analyzer pass per method, preserving both diagnostics.
     */
    @SuppressWarnings("unchecked")
    static String checkStackAndFrames(byte[] classBytes) {
        if (classBytes.length > VERIFY_MAX_BYTES) {
            KBoxLog.warn("package", "Skipping stack/frame analysis for oversized class ("
                    + classBytes.length + "B > " + VERIFY_MAX_BYTES + "B)");
            return null;
        }
        try {
            ClassNode cn = com.kbox.core.compat.ClassFileCompat.read(
                    classBytes, ClassReader.EXPAND_FRAMES);
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.instructions == null || mn.instructions.size() == 0) continue;
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
                Frame<BasicValue>[] frames;
                try {
                    frames = new Analyzer<>(new BasicInterpreter()).analyze(cn.name, mn);
                } catch (AnalyzerException ae) {
                    return "[STACK-FAIL] " + cn.name + "." + mn.name + mn.desc
                            + ": " + ae.getMessage();
                }
                // 1) Every return must leave the documented number of values.
                int idx = 0;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                     ins = ins.getNext(), idx++) {
                    int op = ins.getOpcode();
                    int want;
                    switch (op) {
                        case Opcodes.RETURN: want = 0; break;
                        case Opcodes.IRETURN: case Opcodes.FRETURN:
                        case Opcodes.ARETURN: want = 1; break;
                        case Opcodes.LRETURN: case Opcodes.DRETURN: want = 1; break;
                        default: continue;
                    }
                    Frame<BasicValue> f = frames[idx];
                    if (f != null && f.getStackSize() != want) {
                        return "[STACK-FAIL] non-empty stack at return in "
                                + cn.name + "." + mn.name + mn.desc
                                + " (stack=" + f.getStackSize() + ")";
                    }
                }
                // 2) Every embedded StackMapTable frame must agree with data flow.
                idx = 0;
                for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                     ins = ins.getNext(), idx++) {
                    if (!(ins instanceof FrameNode)) continue;
                    FrameNode fn = (FrameNode) ins;
                    int embeddedStack = fn.stack == null ? 0 : fn.stack.size();
                    Frame<BasicValue> f = frames[idx];
                    if (f == null) continue;
                    if (embeddedStack != f.getStackSize()) {
                        return "[FRAME-MISMATCH] " + cn.name + "." + mn.name + mn.desc
                                + " stackmap_stack=" + embeddedStack
                                + " != computed_stack=" + f.getStackSize();
                    }
                }
            }
        } catch (Exception e) {
            return null;
        }
        return null;
    }

    /**
     * Single-pass replacement for {@link #verifyClassBytes} +
     * {@link #checkStackAndFrames}.
     *
     * <p>The old pair parsed every protected class twice (once for
     * {@code CheckClassAdapter.verify}, once with {@code EXPAND_FRAMES}) and
     * ran a full dataflow {@link Analyzer} twice per method. Profiling a real
     * 7281-class jar showed those two analyses dominating packaging wall time
     * and allocating enough garbage to keep all 17 G1 workers at ~92 s CPU
     * each. Structural validation and dataflow now share one parse and one
     * analysis per method.</p>
     *
     * <p>Diagnostics are unchanged: the structural pass still reports
     * {@code [VERIFY-WARN]} and dataflow failures still report
     * {@code [STACK-FAIL]} (so the pristine-input regression gate keeps
     * working). {@link BasicVerifier} is the exact interpreter
     * {@code CheckClassAdapter.verify(reader, null, ...)} uses, so type-safety
     * coverage is identical; every return is still checked for a dangling
     * operand-stack value.</p>
     */
    @SuppressWarnings("unchecked")
    static String verifyTransformedClass(byte[] classBytes, String className) {
        // Fast skip: library classes whose dependencies aren't on our classpath.
        if (className.startsWith("org/spongepowered/")
                || className.startsWith("net/minecraft/")
                || className.startsWith("com/mojang/")
                || className.startsWith("java/")
                || className.startsWith("javax/")) {
            return null;
        }
        // Quick pre-scan: skip if the class references Mixin-shaded ASM
        // (org/spongepowered/asm/lib/*). These fail class-loading in the verifier.
        try {
            String cpCheck = new String(classBytes, 0, Math.min(classBytes.length, 4096),
                    java.nio.charset.StandardCharsets.ISO_8859_1);
            if (cpCheck.contains("org/spongepowered/asm/lib/")) {
                return null;
            }
        } catch (Exception ignored) {}
        if (isNeverLoadedSynthetic(className)) return null;
        if (classBytes.length > VERIFY_MAX_BYTES) {
            KBoxLog.warn("package", "Skipping deep bytecode verification for oversized class "
                    + className + " (" + classBytes.length + "B > " + VERIFY_MAX_BYTES + "B)");
            return null;
        }
        String shortName = className.substring(className.lastIndexOf('/') + 1);

        ClassNode cn = new ClassNode();
        try {
            // SKIP_FRAMES keeps the parse cheap (no expanded FrameNode tree) and
            // is safe here: dataflow recomputes frames from the bytecode anyway.
            // For deepVerify classes the emitted StackMapTable is written by ASM's
            // own COMPUTE_FRAMES pass, so it is consistent by construction — no
            // embedded-frame comparison is needed (that check only mattered for
            // the preserveFrames path, which is never deep-verified).
            com.kbox.core.compat.ClassFileCompat.reader(classBytes)
                    .accept(new CheckClassAdapter(cn, false),
                            ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        } catch (Throwable t) {
            Throwable root = t;
            while (root.getCause() != null) root = root.getCause();
            if (root instanceof ClassNotFoundException
                    || root instanceof java.lang.TypeNotPresentException) {
                return null; // Classpath limitation, not a real verifier error
            }
            return "[VERIFY-WARN] " + shortName + ": " + t.getMessage();
        }

        for (MethodNode mn : (List<MethodNode>) cn.methods) {
            if (mn.instructions == null || mn.instructions.size() == 0) continue;
            if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) continue;
            Frame<BasicValue>[] frames;
            try {
                frames = new Analyzer<>(new BasicVerifier()).analyze(cn.name, mn);
            } catch (OutOfMemoryError oom) {
                // Memory pressure is not evidence of corrupt bytecode: the bytes
                // already came out of a successful COMPUTE_FRAMES pass. Skipping
                // the check is better than rolling a class back to unprotected
                // bytes (which is what happened when this surfaced as a failure).
                KBoxLog.warn("package", "Verification skipped for " + shortName
                        + " (out of memory during dataflow)");
                return null;
            } catch (Throwable ae) {
                return "[STACK-FAIL] " + cn.name + "." + mn.name + mn.desc
                        + ": " + ae.getMessage();
            }
            int idx = 0;
            for (AbstractInsnNode ins = mn.instructions.getFirst(); ins != null;
                 ins = ins.getNext(), idx++) {
                // Every return must leave the documented number of values.
                int op = ins.getOpcode();
                // A local LOAD whose slot is still "top" (never assigned on some
                // path) passes BasicVerifier (it does not type-check local reads)
                // but the JVM rejects it at link time with VerifyError: "Bad local
                // variable type ... Type top is not assignable to integer". That
                // exact failure shipped in a transformed Kotlin coroutine state
                // machine and crashed at runtime, so it must roll the class back
                // here instead.
                if (op == Opcodes.ILOAD || op == Opcodes.FLOAD || op == Opcodes.ALOAD
                        || op == Opcodes.LLOAD || op == Opcodes.DLOAD) {
                    int slot = ((VarInsnNode) ins).var;
                    Frame<BasicValue> lf = frames[idx];
                    if (lf != null) {
                        BasicValue lv = slot < lf.getLocals() ? lf.getLocal(slot) : null;
                        if (lv == null || lv == BasicValue.UNINITIALIZED_VALUE) {
                            return "[STACK-FAIL] uninitialized local read in "
                                    + cn.name + "." + mn.name + mn.desc
                                    + " (slot=" + slot + ")";
                        }
                    }
                }
                int want;
                switch (op) {
                    case Opcodes.RETURN: want = 0; break;
                    case Opcodes.IRETURN: case Opcodes.FRETURN:
                    case Opcodes.ARETURN: want = 1; break;
                    case Opcodes.LRETURN: case Opcodes.DRETURN: want = 1; break;
                    default: continue;
                }
                Frame<BasicValue> f = frames[idx];
                if (f != null && f.getStackSize() != want) {
                    return "[STACK-FAIL] non-empty stack at return in "
                            + cn.name + "." + mn.name + mn.desc
                            + " (stack=" + f.getStackSize() + ")";
                }
            }
        }
        return null;
    }

    public void write(Path inputJar, Path outputJar, ClassGraph graph,
                      Mapping mapping, Path nativeLib,
                      ProtectionConfig cfg) throws IOException {
        write(inputJar, outputJar, graph, mapping, nativeLib, null, null, cfg, null, null, null, null, null);
    }

    /**
     * Full assembly with optional resource obfuscation. When {@code resMapping}
     * is non-null (and resource obfuscation is enabled), the resources in
     * {@code graph} have already been renamed/encrypted by {@code ResourceEncryptor};
     * here we additionally write:
     * <ul>
     *   <li>{@code META-INF/kbox/resources.map} — the encrypted mapping blob.</li>
     *   <li>{@code META-INF/kbox/resource-guard.bin} — the AES-256 seed.</li>
     *   <li>Inject {@code ResourceGuardLauncher} + {@code ResourceGuardClassLoader}
     *       runtime classes.</li>
     *   <li>Substitute {@code Main-Class} with the launcher, stashing the
     *       original (renamed) main class in {@code Original-Main-Class}.</li>
     * </ul>
     *
     * @param nativeBlob packed (LZ77+ChaCha20) native library blob, written to
     *                   {@code META-INF/kbox/native.bin}. When non-null, the
     *                   raw {@code nativeLib} is <em>not</em> copied next to the
     *                   jar (the lib is recovered at runtime by
     *                   {@link com.kbox.runtime.NativeLoader}).
     * @param nativeCryptoBlob packed native HKDF/decrypt library blob, written to
     *                        {@code META-INF/kbox/native-crypto.bin}. When
     *                        non-null, {@link com.kbox.runtime.NativeCrypto} (and
     *                        its unpack dependency {@code ChaCha20}) are injected
     *                        so the per-build portable master key is derived in native
     *                        code. When null, the runtime falls back to the
     *                        byte-identical Java HKDF path.
     */
    public void write(Path inputJar, Path outputJar, ClassGraph graph,
                      Mapping mapping, Path nativeLib, byte[] nativeBlob,
                      byte[] nativeCryptoBlob,
                      ProtectionConfig cfg,
                      ResourceMapping resMapping, byte[] resSeed,
                      byte[] vmpBlob,
                      byte[] epdManifest,
                      com.kbox.core.packaging.NativeLibPacker.Result natLibs) throws IOException {
        activeCfg = cfg;
        diagDump = DIAG_DUMP || (cfg != null && cfg.isVerifyDump());
        WRITTEN_CLASSES.get().clear();
        Path parent = outputJar.getParent();
        if (parent != null) Files.createDirectories(parent);
        // Write a sibling ".part" and rename only after the zip is complete. A
        // crash/OOM in the middle of packaging used to leave a truncated file
        // under the FINAL name (observed: 16 MB with no central directory) that
        // looked like a finished build.
        Path tmpOut = partPath(outputJar);
        Files.deleteIfExists(tmpOut);
        Map<String, String> classMap = mapping != null ? mapping.getClassMap() : java.util.Collections.emptyMap();
        // Reverse class map (renamed → original) so a rollback can resolve the
        // ORIGINAL bytes for a class whose graph key is the RENAMED name.
        Map<String, String> reverseClassMap = new java.util.HashMap<>(classMap.size() * 2 + 1);
        for (Map.Entry<String, String> en : classMap.entrySet()) {
            reverseClassMap.putIfAbsent(en.getValue(), en.getKey());
        }
        boolean resourceGuard = cfg.isObfuscateResources() && resMapping != null;
        // Detect Forge/Fabric mods: these frameworks scan ALL class bytes
        // in the jar with ClassReader at boot time.  Encrypted classes
        // (whose masked 4-byte header is not "CAFEBABE") cause
        // ArrayIndexOutOfBoundsException inside ClassReader.<init> and
        // the mod fails to load.  Therefore we silently disable class
        // encryption for mod jars (identified by the TweakClass manifest
        // attribute used by Forge LaunchWrapper / Mixin).
        boolean isForgeMod = graph.getManifest() != null
                && new String(graph.getManifest(), StandardCharsets.UTF_8).contains("TweakClass:");
        boolean classGuard = cfg.isEncryptClasses() && !isForgeMod;
        if (cfg.isEncryptClasses() && isForgeMod) {
            KBoxLog.warn(TAG, "encryptClasses disabled: Forge/FML scans raw jar bytes "
                    + "via ClassReader and cannot parse AES-GCM encrypted classes. "
                    + "Use encryptClasses only with standalone jars (java -jar).");
        }
        // Forge/FML uses its own LaunchWrapper ClassLoader chain, which
        // bypasses KBox's ResourceGuardClassLoader.  Obfuscated resource
        // paths cannot be resolved, leading to NPE at runtime when
        // Class.getResourceAsStream() returns null for renamed resources.
        if (cfg.isObfuscateResources() && isForgeMod) {
            KBoxLog.warn(TAG, "obfuscateResources disabled: Forge/FML uses its own "
                    + "ClassLoader chain which cannot resolve KBox-obfuscated "
                    + "resource paths. Use obfuscateResources only with standalone jars.");
            resourceGuard = false;
        }
        boolean needGuard = resourceGuard || classGuard;
        // Class encryption seed: reuse the resource seed, or generate a new one.
        byte[] classSeed = null;
        java.util.Set<String> encryptedClassNames = null;
        try (ZipFile in = new ZipFile(inputJar.toFile());
             ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(tmpOut))) {

            boolean springBoot = graph.isSpringBootFatJar();
            String clsRoot = springBoot ? "BOOT-INF/classes/" : "";
            // protectNativeLibs 是否真的产出了原生库 blob（决定启动器接管与条目替换）。
            boolean natLibsActive = natLibs != null && !natLibs.entries.isEmpty();
            ResourceReferenceUpdater ru = new ResourceReferenceUpdater(classMap);
            ManifestUpdater mu = new ManifestUpdater(classMap);
            mu.setSpringBootFatJar(springBoot);
            // Java 24+ (JEP 472): opt the unnamed module into native access when
            // any injected runtime/library may call System.load.
            mu.setEnableNativeAccess(cfg.isEncryptStrings() || cfg.isEnableJnic()
                    || cfg.isEnableVmpNative() || natLibsActive);

            // P2-9: `java -cp out.jar <MainClass>` support.
            //  - entry renamed  → a plaintext stub at the ORIGINAL name forwards
            //                     to the launcher (guard) or to the mapped main.
            //  - entry NOT renamed but a guard is active → the real class occupies
            //    the name, so main() gets a bootstrap hook instead.
            final String entryDotted = dotted(springBoot ? graph.getManifestStartClass()
                                                         : graph.getManifestMainClass());
            final boolean needGuardLaunch = resourceGuard || classGuard || natLibsActive;
            final String entryMappedInternal = entryDotted == null ? null
                    : mapName(classMap, entryDotted.replace('.', '/'));
            final boolean entryRenamed = entryDotted != null
                    && !entryMappedInternal.equals(entryDotted.replace('.', '/'));
            final boolean cpStubNeeded = entryDotted != null && !springBoot && entryRenamed;

            // 1. Write classes (renamed paths). If class encryption is on,
            //    eligible classes are AES-GCM encrypted with a magic header.
            Map<String, byte[]> written = new LinkedHashMap<>();
            if (classGuard) {
                classSeed = resSeed != null ? resSeed : newSeed();
                encryptedClassNames = new java.util.TreeSet<>();
            }
            int rolledBack = 0;
            int verifyFails = 0;

            // --- Fix cross-package access after identifier renaming ---
            // Identifier renaming may scatter classes that were originally
            // in the same package into different packages.  Package-private
            // classes lose accessibility → IllegalAccessError at runtime.
            // Scan all instructions and widen to public where needed.
            fixCrossPackageClassAccess(graph, classMap);

            // --- Repair dangling member references after identifier renaming ---
            // Some references to members declared in an interface (accessed via
            // an implementing class) or inherited through a super-interface can
            // escape NameObfuscator's resolve pass and keep their ORIGINAL name
            // while the declaration was renamed -> NoSuchFieldError /
            // NoSuchMethodError at runtime. Resolve every field/method reference
            // against the FINAL renamed graph and rewrite any dangling one to the
            // actual declaring member's renamed name.
            repairDanglingMemberReferences(graph, mapping);

            // P2-9: entry not renamed but a guard is active → hook main() itself
            // (a stub cannot share the name). No-op for plaintext-only builds,
            // where `java -cp` already reaches the real main.
            if (entryDotted != null && !springBoot && !entryRenamed && needGuardLaunch) {
                injectCpPrologue(graph, entryDotted.replace('.', '/'));
            }

            // --- Native (JNIC) plain-class closure ---
            // JNIC owner classes are pre-loaded by the SYSTEM classloader BEFORE
            // the resource-guard loader exists, so every class transitively
            // reachable from a JNIC owner must be written PLAIN (never encrypted).
            // If any such dependency had the masked encrypted-class header, the system
            // loader reads raw bytes and dies with ClassFormatError.
            Set<String> nativePlainClosure = computeJnicPlainClosure(graph, cfg, reverseClassMap);

            // --- Parent-delegated library classes (single-loader guarantee) ---
            // Library-classified in-jar classes (org.objectweb.asm.*, kotlin.*, any
            // third-party prefix) must be loaded by the PARENT (app) loader, never
            // re-defined locally by the guard loader. Otherwise a bytecode engine
            // like ASM ends up with two copies (app-loader + guard-loader) and any
            // cross-loader class hand-off throws ClassCastException — exactly what
            // killed self-obfuscated KBox when its own ASM ran under the guard.
            // Library classes are never renamed/encrypted, so the graph key IS the
            // runtime internal name. Strongest at self-host time: single ASM copy.
            java.util.Set<String> parentDelegate = new java.util.LinkedHashSet<>();
            if (needGuard) {
                for (String k : graph.getClasses().keySet()) {
                    if (cfg.isLibraryClass(k)) parentDelegate.add(k);
                }
                // protectNativeLibs: 声明 native 方法的类必须由父（系统）加载器定义。
                // 原生库由 NativeLoader 在系统加载器命名空间下 System.load，而 JNI 符号
                // 只在「定义该类的加载器」命名空间内解析；守卫加载器对非 JDK 类是 parent-last
                // （自行 defineClass），若这些类被它定义，调用 native 方法必抛
                // UnsatisfiedLinkError（实测）。JNIC 用 jnic-classes.list 解决同一问题，
                // 业务原生库的声明类无法预知，故泛化为「所有含 native 方法的类」。
                if (natLibsActive) {
                    int natCls = 0;
                    for (Map.Entry<String, ClassNode> ce : graph.getClasses().entrySet()) {
                        if (!declaresNativeMethod(ce.getValue())) continue;
                        String renamed = mapName(classMap, ce.getKey());
                        if (parentDelegate.add(renamed)) natCls++;
                    }
                    if (natCls > 0) {
                        KBoxLog.info(TAG, "Parent-delegating " + natCls
                                + " class(es) declaring native methods (native lib JNI symbol resolution)");
                    }
                }
            }

            // Remove resource-guard runtime classes from the graph before
            // serialization.  They were loaded by VmpRuntimeProtector for
            // VMP injection into decryption logic, but the original compiler
            // frames may have missing StackMapTable entries (javac bug).
            // injectResourceGuardClasses will re-serialize fresh copies with
            // version 49 (inference verifier, no StackMapTable required).
            //
            // The skip set must be populated whenever the guard classes are
            // injected below — not only when resource/class guards are on:
            // protectNativeLibs alone also substitutes Main-Class with the
            // guard launcher, and in that case the graph copies (loaded by
            // VmpRuntimeProtector) would be written here AND re-written by
            // injectResourceGuardClasses -> ZipException duplicate entry.
            java.util.Set<String> guardSkip = new java.util.HashSet<>();
            if (needGuard || natLibsActive) {
                guardSkip.addAll(discoverGuardClasses());
            }

            // ---- 1. 逐类 → 字节：并行产出（纯 CPU：序列化 + 校验 + 加密） ----
            // 类与类完全独立，互不共享可变状态。两段式保证确定性：第一段只算结果
            // （不触碰 zip、不写日志），第二段按 graph 原顺序串行写出，因此条目
            // 顺序、完整性哈希与产物字节与串行版本一致，回滚语义也不变。
            java.util.List<Map.Entry<String, ClassNode>> classEntries =
                    new java.util.ArrayList<>(graph.getClasses().size());
            for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
                if (guardSkip.contains(e.getKey())) {
                    continue; // written by injectResourceGuardClasses later
                }
                // Classes that came from a nested BOOT-INF/lib jar are analysis-only:
                // their bytes are shipped verbatim inside that nested jar, so
                // re-emitting them here would duplicate every library class into
                // BOOT-INF/classes/ (a real 60 MB -> 121 MB bloat) and shadow the
                // nested jars on the application classpath.
                if (graph.getNestedJarClasses().contains(e.getKey())) {
                    continue;
                }
                classEntries.add(e);
            }
            final byte[] licMat = licenseMaterial(cfg);
            // classSeed 在签名/加密分支中可能被重新赋值，不是 effectively final，
            // 不能直接被匿名 Runnable 捕获；快照一份供并行段使用。
            final byte[] packSeed = classSeed;
            final PreparedClass[] prepared = new PreparedClass[classEntries.size()];
            // COMPUTE_FRAMES 是内存密集型（每类都要建帧图），并发过高只能把时间
            // 交给 GC。默认 min(8, 核数)；-Dkbox.pack.threads=N 优先级最高，
            // 其次配置 packThreads（0=自动）。
            int requestedThreads = Integer.getInteger("kbox.pack.threads", 0);
            if (requestedThreads <= 0) {
                requestedThreads = cfg == null ? 0 : cfg.getPackThreads();
            }
            if (requestedThreads <= 0) {
                requestedThreads = Math.min(8, Runtime.getRuntime().availableProcessors());
            }
            final int packThreads = Math.max(1, Math.min(
                    Runtime.getRuntime().availableProcessors(), requestedThreads));
            if (classEntries.size() > 1 && packThreads > 1) {
                java.util.concurrent.ExecutorService pool =
                        java.util.concurrent.Executors.newFixedThreadPool(packThreads);
                final java.util.concurrent.atomic.AtomicReference<Throwable> packErr =
                        new java.util.concurrent.atomic.AtomicReference<>();
                // 动态任务分发：先前按固定 chunk 均分，遇到大/热门类（深校验、
                // 回滚重映射）时会出现部分线程先空闲、尾部单线程拖长（实测
                // CtrlClient 末段约 40% 时间只剩 1 个线程在跑）。原子游标让每个
                // 线程取下一个未处理下标，写 prepared[i] 互不重叠，串行写出顺序不变。
                final java.util.concurrent.atomic.AtomicInteger cursor =
                        new java.util.concurrent.atomic.AtomicInteger(0);
                final int total = classEntries.size();
                for (int t = 0; t < packThreads; t++) {
                    pool.submit(new Runnable() {
                        @Override public void run() {
                            while (packErr.get() == null) {
                                int i = cursor.getAndIncrement();
                                if (i >= total) return;
                                Map.Entry<String, ClassNode> ce = classEntries.get(i);
                                try {
                                    prepared[i] = prepareClassEntry(ce.getKey(), ce.getValue(),
                                            graph, cfg, classMap, mapping, reverseClassMap,
                                            clsRoot, packSeed, licMat, classGuard, nativePlainClosure);
                                } catch (Throwable th) {
                                    packErr.compareAndSet(null, th);
                                    return;
                                }
                            }
                        }
                    });
                }
                pool.shutdown();
                try {
                    pool.awaitTermination(Long.MAX_VALUE, java.util.concurrent.TimeUnit.NANOSECONDS);
                } catch (InterruptedException ie) {
                    pool.shutdownNow();
                    Thread.currentThread().interrupt();
                    throw new IOException("Interrupted while preparing packaged classes", ie);
                }
                Throwable packFailure = packErr.get();
                if (packFailure != null) throw propagate(packFailure);
            } else {
                for (int i = 0; i < classEntries.size(); i++) {
                    Map.Entry<String, ClassNode> ce = classEntries.get(i);
                    prepared[i] = prepareClassEntry(ce.getKey(), ce.getValue(),
                            graph, cfg, classMap, mapping, reverseClassMap,
                            clsRoot, classSeed, licMat, classGuard, nativePlainClosure);
                }
            }

            // ---- 2. 串行写出（条目顺序 / 完整性哈希 / 回滚统计保持原样） ----
            for (int i = 0; i < prepared.length; i++) {
                PreparedClass p = prepared[i];
                if (p != null) for (String w : p.warnings) KBoxLog.warn(TAG, w);
                p = requirePreparedClass(p, classEntries.get(i).getKey());
                if (p.rolledBack) rolledBack++;
                if (p.verifyFails) verifyFails++;
                if (p.encrypted && encryptedClassNames != null) encryptedClassNames.add(p.newInternal);
                putEntry(out, p.entryName, p.bytes);
                written.put(p.newInternal, p.bytes);
            }
            KBoxLog.info(TAG, "Wrote " + written.size() + " classes"
                    + (encryptedClassNames != null ? " (" + encryptedClassNames.size() + " encrypted)" : "")
                    + (rolledBack > 0 ? " (" + rolledBack + " rolled back to original)" : "")
                    + (verifyFails > 0 ? " (" + verifyFails + " verify-failed, rolled back)" : ""));

            // P2-4: a build that silently rolls classes back looks successful but
            // ships unprotected bodies. Make it impossible to miss.
            if (rolledBack > 0 || verifyFails > 0) {
                KBoxLog.warn(TAG, "PROTECTION DEGRADED: " + rolledBack
                        + " class(es) rolled back and " + verifyFails
                        + " verify-failed — those classes keep their ORIGINAL bodies. "
                        + "Treat this build as unprotected for them.");
            }

            // P2-9: plaintext `-cp` entry stub at the ORIGINAL main class name.
            // The real entry was renamed (and may be encrypted), so the JVM could
            // not load it by the name a user types after `java -cp`.
            if (cpStubNeeded) {
                String target = needGuardLaunch
                        ? "com.kbox.runtime.ResourceGuardLauncher" : entryMappedInternal;
                putEntry(out, entryDotted.replace('.', '/') + ".class",
                        cpEntryStub(entryDotted, target, needGuardLaunch));
                KBoxLog.info(TAG, "Wrote -cp entry stub " + entryDotted + " -> " + target
                        + (needGuardLaunch ? ".bootstrapCp" : ".main")
                        + " (java -cp <jar> " + entryDotted + ")");
            }

            // 2. Copy resources. Framework text files (META-INF/services/*,
            //    spring.factories, AutoConfiguration.imports) go through
            //    ResourceReferenceUpdater for class-name rewriting. Everything
            //    else (binary resources, already-renamed/encrypted files) is
            //    written as raw bytes so we never corrupt a PNG/JKS blob.
            int resCount = 0;
            int skippedBuildOnly = 0;
            int skippedSignatures = 0;
            for (Map.Entry<String, byte[]> e : graph.getResources().entrySet()) {
                String path = e.getKey();
                byte[] bytes = e.getValue();
                if (path.equals("META-INF/MANIFEST.MF")) continue;
                // 构建期专用资源（原生解释器 C 源码 / objdump dump / Maven 元数据）绝不能
                // 随产物分发：它们不是运行所需，却把整套防护引擎的设计图交给逆向者。
                if (isBuildOnlyResource(path)) {
                    skippedBuildOnly++;
                    continue;
                }
                // Jar 内自带原生库已由 protectNativeLibs 打包成 META-INF/kbox/natlib/*.bin，
                // 明文条目不再写入产物 jar（避免明文 dll/so 外泄）。
                if (natLibs != null && natLibs.contains(path)) continue;
                // P2-11: a signed input cannot stay signed after rewriting class
                // bytes — drop the signature block instead of shipping a jar that
                // dies with "SHA-256 digest error".
                if (isSignatureFile(path)) { skippedSignatures++; continue; }
                if (isPlaintextStructural(path)) {
                    // 签名块 / multi-release / module-info：原字节透传，绝不改写。
                    putEntry(out, clsRoot + path, bytes);
                } else if (isFrameworkText(path)) {
                    String res = ru.rewrite(path, bytes);
                    int nul = res.indexOf('\u0000');
                    String newPath = nul >= 0 ? res.substring(0, nul) : path;
                    String newContent = nul >= 0 ? res.substring(nul + 1) : new String(bytes, StandardCharsets.UTF_8);
                    putEntry(out, clsRoot + newPath, newContent.getBytes(StandardCharsets.UTF_8));
                } else {
                    // Binary or already-processed resource: write raw bytes.
                    // Resource keys are LOGICAL paths (a Spring Boot fat jar strips
                    // the BOOT-INF/classes/ prefix when reading, see
                    // DependencyAnalyzer); re-add clsRoot so the entry lands where
                    // the runtime classloader actually looks for it.
                    putEntry(out, clsRoot + path, bytes);
                }
                resCount++;
            }
            KBoxLog.info(TAG, "Wrote " + resCount + " resources"
                    + (skippedSignatures > 0
                       ? " (dropped " + skippedSignatures + " JAR signature file(s): "
                         + "class bytes were rewritten, re-sign the output if needed)"
                       : "")
                    + (skippedBuildOnly > 0
                       ? " (" + skippedBuildOnly + " build-only resource(s) dropped:"
                         + " native C sources / objdump dumps / maven metadata)"
                       : ""));

            // 3. Manifest. When resource guard or class guard is on:
            //    - For standalone jars (Main-Class present): substitute with launcher.
            //    - For Forge mods (TweakClass present): prepend decrypt tweaker.
            String launcherClass = (resourceGuard || classGuard || natLibsActive)
                    ? "com.kbox.runtime.ResourceGuardLauncher" : null;
            // Only prepend TweakClass when class encryption is on AND the jar
            // has a TweakClass (i.e., it's a Forge/Fabric mod, not standalone jar).
            boolean hasTweakClass = graph.getManifest() != null
                    && new String(graph.getManifest(), StandardCharsets.UTF_8).contains("TweakClass:");
            String tweakerClass = (classGuard && hasTweakClass)
                    ? "com.kbox.runtime.KBoxClassDecryptTweaker" : null;
            // Spring Boot jars hook the launcher in through Start-Class (Main-Class
            // must stay the boot loader), so the class to remap is Start-Class.
            String entryClass = springBoot ? graph.getManifestStartClass()
                                           : graph.getManifestMainClass();
            if (entryClass == null) entryClass = graph.getManifestMainClass();
            byte[] manifest = mu.update(graph.getManifest(),
                    dotted(entryClass), launcherClass, tweakerClass);
            // Entry-point obfuscation: mask the real main class name in the
            // manifest so a static dump can't trivially spot the application's
            // main() class. Only applied when the launcher substitution occurred
            // (i.e. standalone jars with Main-Class), and only when enabled.
            if (launcherClass != null && manifest != null && cfg.isObfuscateEntryPoint()) {
                manifest = obfuscateEntryPoint(manifest);
            }
            if (manifest != null) putEntry(out, "META-INF/MANIFEST.MF", manifest);
            // Per-build key seed: embed the build-injected 32-byte seed so the run
            // JVM's HardwareKeyRing reads the SAME seed and re-derives the same
            // blob keys (build↔run agreement), while each build ships a unique seed.
            {
                byte[] bseed = com.kbox.runtime.HardwareKeyRing.currentBuildSeed();
                if (bseed != null && bseed.length == 32) {
                    putEntry(out, clsRoot + "META-INF/kbox/seed.bin", bseed);
                }
            }
            // Engine tamper seal: bind this output to the CURRENT engine license
            // session. If the engine license gate was stripped/bypassed, the
            // session key is random, so the seal fingerprints a unlicensed build.
            try {
                putEntry(out, "KBox-Engine-Seal", sealOutput(cfg, inputJar));
            } catch (Throwable ignoredSeal) { }

            // 4. Inject runtime classes needed by the protected bytecode.
            // A SINGLE shared set prevents duplicate entries when the same runtime
            // class is required by more than one feature (e.g. ChaCha20 by both
            // the VMP keystream and the JNIC native loader).
            java.util.Set<String> rtInjected = new java.util.HashSet<>();
            int rtCount = injectRuntimeClasses(out, clsRoot, cfg, graph, rtInjected);
            // 4a. Licensing: embed the (masked) publisher public key + verifier.
            if (cfg.isLicensed()) {
                rtCount += injectRuntimeClassesLicensing(out, clsRoot, cfg, graph, rtInjected);
            }
            if (needGuard) {
                rtCount += injectResourceGuardClasses(out, clsRoot, graph, rtInjected);
                if (resourceGuard) {
                    writeResourceGuardMetadata(out, clsRoot, resMapping, resSeed);
                }
                if (classGuard && encryptedClassNames != null) {
                    writeClassGuardMetadata(out, clsRoot, encryptedClassNames, classSeed);
                }
                // Library-classified in-jar classes (asm/kotlin/third-party) must be
                // loaded by the PARENT loader, never re-defined locally by the guard
                // loader, or ASM-style engines land with two copies -> ClassCastException.
                writeParentDelegateList(out, clsRoot, parentDelegate);
            } else if (launcherClass != null) {
                // protectNativeLibs-only（无资源/类加密）: Main-Class 仍交给
                // ResourceGuardLauncher（它在 seed 缺失时直接透传原 main）。启动器
                // main() 无条件调用 AntiDebug/IntegrityChecker，且其字节码引用
                // ResourceGuardClassLoader（类型校验期即解析），故需连同整套
                // ResourceGuard* 类一起注入。
                rtCount += injectResourceGuardClasses(out, clsRoot, graph, rtInjected);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/AntiDebug", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/IntegrityChecker", rtInjected, graph);
            }
            // 4b. JNIC: write the packed native blob + inject NativeLoader/ChaCha20.
            if (nativeBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/native.bin", nativeBlob);
                writeJnicClassList(out, clsRoot, cfg);
                rtCount += injectNativeLoaderClasses(out, clsRoot, graph, rtInjected);
                KBoxLog.info(TAG, "Wrote packed native blob ("
                        + nativeBlob.length + " bytes) -> META-INF/kbox/native.bin");
            }
            // 4c. Native crypto: write the packed HKDF/decrypt library + inject
            //     NativeCrypto (plus ChaCha20, which NativeCrypto.unpack needs).
            //     Purely additive; when the blob is absent the runtime uses the
            //     byte-identical Java HKDF path, so this block is optional.
            if (nativeCryptoBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/native-crypto.bin", nativeCryptoBlob);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/NativeCrypto", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec$Opened", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", rtInjected, graph);
                rtCount += injectOne(out, clsRoot, "com/kbox/runtime/KbnlKey", rtInjected, graph);
                KBoxLog.info(TAG, "Wrote packed native crypto blob ("
                        + nativeCryptoBlob.length + " bytes) -> META-INF/kbox/native-crypto.bin");
            }
            // 4d. VM原生化: write the packed native VMP interpreter (vmp.bin). The
            //     runtime seam VmpInterpreterNative loads it on demand; when the blob
            //     is absent (compile disabled/failed) the byte-identical Java
            //     interpreter runs instead, so this block is strictly additive.
            if (vmpBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/vmp.bin", vmpBlob);
                // The seam (VmpInterpreterNative.tryExecute) depends on
                // NativeLoader.loadVmp(), which must be present even when JNIC is
                // off/empty (otherwise NoClassDefFoundError silently kills the
                // native path and we fall back to Java). Inject the loader classes
                // alongside the blob.
                rtCount += injectNativeLoaderClasses(out, clsRoot, graph, rtInjected);
                KBoxLog.info(TAG, "Wrote packed VMP native blob ("
                        + vmpBlob.length + " bytes) -> META-INF/kbox/vmp.bin");
            }
            // 4e. protectNativeLibs: jar 内自带原生库（.dll/.so/.dylib）加壳产物。
            //     每个库一个 KBNL blob（META-INF/kbox/natlib/N.bin），清单
            //     natlibs.list 记录「逻辑路径|blob路径|扩展名」，运行时
            //     NativeLoader.loadNativeLibs() 按 OS 匹配扩展名解密落盘加载。
            //     明文原生库从不进入产物 jar。
            if (natLibsActive) {
                for (com.kbox.core.packaging.NativeLibPacker.Entry en : natLibs.entries) {
                    putEntry(out, clsRoot + en.blobPath, natLibs.blobs.get(en.blobPath));
                }
                StringBuilder lb = new StringBuilder();
                for (com.kbox.core.packaging.NativeLibPacker.Entry en : natLibs.entries) {
                    lb.append(en.logicalPath).append('|')
                      .append(en.blobPath).append('|')
                      .append(en.ext).append('\n');
                }
                putEntry(out, clsRoot + "META-INF/kbox/natlibs.list",
                        lb.toString().getBytes(StandardCharsets.UTF_8));
                // 二进制覆盖报告：每个原生库「格式 | 架构 | 处置」可审计，避免“静默降级”被误读为“已全量保护”。
                if (natLibs.report != null && !natLibs.report.isEmpty()) {
                    putEntry(out, clsRoot + "META-INF/kbox/native-coverage.txt",
                            natLibs.report.getBytes(StandardCharsets.UTF_8));
                    KBoxLog.info(TAG, "Wrote native coverage report -> META-INF/kbox/native-coverage.txt");
                }
                rtCount += injectNativeLoaderClasses(out, clsRoot, graph, rtInjected);
                KBoxLog.info(TAG, "Wrote " + natLibs.entries.size()
                        + " packed native lib blob(s) -> META-INF/kbox/natlib/*.bin (+ natlibs.list)");
            }
            if (epdManifest != null && epdManifest.length > 0) {
                putEntry(out, clsRoot + "META-INF/kbox/method_epd.bin", maskList(epdManifest));
                KBoxLog.info(TAG, "Wrote EPL binning manifest ("
                        + epdManifest.length + " bytes) -> META-INF/kbox/method_epd.bin");
            }
            // NOTE: writeIntegrityHash runs at the very END of this method, after
            // every class entry (including decoys / guard stubs / mock-fill) has
            // been written — see the comment at the call site.
            if (rtCount > 0) {
                KBoxLog.info(TAG, "Injected " + rtCount + " runtime classes");
            }
            // Every KBox-owned helper referenced by the classes we just wrote must
            // actually be in the output. Several passes synthesize per-build
            // helpers (string/constant holders, type-confusion carriers, ...) and
            // rewrite call sites to point at them; a dropped helper only shows up
            // as a bare NoClassDefFoundError at runtime, with no hint about which
            // pass lost it. Turn that into a build error instead.
            verifyKboxReferenceClosure(written, rtInjected, guardSkip);
            // Anti-unpack decoys: harmless entries that confuse extractor tools
            // (dir/file masquerade, bad-CRC bait, decoy native lib) without affecting
            // the running app. Only when resource obfuscation is active (max mode).
            if (cfg.isObfuscateResources()) {
                writeAntiUnpackDecoys(out, isMinecraftModJar(graph));
            }
            // S5 (kboxDedeobfShieldV1): second-tier mock fill decoys (gated).
            if (cfg.getBlobMockFill() > 0) {
                writeMockFill(out, cfg);
            }

            // 5. Spring Boot: copy nested lib jars verbatim from input.
            if (springBoot) {
                Enumeration<? extends ZipEntry> en = in.entries();
                while (en.hasMoreElements()) {
                    ZipEntry ze = en.nextElement();
                    if (ze.isDirectory() || !ze.getName().startsWith("BOOT-INF/lib/")) continue;
                    if (!ze.getName().endsWith(".jar")) continue;
                    // STORED (uncompressed), NOT deflated — see putStoredEntry.
                    putStoredEntry(out, ze.getName(), readAll(in.getInputStream(ze)));
                }
                Enumeration<? extends ZipEntry> en2 = in.entries();
                while (en2.hasMoreElements()) {
                    ZipEntry ze = en2.nextElement();
                    if (ze.isDirectory()) continue;
                    String n = ze.getName();
                    if (n.startsWith("org/springframework/boot/loader/") && n.endsWith(".class")) {
                        putEntry(out, n, readAll(in.getInputStream(ze)));
                    }
                }
                // Structural entries the boot loader resolves BEFORE any application
                // code runs. These must survive verbatim:
                //   * BOOT-INF/classpath.idx — Boot 3.2+ builds the launched
                //     classloader's URL set from this index. If it is missing or
                //     renamed, the classpath comes up EMPTY and every
                //     BOOT-INF/classes|lib lookup fails with ClassNotFoundException.
                //   * BOOT-INF/layers.idx — layered-jar metadata (same reasoning).
                Enumeration<? extends ZipEntry> en3 = in.entries();
                while (en3.hasMoreElements()) {
                    ZipEntry ze = en3.nextElement();
                    String n = ze.getName();
                    if (n.equals("BOOT-INF/classpath.idx") || n.equals("BOOT-INF/layers.idx")) {
                        putEntry(out, n, readAll(in.getInputStream(ze)));
                    }
                }
                // Directory entries, all of them. Two independent reasons:
                //   1. BOOT-INF/classes/ and BOOT-INF/lib/ ARE the boot loader's
                //      nested classpath roots — without those two directory entries
                //      no application class can be loaded at all.
                //   2. Spring's component scan resolves
                //      "classpath*:com/example/**/*.class" by asking the loader for
                //      the package directory ("com/example/") and walking it. With
                //      the package directories missing the scan yields NOTHING, so
                //      every @Component/@Service/@Repository silently disappears and
                //      the app dies later with NoSuchBeanDefinitionException — a
                //      failure that looks nothing like a packaging problem.
                // The analyzer skips directories generically, so re-emit them here.
                Enumeration<? extends ZipEntry> en4 = in.entries();
                while (en4.hasMoreElements()) {
                    ZipEntry ze = en4.nextElement();
                    if (ze.isDirectory()) {
                        putEntry(out, ze.getName(), new byte[0]);
                    }
                }
            }
            // 完整性摘要必须最后计算：它覆盖 putEntry 实际写入的全部 .class
            // （含反编译器诱饵、守卫桩、mock-fill、入口桩等在旧调用点之后生成的类）。
            // 否则运行期对整包重算必然不匹配，所有字符串会被 TamperShield 判为篡改。
            if (cfg.isIntegrityCheck()) {
                writeIntegrityHash(out, written, clsRoot);
            }
        }
        commitOutput(tmpOut, outputJar);

        // 6. Copy native lib next to the output jar — only when we did NOT pack
        //    it into META-INF/kbox/native.bin. When a packed blob is present, the
        //    raw .dll/.so never ships in or next to the jar.
        if (nativeBlob == null && nativeLib != null && Files.exists(nativeLib)) {
            Path target = outputJar.resolveSibling(nativeLib.getFileName());
            Files.copy(nativeLib, target, StandardCopyOption.REPLACE_EXISTING);
            KBoxLog.info(TAG, "Copied native lib to " + target);
        }
        KBoxLog.info(TAG, "Wrote protected jar: " + outputJar);
        if (cfg.isPlaintextAudit()) {
            java.util.Set<String> appEntries = new java.util.HashSet<>();
            for (String k : graph.getClasses().keySet()) {
                appEntries.add(mapName(classMap, k) + ".class");
            }
            PlaintextAudit.audit(inputJar, outputJar, dotted(graph.isSpringBootFatJar()
                    ? graph.getManifestStartClass() : graph.getManifestMainClass()), appEntries);
        }
    }

    /**
     * Assembles a <b>Brainfuck chaos</b> protected jar ({@code brainfuckLoader}).
     *
     * <p>Unlike {@link #write}, no class or resource file is written in the
     * clear. The whole (already obfuscated) jar content is DEFLATE'd, turned
     * into a Brainfuck program and RLE-compressed into
     * {@code META-INF/kbox/classes.bf.rle}; the name&rarr;(offset,len) index is
     * embedded as a signed header at the head of that raw blob and parsed only
     * inside the native decode heap (no separate index file, no offset reaches
     * Java). The jar itself contains only:</p>
     *
     * <ul>
     *   <li>the manifest ({@code Main-Class} = {@code BfSecureLoader},
     *       {@code Original-Main-Class} = renamed entry point),</li>
     *   <li>the single Brainfuck payload,</li>
     *   <li>the packed native decoder ({@code META-INF/kbox/native.bin}) and</li>
     *   <li>the plain KBox runtime classes (loader + NativeLoader + ChaCha20 +
     *       whatever the active features need).</li>
     * </ul>
     *
     * <p>No {@code CAFEBABE} magic, no readable class names, no resources exist
     * in the jar. {@link com.kbox.runtime.BfSecureLoader} reconstructs everything
     * in native memory at startup.</p>
     *
     * @param inputJar    original input jar (for the engine seal).
     * @param outputJar   destination jar.
     * @param nativeBlob  packed decoder blob from
     *                    {@link com.kbox.core.brainfuck.BfNativeBuilder}; must
     *                    be non-null (there is no fall-back path).
     * @param sym         the per-build Brainfuck symbol set — must be the SAME
     *                    instance passed to {@link BfNativeBuilder#build} so the
     *                    payload encoding and the native decoder agree.
     */
    public void writeBrainfuck(Path inputJar, Path outputJar, ClassGraph graph,
                               Mapping mapping, byte[] nativeBlob,
                               byte[] jnicBlob, ProtectionConfig cfg,
                               BfSymbolSet sym, byte[] vmpBlob,
                               byte[] nativeCryptoBlob,
                               byte[] epdManifest) throws IOException {
        activeCfg = cfg;
        diagDump = DIAG_DUMP || (cfg != null && cfg.isVerifyDump());
        Path parent = outputJar.getParent();
        if (parent != null) Files.createDirectories(parent);
        if (nativeBlob == null) {
            throw new IOException("KBox-BF: native decoder blob missing — "
                    + "could not build/compile kbox_bf_loader.c");
        }
        Path tmpOut = partPath(outputJar);
        Files.deleteIfExists(tmpOut);
        Map<String, String> classMap = mapping != null
                ? mapping.getClassMap() : java.util.Collections.emptyMap();
        Map<String, String> reverseClassMap = new java.util.HashMap<>(classMap.size() * 2 + 1);
        for (Map.Entry<String, String> en : classMap.entrySet()) {
            reverseClassMap.putIfAbsent(en.getValue(), en.getKey());
        }

        // BF-MC hybrid (opt-in): detect the loader and keep its critical surface
        // plaintext — loader metadata (protectedResources) + entry classes + the
        // mixin package (keepPrefixes) are written as readable jar entries; every
        // other class still hides inside the Brainfuck-RLE blob. Entry classes get
        // BfSecureLoader.attach() injected into <clinit> so the blob is decoded the
        // moment the loader first touches the mod.
        boolean hybrid = cfg.isBrainfuckMcHybrid();
        java.util.Set<String> plainClasses = new java.util.HashSet<>();    // renamed internal names kept plaintext
        java.util.Set<String> plainResources = new java.util.HashSet<>();  // resource paths kept plaintext
        if (hybrid) {
            try {
                com.kbox.core.minecraft.MinecraftModDetector mc =
                        new com.kbox.core.minecraft.MinecraftModDetector(graph, cfg);
                com.kbox.core.minecraft.MinecraftModDetector.Result r = mc.detect();
                if (r.isMod()) {
                    plainResources.addAll(r.protectedResources);
                    for (String dotted : r.entryClasses) {
                        plainClasses.add(dotted.replace('.', '/'));
                    }
                    for (String prefix : r.keepPrefixes) {
                        for (String internal : graph.getClasses().keySet()) {
                            if (internal.startsWith(prefix)) plainClasses.add(internal);
                        }
                    }
                    KBoxLog.info(TAG, "BF hybrid keeps plaintext: "
                            + plainClasses.size() + " classes, " + plainResources.size()
                            + " resource paths (" + r.loader + ")");
                    if (plainClasses.isEmpty() && graph.getManifestMainClass() != null) {
                        // No annotated entry class was found (synthetic / launcher-wrapper
                        // mods): without at least one plaintext anchor nothing would ever
                        // call attach() and the blob would stay undecoded. Keep the
                        // manifest main class (with its <clinit> hook) as that anchor.
                        String anchor = graph.getManifestMainClass().replace('.', '/');
                        if (graph.getClasses().containsKey(anchor)) {
                            plainClasses.add(anchor);
                            KBoxLog.info(TAG, "BF hybrid anchor: no annotated entry class — "
                                    + "keeping manifest main class " + anchor + " plaintext");
                        }
                    }
                } else {
                    KBoxLog.warn(TAG, "BF hybrid: no MC loader detected — all classes go into the blob");
                }
            } catch (Throwable t) {
                KBoxLog.warn(TAG, "BF hybrid detection failed: " + t.getMessage()
                        + " — all classes go into the blob");
            }
        }

        // Spring Boot fat jar support (P1-6): the boot loader (JarLauncher) must
        // stay loadable from the jar ROOT and BOOT-INF/lib/*.jar must stay raw, so
        // only BOOT-INF/classes + application resources go into the blob. The
        // bootstrap classes and the native blobs are written under
        // BOOT-INF/classes/ (LaunchedClassLoader's root), and Start-Class — not
        // Main-Class — is redirected to BfSecureLoader.
        boolean springBoot = graph.isSpringBootFatJar();
        String clsRoot = springBoot ? "BOOT-INF/classes/" : "";
        java.util.Set<String> plainStored = new java.util.HashSet<>();

        // 1. Same correctness repairs as the normal path.
        fixCrossPackageClassAccess(graph, classMap);
        repairDanglingMemberReferences(graph, mapping);

        // 2. Serialize every graph class into the blob map (renamed keys).
        //    Hybrid mode: loader-critical classes (entry classes + mixin package)
        //    are serialized as PLAINTEXT jar entries instead of the blob, with
        //    BfSecureLoader.attach() injected into <clinit>.
        Map<String, byte[]> classes = new LinkedHashMap<>();
        Map<String, byte[]> plainClassBytes = new LinkedHashMap<>();
        int rolledBack = 0;
        int verifyFails = 0;
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            String oldInternal = e.getKey();
            String newInternal = mapName(classMap, oldInternal);
            boolean deepVerify = cfg == null
                    || cfg.shouldProtectClass(oldInternal)
                    || oldInternal.startsWith("com/kbox/runtime/");
            if (springBoot && oldInternal.startsWith("org/springframework/boot/loader/")) {
                // The boot launcher itself: the JVM loads Main-Class from the jar
                // ROOT, so these classes can never live in the blob.
                byte[] pbytes = serialize(e.getValue(), graph, cfg, !deepVerify);
                if (pbytes != null) {
                    plainClassBytes.put(newInternal, pbytes);
                    continue;
                }
            }
            if (hybrid && plainClasses.contains(oldInternal)) {
                // Keep this class readable by the mod loader.
                injectBfAttach(e.getValue());
                byte[] pbytes = serialize(e.getValue(), graph, cfg);
                if (pbytes != null) {
                    plainClassBytes.put(newInternal, pbytes);
                    continue;
                }
                KBoxLog.warn(TAG, "BF hybrid skip (serialization failed) " + newInternal
                        + " — falling through to blob");
            }
            byte[] bytes = serialize(e.getValue(), graph, cfg, !deepVerify);
            if (bytes == null) {
                if (cfg.isRollbackToOriginalBytes()) {
                    byte[] orig = lookupOriginalBytes(oldInternal, reverseClassMap, graph);
                    if (orig != null) {
                        bytes = remapRollbackBytes(orig, mapping, graph, reverseClassMap);
                        rolledBack++;
                    } else {
                        throw new IOException("Cannot package BF class " + newInternal
                                + ": serialization failed and no safe rollback bytes are available");
                    }
                } else {
                    throw new IOException("Cannot package BF class " + newInternal
                            + ": serialization failed and rollback is disabled");
                }
            }
            String verifyErr = deepVerify ? verifyTransformedClass(bytes, newInternal) : null;
            if (verifyErr != null) {
                KBoxLog.warn(TAG, "BF verify-fail " + newInternal + ": " + verifyErr);
                if (diagDump) {
                    try { java.nio.file.Files.write(java.nio.file.Paths.get("_bf-vfdump-" + newInternal.replace('/', '_') + ".class"), bytes); } catch (Throwable t) {}
                }
                if (!diagDump) {
                    KBoxLog.warn(TAG, "  [DIAG] dump skipped for " + newInternal + " (" + bytes.length + " bytes)");
                }
                byte[] orig = lookupOriginalBytes(oldInternal, reverseClassMap, graph);
                if (orig != null) {
                    bytes = remapRollbackBytes(orig, mapping, graph, reverseClassMap);
                    verifyFails++;
                } else {
                    throw new IOException("Cannot package BF class " + newInternal
                            + ": verification failed and no safe rollback bytes are available: "
                            + verifyErr);
                }
            }
            classes.put(newInternal, bytes);
        }
        KBoxLog.info(TAG, "BF packed " + classes.size() + " classes"
                + (rolledBack > 0 ? " (" + rolledBack + " rolled back)" : "")
                + (verifyFails > 0 ? " (" + verifyFails + " verify-failed)" : ""));
        if (rolledBack > 0 || verifyFails > 0) {
            KBoxLog.warn(TAG, "PROTECTION DEGRADED (BF): " + rolledBack
                    + " class(es) rolled back and " + verifyFails
                    + " verify-failed — those classes keep their ORIGINAL bodies.");
        }

        // 3. Resources (BF disables resource obfuscation, so names are original).
        //    Framework text files (services/spring.factories) still get their
        //    class references rewritten to the renamed names. They are kept as
        //    PLAINTEXT jar entries (not in the blob): ServiceLoader/Spring
        //    resolve them via the URL-based ClassLoader APIs (getResources),
        //    which the BF loader cannot serve from the blob without injecting a
        //    URLStreamHandler class. Plaintext framework text leaks only
        //    (renamed) class names, on par with the manifest / native blobs.
        Map<String, byte[]> resources = new LinkedHashMap<>();
        Map<String, byte[]> plainFramework = new LinkedHashMap<>();
        ResourceReferenceUpdater ru = new ResourceReferenceUpdater(classMap);
        for (Map.Entry<String, byte[]> e : graph.getResources().entrySet()) {
            String path = e.getKey();
            byte[] bytes = e.getValue();
            if (path.equals("META-INF/MANIFEST.MF")) continue;
            // Hybrid mode: loader-critical metadata (fabric.mod.json, mods.toml,
            // mixins.json, pack.mcmeta, FMLAT/accesswidener, ...) stays plaintext
            // verbatim — the loader parses these raw, so a rewritten/obfuscated
            // copy would break discovery even when the entry classes are kept.
            if (hybrid && plainResources.contains(path)) {
                plainFramework.put(path, bytes);
                continue;
            }
            if (isSignatureFile(path)) {
                // P2-11: a rewritten jar cannot keep its signature block — the JVM
                // would abort at class load with "SHA-256 digest error".
                continue;
            }
            if (isPlaintextStructural(path)) {
                // P2-10：META-INF/versions/* / module-info / package-info
                // 必须原字节透传（BF 加载器无法为它们提供 URL，也不能改写）。
                plainFramework.put(path, bytes);
            } else if (isFrameworkText(path)) {
                String res = ru.rewrite(path, bytes);
                int nul = res.indexOf('\u0000');
                String newPath = nul >= 0 ? res.substring(0, nul) : path;
                String newContent = nul >= 0 ? res.substring(nul + 1)
                        : new String(bytes, StandardCharsets.UTF_8);
                plainFramework.put(newPath, newContent.getBytes(StandardCharsets.UTF_8));
            } else {
                resources.put(path, bytes);
            }
        }

        // 4. Engine runtime classes go INTO the blob (not plain jar entries), so
        //    the protection engine itself is not trivially decompilable. Only the
        //    bootstrap triad (BfSecureLoader + NativeLoader + ChaCha20) stays
        //    plaintext — it must run before the blob can be decoded at all.
        int rtBlob = collectRuntimeClassesForBlob(cfg, graph, classes, resources);
        if (rtBlob > 0) {
            KBoxLog.info(TAG, "BF moved " + rtBlob
                    + " engine runtime classes into the blob (no plaintext engine)");
        }

        // 5. Deflate -> Brainfuck -> RLE + index. The symbol set is per-build
        //    (randomized for each build and baked into the native decoder), so
        //    no two KBox-BF builds ship a byte-identical payload.
        BrainfuckPacker.Result packed = BrainfuckPacker.pack(classes, resources, sym);

        // 5. Assemble the tiny jar.
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(tmpOut))) {
            ManifestUpdater mu = new ManifestUpdater(classMap);
            mu.setSpringBootFatJar(springBoot);
            String entryDotted = dotted(springBoot ? graph.getManifestStartClass()
                                                   : graph.getManifestMainClass());
            // P3-15: the launcher class itself is renamed per build.
            final String bfLoaderDotted =
                    rtName(cfg, "com/kbox/runtime/BfSecureLoader").replace('/', '.');
            byte[] manifest = mu.update(graph.getManifest(), entryDotted, bfLoaderDotted);
            // P1-3 (BF path): mask Original-Main-Class exactly like the guard
            // path. BfSecureLoader decodes it with Entry-Guard-Seed.
            if (manifest != null && cfg.isObfuscateEntryPoint()) {
                manifest = obfuscateEntryPoint(manifest);
            }
            if (manifest != null) putEntry(out, "META-INF/MANIFEST.MF", manifest);
            // Per-build key seed (BF mode): embedded as a plain jar entry so the
            // run JVM's HardwareKeyRing reads the same seed and re-derives the
            // same blob keys without re-hiding it inside the BF payload.
            {
                byte[] bseed = com.kbox.runtime.HardwareKeyRing.currentBuildSeed();
                if (bseed != null && bseed.length == 32) {
                    putEntry(out, clsRoot + "META-INF/kbox/seed.bin", bseed);
                }
            }

            // Spring Boot: nested dependency jars are mapped as a contiguous byte
            // window by the boot loader and are not part of the graph's resource
            // map, so copy them raw (STORED) straight from the input archive.
            if (springBoot) {
                int nested = 0;
                try (java.util.zip.ZipFile in = new java.util.zip.ZipFile(inputJar.toFile())) {
                    java.util.Enumeration<? extends java.util.zip.ZipEntry> en = in.entries();
                    while (en.hasMoreElements()) {
                        java.util.zip.ZipEntry ze = en.nextElement();
                        if (ze.isDirectory() || !ze.getName().startsWith("BOOT-INF/lib/")) continue;
                        putStoredEntry(out, ze.getName(),
                                readAll(in.getInputStream(ze)));
                        nested++;
                    }
                }
                if (nested > 0) {
                    KBoxLog.info(TAG, "BF kept " + nested
                            + " Spring Boot nested jar(s) as raw BOOT-INF/lib entries");
                }
            }

            for (Map.Entry<String, byte[]> pf : plainFramework.entrySet()) {
                if (plainStored.contains(pf.getKey())) {
                    putStoredEntry(out, pf.getKey(), pf.getValue());
                } else {
                    putEntry(out, pf.getKey(), pf.getValue());
                }
            }
            if (!plainFramework.isEmpty()) {
                KBoxLog.info(TAG, "BF kept framework text as plain jar entries: "
                        + plainFramework.keySet());
            }
            // Hybrid mode: loader-critical classes written as plaintext .class
            // entries (with BfSecureLoader.attach() in <clinit>).
            if (!plainClassBytes.isEmpty()) {
                for (Map.Entry<String, byte[]> pc : plainClassBytes.entrySet()) {
                    putEntry(out, pc.getKey() + ".class", pc.getValue());
                }
                KBoxLog.info(TAG, "BF hybrid wrote " + plainClassBytes.size()
                        + " loader-critical classes as plain jar entries");
            }

            // P2-9: `java -cp <jar> <OriginalMainClass>` bootstrap stub. The real
            // entry lives in the blob (and may be renamed), so the JVM could not
            // load it by its original name; this plaintext class forwards to
            // BfSecureLoader.main, which decodes the blob and invokes the real
            // entry. Skipped in hybrid mode (the plaintext entry class already
            // attaches the blob from its <clinit>) and for Spring Boot.
            if (!springBoot && entryDotted != null) {
                String origInternal = entryDotted.replace('.', '/');
                if (!plainClassBytes.containsKey(origInternal)) {
                    putEntry(out, origInternal + ".class",
                            cpEntryStub(entryDotted, bfLoaderDotted, false));
                    KBoxLog.info(TAG, "BF wrote -cp entry stub " + entryDotted
                            + " -> " + bfLoaderDotted + ".main (java -cp <jar> "
                            + entryDotted + ")");
                }
            }

            putEntry(out, clsRoot + "META-INF/kbox/classes.bf.rle", packed.rleBytes);
            // NOTE: no separate index.dat is shipped. The name->(offset,len) index
            // is embedded as a signed header at the head of the classes.bf.rle raw
            // blob and parsed only inside the native decode heap; Java never sees
            // offsets, so nothing on disk/heap enumerates the payload for a dumper.
            putEntry(out, clsRoot + "META-INF/kbox/native.bin", nativeBlob);
            // JNIC co-existence: the JNIC native lib ships under its OWN path so the
            // BF decoder (native.bin) and the JNIC lib don't collide. BfSecureLoader
            // loads it via NativeLoader.loadJnic() and registers natives per class.
            if (jnicBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/jnic.bin", jnicBlob);
                KBoxLog.info(TAG, "BF packed JNIC native lib -> META-INF/kbox/jnic.bin ("
                        + jnicBlob.length + " bytes)");
            }
            // VM原生化: the native VMP interpreter ships under its own path so it
            // never collides with the BF decoder (native.bin) or the JNIC lib
            // (jnic.bin). VmpInterpreterNative (inside the blob) loads it on demand
            // via NativeLoader.loadVmp() and falls back to the Java interpreter if
            // the blob was not compiled for this build.
            if (vmpBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/vmp.bin", vmpBlob);
                KBoxLog.info(TAG, "BF packed VMP native lib -> META-INF/kbox/vmp.bin ("
                        + vmpBlob.length + " bytes)");
            }
            // Native crypto layer (string-decrypt sink + HKDF): the AES holder
            // decryptor references NativeCrypto.decryptString when the blob was
            // compiled, so both the blob and the class must ship in BF mode too —
            // otherwise every protected string resolves to a NoClassDefFoundError
            // and the decryptor's catch-all falls back to garbage (noise).
            if (nativeCryptoBlob != null) {
                putEntry(out, clsRoot + "META-INF/kbox/native-crypto.bin", nativeCryptoBlob);
                KBoxLog.info(TAG, "BF packed native crypto lib -> META-INF/kbox/native-crypto.bin ("
                        + nativeCryptoBlob.length + " bytes)");
            }
            if (epdManifest != null && epdManifest.length > 0) {
                putEntry(out, clsRoot + "META-INF/kbox/method_epd.bin", maskList(epdManifest));
                KBoxLog.info(TAG, "BF packed EPL manifest -> META-INF/kbox/method_epd.bin ("
                        + epdManifest.length + " bytes)");
            }
            try {
                putEntry(out, "KBox-Engine-Seal", sealOutput(cfg, inputJar));
            } catch (Throwable ignoredSeal) { }

            // Only the minimal bootstrap set ships as plain jar entries:
            // BfSecureLoader (the Main-Class the JVM loads first), NativeLoader
            // (unpacks the encrypted native decoder) and ChaCha20 (+ its nested
            // Keystream, which ChaCha20 references at runtime). Every other
            // engine class (VmpInterpreter, JnicIndy, IntegrityChecker, ...)
            // lives inside the Brainfuck blob. HardwareKeyRing is a required
             // EXCEPTION: KbnlKey's domain seeds use the per-build portable seed
             // (KEY 出域), so KbnlKey derives from HardwareKeyRing.fingerprint()
            // AT BOOT TIME while decoding native.bin — before the blob is
            // decodable. Injecting it as a boot entry lets the parent (system)
            // class loader resolve it first, so the bootstrap never reaches into
            // the blob for it (no circular dependency). It stays listed in the
            // blob collect too; parent-first delegation simply ignores the copy.
            java.util.Set<String> rtInjected = new java.util.HashSet<>();
            int rtCount = 0;
            // When white-box string encryption is on, the plaintext boot classes
            // are themselves hardened: their String literals are
            // encrypted (replaced with a per-string-salt decryptor call into a
            // synthetic holder) and each non-init method gains an opaque predicate,
            // so the constant pool no longer carries readable bootstrap strings.
            boolean obfBoot = cfg.isWhiteboxStrings();
            com.kbox.core.stringenc.BootstrapObfuscator bootObs =
                    obfBoot ? new com.kbox.core.stringenc.BootstrapObfuscator() : null;
            if (bootObs != null) {
                rtCount += injectBootClass(out, clsRoot, bootObs.holderInternal(),
                        bootObs.holderBytes(), rtInjected);
            }
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/BfSecureLoader", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/BfBlobInputStream", rtInjected, graph, bootObs);
            // P2-8: URL-based resource lookup (findResource / getResources /
            // ServiceLoader) needs a handler + connection pair. They are plain
            // bootstrap classes for the same reason as the loader itself.
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/BfResourceHandler", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/BfResourceConnection", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/NativeLoader", rtInjected, graph, bootObs);
            // NativeLoader.unpack() delegates to KbnlCodec (v2 AEAD + legacy v1),
            // which needs ChaCha20Poly1305 + ChaCha20 alongside KbnlKey.
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/KbnlCodec", rtInjected, graph, bootObs);
            // Nested runtime classes are separate class-file entries. Omitting
            // them from the BF boot set causes UnsatisfiedLinkError while
            // NativeLoader.unpack() decodes native.bin (real report:
            // ChaCha20Poly1305$PolyState ClassNotFoundException).
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/KbnlCodec$Opened", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", rtInjected, graph, bootObs);
            // NativeLoader.unpack() needs KbnlKey.derive() before the blob is
            // decodable, so KbnlKey must also ship as a plain boot class.
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/KbnlKey", rtInjected, graph, bootObs);
            // KbnlKey.derive() uses the per-build portable seed (KEY 出域) and resolves
            // HardwareKeyRing.fingerprint() at that same pre-blob moment, so
            // HardwareKeyRing must be boot-loadable too (see comment above).
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/HardwareKeyRing", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/ChaCha20", rtInjected, graph, bootObs);
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", rtInjected, graph, bootObs);
            // NativeCrypto is the optional native string-decrypt sink + HKDF seam;
            // when the native-crypto blob was compiled the AES holder calls it, so
            // it must be boot-loadable in BF mode too (it depends only on KbnlKey /
            // ChaCha20 / BfSecureLoader, all already boot classes above). When the
            // blob is absent the holder stays pure Java and never references it.
            rtCount += injectBoot(out, clsRoot, "com/kbox/runtime/NativeCrypto", rtInjected, graph, bootObs);
            if (rtCount > 0) {
                if (bootObs != null) {
                    KBoxLog.info(TAG, "BF boot obfuscation: " + bootObs.encrypted()
                            + " strings encrypted, " + bootObs.predicates() + " opaque predicates");
                }
                KBoxLog.info(TAG, "BF injected " + rtCount + " bootstrap classes");
            }
            // S5 (kboxDedeobfShieldV1): second-tier mock fill decoys in the BF jar.
            if (cfg.getBlobMockFill() > 0) {
                writeMockFill(out, cfg);
            }
        }
        commitOutput(tmpOut, outputJar);
        KBoxLog.info(TAG, "Wrote Brainfuck-protected jar: " + outputJar
                + " (rle=" + packed.rleBytes.length + ")");
        if (cfg.isPlaintextAudit()) {
            // In BF mode application classes live in the blob, so appEntries is
            // effectively just the plaintext surface (hybrid / spring-boot root).
            java.util.Set<String> appEntries = new java.util.HashSet<>(plainClassBytes.keySet());
            for (String k : graph.getClasses().keySet()) {
                appEntries.add(mapName(classMap, k) + ".class");
            }
            PlaintextAudit.audit(inputJar, outputJar, dotted(graph.isSpringBootFatJar()
                    ? graph.getManifestStartClass() : graph.getManifestMainClass()), appEntries);
        }
    }

    /** Sibling temp file used while building the output jar. */
    private static Path partPath(Path outputJar) {
        return outputJar.resolveSibling(outputJar.getFileName().toString() + ".part");
    }

    /** Publishes a fully written jar, atomically replacing any previous build. */
    private static void commitOutput(Path tmpOut, Path outputJar) throws IOException {
        try {
            Files.move(tmpOut, outputJar, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(tmpOut, outputJar, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    /**
     * Injects the runtime classes required by the JNIC packed-blob loader:
     * {@code NativeLoader} (reads + decrypts + decompresses + loads) and
     * {@code ChaCha20} (the keystream cipher). Classes already present in the
     * input jar (self-protection case) are skipped.
     */
    private int injectNativeLoaderClasses(ZipOutputStream out, String clsRoot,
                                          ClassGraph graph, java.util.Set<String> injected) throws IOException {
        int count = 0;
        count += injectOne(out, clsRoot, "com/kbox/runtime/NativeLoader", injected, graph);
        // NativeLoader.unpack() now delegates to KbnlCodec (v2 AEAD + legacy v1
        // compatibility), which needs ChaCha20Poly1305, KbnlKey and ChaCha20.
        count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec", injected, graph);
        count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", injected, graph);
        // NAT-15: nested runtime classes are SEPARATE class-file entries. Emitting
        // only the outer class leaves the JVM with NoClassDefFoundError on first
        // use inside the native-blob unpack path (proven: JNIC v4 protected jar
        // failed with UnsatisfiedLinkError caused by PolyState being absent).
        count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", injected, graph);
        count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec$Opened", injected, graph);
        // KbnlKey.derive(blobSalt); KbnlKey is a hard dep of the loader and must
        // ride beside it (the blob is not yet decodable at that point).
        count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlKey", injected, graph);
        // KbnlKey.derive() uses the per-build portable seed (KEY 出域) and resolves
        // HardwareKeyRing.fingerprint() while unpacking the KBNL container; the
        // JNIC blob is not yet decodable at that point, so HardwareKeyRing must
        // ride as a plain class beside the loader too.
        count += injectOne(out, clsRoot, "com/kbox/runtime/HardwareKeyRing", injected, graph);
        // JnicIndy resolves invokedynamic call sites inside native-ized method
        // bodies (bootstrap reproduction via MethodHandles), so it ships whenever
        // JNIC is enabled. ChaCha20 guards the loader keystream path.
        count += injectOne(out, clsRoot, "com/kbox/runtime/JnicIndy", injected, graph);
        count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20", injected, graph);
        count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", injected, graph);
        return count;
    }

    // ------------------------------------------------------------------
    // Entry-point obfuscation (task 5)
    // ------------------------------------------------------------------

    /**
     * Masks the {@code Original-Main-Class} manifest value so a static dump of the
     * jar cannot trivially reveal the application's {@code main()} class. The real
     * (renamed) class name is XOR-masked with a per-build random 16-byte seed; the
     * seed travels beside it in the {@code Entry-Guard-Seed} attribute at runtime
     * so the launcher can un-mask it. This is *obfuscation* (defeats casual name
     * recovery / automated manifest-parsing), not cryptography — the seed ships in
     * the jar, exactly like the class-encryption seed.
     */
    private byte[] obfuscateEntryPoint(byte[] manifest) {
        String s = new String(manifest, StandardCharsets.UTF_8);
        int i = s.indexOf("Original-Main-Class:");
        if (i < 0) return manifest;
        int end = s.indexOf('\n', i);
        int afterEnd = (end < 0) ? s.length() : end;
        while (afterEnd < s.length()
                && (s.charAt(afterEnd) == '\r' || s.charAt(afterEnd) == '\n')) afterEnd++;
        String val = s.substring(i + "Original-Main-Class:".length(), end < 0 ? s.length() : end).trim();
        if (val.isEmpty()) return manifest;

        byte[] seed = new byte[16];
        new java.security.SecureRandom().nextBytes(seed);
        String enc = entryNameCodec(val.getBytes(StandardCharsets.UTF_8), seed);
        String replacement = "Original-Main-Class: " + enc + "\r\n"
                + "Entry-Guard-Seed: " + java.util.Base64.getEncoder().encodeToString(seed) + "\r\n";
        s = s.substring(0, i) + replacement + s.substring(afterEnd);
        KBoxLog.info(TAG, "Obfuscated entry point (Original-Main-Class masked, seed in Entry-Guard-Seed)");
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * XOR-masks {@code in} with the deterministic keystream derived from a 16-byte
     * seed. Because it is a symmetric XOR the same routine recovers the plaintext
     * at runtime. The keystream is a FNV64-seeded xorshift64 chain — dependency
     * free (the runtime side has no ChaCha20 guarantee when neither class
     * encryption nor JNIC is enabled).
     */
    private static String entryNameCodec(byte[] in, byte[] seed) {
        byte[] out = new byte[in.length];
        long s = 0x6A09E667F3BCC909L;
        for (byte b : seed) s = ((s ^ (b & 0xFF)) * 0x100000001B3L);
        for (int i = 0; i < in.length; i++) {
            s ^= s >>> 12; s ^= s << 25; s ^= s >>> 27;
            s *= 0x2545F4914F6CDD1DL;
            out[i] = (byte) (in[i] ^ (byte) (s >>> 32));
        }
        return java.util.Base64.getEncoder().encodeToString(out);
    }

    /** True when a resource is text and may contain class-name references. */
    private static boolean isFrameworkText(String path) {
        return path.startsWith("META-INF/services/")
                || path.endsWith("spring.factories")
                || path.endsWith("AutoConfiguration.imports");
    }

    /**
     * 必须按<b>原字节</b>保留的结构性条目（P2-10）：签名块、multi-release 版本化目录。
     *
     * <p>签名文件（{@code .SF/.RSA/.DSA/.EC}）一旦被当作文本改写就会整包签名失效；
     * {@code META-INF/versions/N/*} 是 JVM 按路径直接读取的版本化条目，改名/重写会让
     * 多版本 jar 静默退化。二者都只是"原样透传"，不做任何名称重写。</p>
     */
    private static boolean isPlaintextStructural(String path) {
        String p = path.toLowerCase(java.util.Locale.ROOT);
        if (p.startsWith("meta-inf/versions/")) return true;
        if (p.startsWith("meta-inf/") && (p.endsWith(".sf") || p.endsWith(".rsa")
                || p.endsWith(".dsa") || p.endsWith(".ec"))) return true;
        return p.endsWith("module-info.class") || p.endsWith("package-info.class");
    }

    /**
     * P2-11: JAR signature block ({@code META-INF/*.SF|*.RSA|*.DSA|*.EC}).
     *
     * <p>Obfuscation REWRITES class bytes, so the recorded digests can never
     * match again. Keeping the signature block makes the JVM verify at class
     * load and abort with {@code SecurityException: SHA-256 digest error} — the
     * jar becomes unusable. Standard practice (ProGuard / Shadow / Spring Boot
     * repackage) is to DROP the signature block: the output ships unsigned and
     * can be re-signed by the customer. Digest attributes left in MANIFEST.MF
     * are inert without a {@code .SF}.</p>
     */
    private static boolean isSignatureFile(String path) {
        String p = path.toLowerCase(java.util.Locale.ROOT);
        return p.startsWith("meta-inf/") && (p.endsWith(".sf") || p.endsWith(".rsa")
                || p.endsWith(".dsa") || p.endsWith(".ec"));
    }

    /**
     * 构建期专用资源 —— 只在<b>构建机</b>上被 Protector 自己读取（编译原生解释器、打包 PE 壳），
     * 产物运行<b>完全不需要</b>。把它们按原文复制进产物，等于把整套防护引擎的图纸交给逆向者：
     * v3.0.1 强度测试报告里 P0-1（~432 KB 原生 C 源码）、P0-2（objdump 全量反汇编 dump）、
     * P2-3（{@code META-INF/maven/**} 泄漏模块划分与入口）都出自这里。
     *
     * <p>只匹配<b>明确的构建期产物</b>，不按扩展名一刀切（用户 jar 里合法的 {@code .c}/{@code .h}
     * 资源、以及 {@code shield/*.bin} 这类运行/打包所需二进制载荷都会保留）。</p>
     */
    private static boolean isBuildOnlyResource(String path) {
        if (path == null) return false;
        // 1) 产物根目录下的原生解释器 / 加载器源码与头文件
        if (BUILD_ONLY_SOURCES.contains(path)) return true;
        // 2) 其余根级 .c/.h（无目录分隔符）= 构建期生成物，而非用户资源
        if (path.indexOf('/') < 0 && (path.endsWith(".c") || path.endsWith(".h"))) return true;
        // 3) 调试用反汇编 dump（保留 engine_*.bin / blob_*.bin）
        if (path.endsWith("_dump.txt") || path.endsWith("dump.txt")) return true;
        if (path.startsWith("shield/") && path.endsWith(".txt")) return true;
        // 4) Maven 元数据：模块划分 + 入口
        if (path.startsWith("META-INF/maven/")) return true;
        // 5) 构建临时产物
        if (path.equals("compiled.class")) return true;
        return false;
    }

    /** 遮蔽清单类载荷（{@code jnic-classes.list} / {@code method_epd.bin}）：明文清单即"受保护索引表"。 */
    private static byte[] maskList(byte[] data) {
        return com.kbox.runtime.KboxListMask.mask(data,
                com.kbox.runtime.HardwareKeyRing.currentBuildSeed());
    }

    /** 已知的原生解释器源码 / 头文件（构建期编译进 native blob）。 */
    private static final java.util.Set<String> BUILD_ONLY_SOURCES = new java.util.HashSet<>(
            java.util.Arrays.asList(
                    "kbox_bf_loader.c",
                    "kbox_vmp_core.c",
                    "kbox_vmp_crypto.c",
                    "kbox_jnic_interp.c",
                    "kbox_jnic_interp_v3.c",
                    "kbox_jnic_core.h",
                    "kbox_reflect_loader.c"));

    /**
     * Injects every {@code ResourceGuard*} runtime class (launcher, loader, and
     * any inner/anonymous classes) by auto-discovering them from the classpath.
     * This avoids brittle hand-listing of {@code $Entry}, {@code $1}, etc.
     *
     * <p>Classes already present in the input jar (self-protection case) are
     * skipped to avoid duplicate-entry {@link java.util.zip.ZipException}s —
     * they were already written in the main class loop.
     */
    private int injectResourceGuardClasses(ZipOutputStream out, String clsRoot,
                                           ClassGraph graph,
                                           java.util.Set<String> rtInjected) throws IOException {
        java.util.Collection<String> internals = discoverGuardClasses();
        int count = 0;
        for (String internal : internals) {
            // The shared injected-set prevents duplicate zip entries when a guard
            // class was already written by injectRuntimeClasses (e.g. the VMP
            // runtime protector injects ResourceGuardClassLoader first).
            if (rtInjected != null && !rtInjected.add(internal)) continue;
            // Do NOT skip classes already in the graph. They were written
            // in Step 1 with raw compiler frames which may have missing
            // StackMapTable entries. reSerializeRuntimeClass strips frames
            // and downgrades to V1_5 so the JVM uses inference verification.
            byte[] raw = loadClasspathResource(internal + ".class");
            if (raw == null) {
                KBoxLog.warn(TAG, internal + ".class not found on classpath");
                continue;
            }
            // Re-serialize to ensure correct StackMapTable frames.
            byte[] bytes = reSerializeRuntimeClass(raw, internal);
            if (bytes == null) {
                bytes = raw; // fallback to raw bytes
            }
            putEntry(out, clsRoot + internal + ".class", bytes);
            count++;
        }
        return count;
    }

    /**
     * Lists internal names ({@code com/kbox/runtime/ResourceGuard...}) for every
     * ResourceGuard class on the classpath, by resolving the code source of the
     * launcher class and enumerating either the jar entries or the directory.
     */
    private java.util.Collection<String> discoverGuardClasses() {
        java.util.TreeSet<String> out = new java.util.TreeSet<>();
        try {
            java.net.URL url = Packager.class.getClassLoader()
                    .getResource("com/kbox/runtime/ResourceGuardLauncher.class");
            if (url == null) {
                url = ClassLoader.getSystemResource("com/kbox/runtime/ResourceGuardLauncher.class");
            }
            if (url == null) return out;
            if ("jar".equals(url.getProtocol())) {
                java.util.zip.ZipFile zf = new java.util.zip.ZipFile(
                        new java.io.File(((java.net.JarURLConnection) url.openConnection()).getJarFileURL().toURI()));
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    String n = en.nextElement().getName();
                    if (n.startsWith("com/kbox/runtime/ResourceGuard") && n.endsWith(".class")) {
                        out.add(n.substring(0, n.length() - ".class".length()));
                    }
                }
                zf.close();
            } else if ("file".equals(url.getProtocol())) {
                java.io.File dir = new java.io.File(url.toURI()).getParentFile();
                java.io.File[] files = dir.listFiles(
                        (d, name) -> name.startsWith("ResourceGuard") && name.endsWith(".class"));
                if (files != null) {
                    for (java.io.File f : files) {
                        String n = f.getName();
                        out.add("com/kbox/runtime/" + n.substring(0, n.length() - ".class".length()));
                    }
                }
            }
        } catch (Exception e) {
            KBoxLog.warn(TAG, "Guard class discovery failed: " + e.getMessage()
                    + " (falling back to known set)");
            out.add("com/kbox/runtime/ResourceGuardLauncher");
            out.add("com/kbox/runtime/ResourceGuardClassLoader");
            out.add("com/kbox/runtime/ResourceGuardClassLoader$Entry");
            out.add("com/kbox/runtime/ResourceGuardClassLoader$1");
        }
        return out;
    }

    /**
     * Writes the encrypted {@code resources.map} and the seed file into
     * {@code META-INF/kbox/} of the protected jar.
     */
    private void writeResourceGuardMetadata(ZipOutputStream out, String clsRoot,
                                            ResourceMapping mapping, byte[] seed) throws IOException {
        if (mapping == null || seed == null) return;
        byte[] mapBytes = mapping.serialize();
        byte[] encryptedMap;
        try {
            encryptedMap = encryptMap(mapBytes, seed);
        } catch (Exception e) {
            KBoxLog.warn(TAG, "Failed to encrypt resources.map: " + e.getMessage() + " (writing plaintext)");
            encryptedMap = mapBytes;
        }
        putEntry(out, clsRoot + "META-INF/kbox/resources.map", encryptedMap);
        putEntry(out, clsRoot + "META-INF/kbox/resource-guard.bin", seed);
        KBoxLog.info(TAG, "Wrote resource guard metadata (mapping=" + mapping.size() + " entries)");
    }

    /** Computes a SHA-256 over the exact bytes written for every non-runtime class
     *  and writes it as {@code META-INF/kbox/integrity.hash}.
     *
     *  <p><b>Signature parity.</b> Input must be byte-identical to what the runtime
     *  {@code IntegrityChecker} recomputes, otherwise even an honest jar looks
     *  tampered. Both sides therefore hash, in ascending name order, the tuple
     *  {@code (entryName, contentBytes)} where {@code entryName = clsRoot + internal + ".class"}
     *  — using {@code written} (the very bytes that were {@code putEntry} into the
     *  jar) rather than re-serializing, so encryption / rollback / non-determinism
     *  can never split the two signatures. KBox runtime classes are excluded on
     *  both sides; they are injected verbatim and may legitimately differ per build. */
    private void writeIntegrityHash(ZipOutputStream out, java.util.Map<String, byte[]> written,
                                    String clsRoot) throws IOException {
        try {
            // 使用本次打包「实际写入」的全部类条目：审计器/诱饵/入口桩/守卫类
            // 可能在旧调用点之后才生成，只哈希 written 会让运行期对整包重算时
            // 必然不匹配（表现为所有字符串解密成乱码）。
            java.util.LinkedHashMap<String, byte[]> entries =
                    new java.util.LinkedHashMap<>(WRITTEN_CLASSES.get());
            if (entries.isEmpty()) {
                for (java.util.Map.Entry<String, byte[]> e : written.entrySet()) {
                    if (e.getKey().startsWith("com/kbox/runtime/")) continue;
                    entries.put(clsRoot + e.getKey() + ".class", e.getValue());
                }
            }
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            // Ascending entry-name order, matching IntegrityChecker's TreeSet.
            java.util.TreeSet<String> sorted = new java.util.TreeSet<>(entries.keySet());
            int hashed = 0;
            for (String entryName : sorted) {
                md.update(entryName.getBytes(StandardCharsets.UTF_8));
                md.update(entries.get(entryName));
                hashed++;
            }
            byte[] hash = md.digest();
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            putEntry(out, clsRoot + "META-INF/kbox/integrity.hash",
                    sb.toString().getBytes(StandardCharsets.UTF_8));

            // 条目 85: Merkle root over the per-entry leaf hashes. The runtime
            // verifies both digests; the Merkle form additionally allows a
            // future incremental check (which entry changed) and is the basis
            // for the periodic re-verification introduced in 条目 91.
            java.util.List<byte[]> leaves = new java.util.ArrayList<>();
            for (String entryName : sorted) {
                java.security.MessageDigest leaf =
                        java.security.MessageDigest.getInstance("SHA-256");
                leaf.update(entryName.getBytes(StandardCharsets.UTF_8));
                leaf.update(entries.get(entryName));
                leaves.add(leaf.digest());
            }
            java.util.List<byte[]> cur = leaves;
            while (cur.size() > 1) {
                java.util.List<byte[]> next = new java.util.ArrayList<>();
                for (int i = 0; i < cur.size(); i += 2) {
                    java.security.MessageDigest m =
                            java.security.MessageDigest.getInstance("SHA-256");
                    m.update(cur.get(i));
                    m.update(i + 1 < cur.size() ? cur.get(i + 1) : cur.get(i));
                    next.add(m.digest());
                }
                cur = next;
            }
            byte[] root = cur.isEmpty() ? new byte[32] : cur.get(0);
            StringBuilder mb = new StringBuilder();
            for (byte b : root) {
                mb.append(Character.forDigit((b >> 4) & 0xF, 16));
                mb.append(Character.forDigit(b & 0xF, 16));
            }
            putEntry(out, clsRoot + "META-INF/kbox/integrity.merkle",
                    mb.toString().getBytes(StandardCharsets.UTF_8));
            // 条目 90: signature linkage. When a certificate is configured, the
            // artifact must be signed with it after packaging; the runtime
            // compares the jar signers' DER SHA-256 against this fingerprint.
            String bind = activeCfg == null ? "" : activeCfg.getSignatureBindPath();
            if (bind != null && !bind.isEmpty()) {
                try {
                    byte[] certBytes = java.nio.file.Files.readAllBytes(
                            java.nio.file.Paths.get(bind));
                    java.security.cert.CertificateFactory cf =
                            java.security.cert.CertificateFactory.getInstance("X.509");
                    java.security.cert.Certificate cert = cf.generateCertificate(
                            new java.io.ByteArrayInputStream(certBytes));
                    java.security.MessageDigest md2 =
                            java.security.MessageDigest.getInstance("SHA-256");
                    byte[] fp = md2.digest(cert.getEncoded());
                    StringBuilder h = new StringBuilder();
                    for (byte b : fp) {
                        h.append(Character.forDigit((b >> 4) & 0xF, 16));
                        h.append(Character.forDigit(b & 0xF, 16));
                    }
                    putEntry(out, clsRoot + "META-INF/kbox/sig.bind",
                            h.toString().getBytes(StandardCharsets.UTF_8));
                    KBoxLog.info(TAG, "Wrote signature binding (cert SHA-256 " + h + ")");
                } catch (Exception e) {
                    KBoxLog.warn(TAG, "Signature binding failed for " + bind + ": "
                            + e.getMessage());
                }
            }
            KBoxLog.info(TAG, "Wrote integrity hash + Merkle root (" + hashed + " classes, "
                    + leaves.size() + " leaves)");
            WRITTEN_CLASSES.get().clear();
        } catch (Exception e) {
            KBoxLog.warn(TAG, "Integrity hash computation failed: " + e.getMessage());
        }
    }

    /**
     * Asserts that every KBox-owned class referenced by the written classes is
     * actually present in the output.
     *
     * <p>Per-build synthetic helpers (string/constant holders, type-confusion
     * carriers, honeypot holders) are created inside a pass and referenced from
     * rewritten call sites. If one is dropped, the artifact still builds fine and
     * only fails at runtime with a bare {@code NoClassDefFoundError} naming the
     * helper — which says nothing about which pass lost it. Failing here keeps a
     * broken jar from ever being shipped.
     *
     * @param written      internal name -> written bytes for every class from the
     *                     input jar (already in renamed space).
     * @param injected     internal names of the runtime classes we injected.
     * @param guardClasses internal names written by the resource/class guard.
     */
    private void verifyKboxReferenceClosure(Map<String, byte[]> written,
                                            java.util.Set<String> injected,
                                            java.util.Set<String> guardClasses) {
        java.util.Set<String> present = new java.util.HashSet<>(written.keySet());
        if (injected != null) present.addAll(injected);
        if (guardClasses != null) present.addAll(guardClasses);

        java.util.TreeMap<String, String> missing = new java.util.TreeMap<>();
        for (Map.Entry<String, byte[]> e : written.entrySet()) {
            java.util.Set<String> refs = new java.util.HashSet<>();
            collectTypeRefs(e.getValue(), refs);
            for (String r : refs) {
                if (!isKboxOwned(r) || present.contains(r)) continue;
                missing.putIfAbsent(r, e.getKey());
            }
        }
        if (missing.isEmpty()) return;

        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> m : missing.entrySet()) {
            sb.append("\n  ").append(m.getKey())
              .append("   (referenced by ").append(m.getValue()).append(')');
        }
        throw new com.kbox.core.KBoxException("Protected jar would reference "
                + missing.size() + " missing KBox runtime class(es); refusing to "
                + "write a broken artifact:" + sb);
    }

    /** True for the internal names of KBox-synthesized runtime helpers. */
    private static boolean isKboxOwned(String internal) {
        return internal.startsWith("com/kbox/runtime/")
                || internal.startsWith("com/kbox/shield/")
                || internal.startsWith("com/kbox/honey/")
                || internal.startsWith("com/kbox/mock/");
    }

    /**
     * Lightweight scan for every type internal-name a class file refers to
     * (superclass, interfaces, descriptors, owners of field/method/type
     * instructions, invokedynamic bootstrap targets). Deliberately reads the
     * class with {@link org.objectweb.asm.ClassReader} instead of the tree API so
     * it also works on classes whose tree parse is heavy, and so a class we
     * cannot parse never aborts the audit.
     */
    private static void collectTypeRefs(byte[] bytes, java.util.Set<String> refs) {
        try {
            new org.objectweb.asm.ClassReader(bytes).accept(
                    new org.objectweb.asm.ClassVisitor(org.objectweb.asm.Opcodes.ASM9) {
                        @Override
                        public void visit(int version, int access, String name, String sig,
                                          String superName, String[] ifaces) {
                            if (superName != null) refs.add(superName);
                            if (ifaces != null) java.util.Collections.addAll(refs, ifaces);
                        }

                        @Override
                        public org.objectweb.asm.FieldVisitor visitField(
                                int access, String name, String desc, String sig, Object value) {
                            collectDescRefs(desc, refs);
                            return null;
                        }

                        @Override
                        public org.objectweb.asm.MethodVisitor visitMethod(
                                int access, String name, String desc, String sig, String[] ex) {
                            collectDescRefs(desc, refs);
                            if (ex != null) java.util.Collections.addAll(refs, ex);
                            return new org.objectweb.asm.MethodVisitor(org.objectweb.asm.Opcodes.ASM9) {
                                @Override
                                public void visitTypeInsn(int opcode, String type) {
                                    if (type != null) refs.add(type);
                                }

                                @Override
                                public void visitMethodInsn(int opcode, String owner, String name,
                                                            String desc, boolean itf) {
                                    if (owner != null) refs.add(owner);
                                    collectDescRefs(desc, refs);
                                }

                                @Override
                                public void visitFieldInsn(int opcode, String owner,
                                                           String name, String desc) {
                                    if (owner != null) refs.add(owner);
                                    collectDescRefs(desc, refs);
                                }

                                @Override
                                public void visitLdcInsn(Object value) {
                                    if (value instanceof org.objectweb.asm.Type) {
                                        collectDescRefs(((org.objectweb.asm.Type) value).getDescriptor(), refs);
                                    }
                                }

                                @Override
                                public void visitInvokeDynamicInsn(String name, String desc,
                                                                   org.objectweb.asm.Handle bsm, Object... args) {
                                    collectDescRefs(desc, refs);
                                    if (bsm != null) {
                                        refs.add(bsm.getOwner());
                                        collectDescRefs(bsm.getDesc(), refs);
                                    }
                                    for (Object a : args) {
                                        if (a instanceof org.objectweb.asm.Type) {
                                            collectDescRefs(((org.objectweb.asm.Type) a).getDescriptor(), refs);
                                        } else if (a instanceof org.objectweb.asm.Handle) {
                                            refs.add(((org.objectweb.asm.Handle) a).getOwner());
                                        }
                                    }
                                }

                                @Override
                                public void visitMultiANewArrayInsn(String desc, int dims) {
                                    collectDescRefs(desc, refs);
                                }
                            };
                        }
                    }, org.objectweb.asm.ClassReader.SKIP_FRAMES | org.objectweb.asm.ClassReader.SKIP_DEBUG);
        } catch (Throwable ignored) {
            // Unparseable class: the writer already rolled it back to its original
            // bytes, and there is nothing to audit here.
        }
    }

    // ===== Anti-Dump: class body encryption =====

    /**
     * True when the class carries an annotation from a package whose runtime
     * provider may read class files as resources rather than loading them
     * (Spring component scanning, JPA/EE metadata readers, Jackson).
     */
    private static boolean hasFrameworkAnnotation(ClassNode cn) {
        if (cn == null) return false;
        return hasFrameworkAnnotation(cn.visibleAnnotations)
                || hasFrameworkAnnotation(cn.invisibleAnnotations);
    }

    private static boolean hasFrameworkAnnotation(java.util.List<?> annotations) {
        if (annotations == null) return false;
        for (Object o : annotations) {
            if (!(o instanceof org.objectweb.asm.tree.AnnotationNode)) continue;
            String d = ((org.objectweb.asm.tree.AnnotationNode) o).desc;
            if (d == null) continue;
            if (d.startsWith("Lorg/springframework/")
                    || d.startsWith("Ljakarta/")
                    || d.startsWith("Ljavax/")
                    || d.startsWith("Lcom/fasterxml/jackson/")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Compute the transitive dependency closure of every JNIC owner class.
     * These classes must remain plain (unencrypted) because the JVM pre-loads
     * JNIC owners through the system classloader, which cannot decrypt KBCE.
     *
     * <p>Runs at packaging time, AFTER renaming. The ClassGraph reference map
     * is keyed by pre-rename internal names, so we re-extract references from
     * the (already renamed) ClassNodes to guarantee name-space consistency.
     */
    private static Set<String> computeJnicPlainClosure(ClassGraph graph, ProtectionConfig cfg,
                                                        Map<String, String> reverseClassMap) {
        if (graph == null || cfg.getNativeMethods().isEmpty()) return null;
        // By packaging time the graph keys ARE the RENAMED internal names (the
        // pipeline replaces classes with remapped ClassNodes, and remapNativeMethodKeys
        // rewrote cfg.getNativeMethods() into renamed space too). So compute the whole
        // closure in RENAMED space: collectClassRefs on a renamed ClassNode yields renamed
        // refs, which match graph keys and the oldInternal passed to shouldEncryptClass.
        Map<String, Set<String>> adj = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            java.util.Set<String> refs = new java.util.LinkedHashSet<>();
            collectClassRefs(e.getValue(), refs);
            adj.put(e.getKey(), refs);
        }
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
        int queueSeeds = 0;
        int foundAdjCells = 0;
        for (String key : cfg.getNativeMethods()) {
            int hashIdx = key.indexOf('#');
            if (hashIdx <= 0) continue;
            String seed = key.substring(0, hashIdx).replace('.', '/'); // renamed owner
            queue.add(seed);
            queueSeeds++;
            if (adj.containsKey(seed)) foundAdjCells++;
        }
        java.util.Set<String> closure = new java.util.LinkedHashSet<>();
        while (!queue.isEmpty()) {
            String c = queue.poll();
            if (!closure.add(c)) continue;
            Set<String> next = adj.get(c);
            if (next != null) queue.addAll(next);
        }
        KBoxLog.info(TAG, "JNIC plain-closure: " + closure.size() + " classes"
                + (queueSeeds > 0 ? " (seeded from " + queueSeeds + " owners," : " (")
                + " foundAdjCells=" + foundAdjCells
                + ", hasW=" + closure.contains("com/kbox/core/w") + ")");
        return closure;
    }

    /** Collects every class referenced by a (renamed) ClassNode, in final name space. */
    private static void collectClassRefs(ClassNode cn, Set<String> refs) {
        if (cn.superName != null && cn.superName.indexOf('/') >= 0) refs.add(cn.superName);
        for (Object o : cn.interfaces) {
            String s = String.valueOf(o);
            if (s.indexOf('/') >= 0) refs.add(s);
        }
        for (Object fo : cn.fields) {
            org.objectweb.asm.tree.FieldNode f = (org.objectweb.asm.tree.FieldNode) fo;
            collectDescRefs(f.desc, refs);
        }
        for (Object mo : cn.methods) {
            MethodNode m = (MethodNode) mo;
            collectDescRefs(m.desc, refs);
            for (AbstractInsnNode insn : m.instructions) {
                if (insn instanceof org.objectweb.asm.tree.TypeInsnNode) {
                    String s = ((org.objectweb.asm.tree.TypeInsnNode) insn).desc;
                    if (s != null && s.indexOf('/') >= 0) refs.add(s);
                } else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode) {
                    org.objectweb.asm.tree.FieldInsnNode f = (org.objectweb.asm.tree.FieldInsnNode) insn;
                    if (f.owner.indexOf('/') >= 0) refs.add(f.owner);
                    collectDescRefs(f.desc, refs);
                } else if (insn instanceof org.objectweb.asm.tree.MethodInsnNode) {
                    org.objectweb.asm.tree.MethodInsnNode mi = (org.objectweb.asm.tree.MethodInsnNode) insn;
                    if (mi.owner.indexOf('/') >= 0) refs.add(mi.owner);
                    collectDescRefs(mi.desc, refs);
                } else if (insn instanceof org.objectweb.asm.tree.InvokeDynamicInsnNode) {
                    org.objectweb.asm.tree.InvokeDynamicInsnNode id = (org.objectweb.asm.tree.InvokeDynamicInsnNode) insn;
                    if (id.bsm != null && id.bsm.getOwner().indexOf('/') >= 0) refs.add(id.bsm.getOwner());
                    collectDescRefs(id.desc, refs);
                    for (Object bs : id.bsmArgs) {
                        if (bs instanceof org.objectweb.asm.Handle) {
                            String h = ((org.objectweb.asm.Handle) bs).getOwner();
                            if (h.indexOf('/') >= 0) refs.add(h);
                        }
                    }
                } else if (insn instanceof org.objectweb.asm.tree.LdcInsnNode) {
                    Object cst = ((org.objectweb.asm.tree.LdcInsnNode) insn).cst;
                    if (cst instanceof org.objectweb.asm.Type) {
                        String t = ((org.objectweb.asm.Type) cst).getInternalName();
                        if (t != null && t.indexOf('/') >= 0) refs.add(t);
                    } else if (cst instanceof org.objectweb.asm.Handle) {
                        String h = ((org.objectweb.asm.Handle) cst).getOwner();
                        if (h.indexOf('/') >= 0) refs.add(h);
                    }
                }
            }
        }
    }

    /** Adds every class name referenced inside an internal/method descriptor to {@code refs}. */
    private static void collectDescRefs(String desc, Set<String> refs) {
        if (desc == null) return;
        int i = 0;
        while ((i = desc.indexOf('L', i)) >= 0) {
            int end = desc.indexOf(';', i);
            if (end < 0) break;
            String name = desc.substring(i + 1, end);
            if (name.indexOf('/') >= 0) refs.add(name);
            i = end + 1;
        }
    }

    /** True when the class (by new internal name) is eligible for encryption. */
    private static boolean shouldEncryptClass(String newInternal, String oldInternal,
                                              ProtectionConfig cfg, Set<String> nativePlainClosure) {
        return shouldEncryptClass(null, null, newInternal, oldInternal, cfg, nativePlainClosure);
    }

    private static boolean shouldEncryptClass(ClassNode cn, ClassGraph graph,
                                              String newInternal, String oldInternal,
                                              ProtectionConfig cfg, Set<String> nativePlainClosure) {
        // Never encrypt KBox runtime classes — they must load before the guard.
        if (newInternal.startsWith("com/kbox/runtime/")) return false;
        // Never encrypt a class that a runtime framework PARSEs as a resource.
        //
        // Spring's component scan does not call loadClass: it reads every candidate
        // .class through the classloader and feeds the bytes to its own ASM
        // ClassReader, and for "classpath*:" scans PathMatchingResourcePatternResolver
        // reaches the raw jar entry directly, bypassing the guard loader entirely.
        // Ciphertext (the masked-KBCE header) therefore reaches Spring's ClassReader,
        // which aborts the scan with "Incompatible class format ... during classpath
        // scanning" — the app then loses every @Component/@Service/@Repository bean.
        // Classes carrying framework annotations, and Spring Data repository
        // interfaces (whose query methods are parsed by name), are exactly the ones
        // that must stay parseable on disk.
        if (hasFrameworkAnnotation(cn)) return false;
        if (com.kbox.core.name.RetentionDecision.isSpringDataRepository(graph, newInternal)) return false;
        // Never encrypt any class in the transitive dependency closure of a
        // JNIC owner — those classes are resolved through the system loader
        // which cannot decrypt KBCE-encrypted bytes (ClassFormatError).
        if (nativePlainClosure != null && nativePlainClosure.contains(oldInternal)) return false;
        // Never encrypt the entry point main class — the launcher loads it via
        // Class.forName through the guard, but the guard itself is a runtime
        // class and is excluded above.
        for (String ep : cfg.getEntryPoints()) {
            if (newInternal.equals(ep.replace('.', '/'))) return false;
        }
        // Never encrypt Mixin-kept classes — MixinTweaker needs raw bytecode
        // to apply @Inject/@Redirect transformations before decryption.
        if (cfg.isKept(newInternal)) return false;
        // Never encrypt library classes — they're loaded by the framework ClassLoader.
        if (cfg.isLibraryClass(newInternal)) return false;
        // Never encrypt JNIC / VMP owner classes — their native code
        // triggers System.load() which resolves through the JVM-internal
        // ClassLoader chain, bypassing the guard's encrypted-class decrypt.
        String dotted = newInternal.replace('/', '.');
        for (String key : cfg.getNativeMethods()) {
            if (key.startsWith(dotted + "#")) return false;
        }
        for (String key : cfg.getVmpMethods()) {
            if (key.startsWith(dotted + "#")) return false;
        }
        // If prefixes are specified, only encrypt matching classes.
        if (!cfg.getEncryptClassPrefixes().isEmpty()) {
            for (String p : cfg.getEncryptClassPrefixes()) {
                if (dotted.startsWith(p) || newInternal.startsWith(p)) return true;
            }
            return false;
        }
        // No prefix filter: encrypt everything (runtime + entry + kept already excluded).
        return true;
    }

    /** Encrypts a class file's raw bytes with AES-GCM. Layout: [4-byte masked magic][12-byte IV][ciphertext+tag].
     *  The magic bytes are XOR-masked (NOT ASCII "KBCE") so the encrypted-class
     *  header can't be fingerprint-grepped in the jar (坑④). Readers use the same
     *  masked bytes. */
    private static byte[] encryptClassBody(byte[] classBytes, byte[] seed, byte[] licMaterial) throws Exception {
        byte[] iv = new byte[12];
        new java.security.SecureRandom().nextBytes(iv);
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        md.update("KBox-ClassGuard-v1:".getBytes(StandardCharsets.UTF_8));
        md.update(seed);
        md.update(com.kbox.runtime.HardwareKeyRing.fingerprint()); // Per-build product fingerprint
        if (licMaterial != null) md.update(licMaterial); // license gate (S)
        byte[] key = md.digest();
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        c.init(javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, 0, 32, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(classBytes);
        ByteBuffer out = ByteBuffer.allocate(4 + 12 + ct.length);
        // Masked magic (NOT ASCII "KBCE"): 'K'^0x29, 'B'^0x7B, 'C'^0xA1, 'E'^0xC3
        out.put((byte) 0x62);
        out.put((byte) 0x39);
        out.put((byte) 0xE2);
        out.put((byte) 0x86);
        out.put(iv);
        out.put(ct);
        return out.array();
    }

    /** License gate material: SHA-256(appSecret) when the build is licensed, else null. */
    private static byte[] licenseMaterial(com.kbox.core.config.ProtectionConfig cfg) {
        if (!cfg.isLicensed() || cfg.getLicAppSecret() == null) return null;
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            md.update(parseHexLicense(cfg.getLicAppSecret()));
            return md.digest();
        } catch (Throwable t) {
            return null;
        }
    }

    /** Writes {@code META-INF/kbox/class-seed.bin} (32-byte seed) and {@code META-INF/kbox/encrypted-classes.list}. */
    private void writeClassGuardMetadata(ZipOutputStream out, String clsRoot,
                                         java.util.Set<String> encryptedNames,
                                         byte[] classSeed) throws IOException {
        putEntry(out, clsRoot + "META-INF/kbox/class-seed.bin", classSeed);
        StringBuilder sb = new StringBuilder();
        for (String n : encryptedNames) {
            sb.append(n).append('\n');
        }
        // P1-1 (report 2026-10-17): the list names every class whose body is
        // AES-encrypted — shipping it in plaintext hands the analyst the exact
        // set to attack and even re-exposes the masked entry-point name. Mask it
        // with the same build-seed keystream as method_epd.bin (the runtime
        // already unmask-parses this format).
        putEntry(out, clsRoot + "META-INF/kbox/encrypted-classes.list",
                maskList(sb.toString().getBytes(StandardCharsets.UTF_8)));
        KBoxLog.info(TAG, "Wrote class guard metadata (" + encryptedNames.size() + " encrypted classes)");
    }

    /**
     * Writes {@code META-INF/kbox/jnic-classes.list} — one JNIC owner class
     * (internal name) per line. Runtime uses this list to detect native
     * classes without parsing anti-decompiler-mangled bytecode.
     */
    private void writeJnicClassList(ZipOutputStream out, String clsRoot,
                                    ProtectionConfig cfg) throws IOException {
        java.util.Set<String> classNames = new java.util.LinkedHashSet<>();
        for (String key : cfg.getNativeMethods()) {
            int hashIdx = key.indexOf('#');
            if (hashIdx > 0) {
                classNames.add(key.substring(0, hashIdx).replace('.', '/'));
            }
        }
        if (classNames.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (String n : classNames) {
            sb.append(n).append('\n');
        }
        // 遮蔽后落盘：明文清单会直接告诉逆向者"哪些类被 JNIC 保护"（强度报告 P0-3）。
        putEntry(out, clsRoot + "META-INF/kbox/jnic-classes.list",
                maskList(sb.toString().getBytes(StandardCharsets.UTF_8)));
        KBoxLog.info(TAG, "Wrote masked JNIC class list (" + classNames.size()
                + " classes) -> META-INF/kbox/jnic-classes.list");
    }

    /**
     * Writes {@code META-INF/kbox/parent-delegate.list} — one library internal
     * name per line. These classes must be resolved by the PARENT (app) loader,
     * never re-defined locally by the guard loader, to keep a single copy of
     * bytecode/lib classes across loaders (else ClassCastException).
     */
    private void writeParentDelegateList(ZipOutputStream out, String clsRoot,
                                         java.util.Set<String> parentDelegate) throws IOException {
        if (parentDelegate == null || parentDelegate.isEmpty()) return;
        StringBuilder sb = new StringBuilder();
        for (String n : parentDelegate) {
            sb.append(n).append('\n');
        }
        putEntry(out, clsRoot + "META-INF/kbox/parent-delegate.list",
                sb.toString().getBytes(StandardCharsets.UTF_8));
        KBoxLog.info(TAG, "Wrote parent-delegate list (" + parentDelegate.size()
                + " classes) -> META-INF/kbox/parent-delegate.list");
    }

    private static byte[] newSeed() {
        byte[] s = new byte[32];
        new java.security.SecureRandom().nextBytes(s);
        return s;
    }

    /** Encrypts the mapping blob with AES-GCM using the same scheme as resource bodies. */
    private static byte[] encryptMap(byte[] data, byte[] seed) throws Exception {
        byte[] iv = new byte[12];
        new java.security.SecureRandom().nextBytes(iv);
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
        byte[] key = md.digest(seed);
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        c.init(javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, 0, 32, "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(data);
        ByteBuffer out = ByteBuffer.allocate(1 + iv.length + ct.length);
        out.put((byte) 0x4B);   // magic 'K'
        out.put(iv);
        out.put(ct);
        return out.array();
    }

    /**
     * Injects the KBox runtime classes from the kbox-core classpath into the
     * protected jar. {@code KBoxRuntime} is needed when string encryption is on
     * (the generated bytecode calls its {@code d}/{@code a} decryptors);
     * {@code VmpInterpreter} (+ inner {@code VmpMethod}) is needed when VMP is on.
     * Returns the number of classes injected.
     */
    private int injectRuntimeClasses(ZipOutputStream out, String clsRoot, ProtectionConfig cfg,
                                     ClassGraph graph, java.util.Set<String> injected) throws IOException {
        int count = 0;
        boolean hasStringRuntime = cfg.isEncryptStrings()
                || graph.getClasses().containsKey("com/kbox/runtime/KBoxRuntime");
        if (hasStringRuntime) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/KBoxRuntime", injected, graph);
            // KBoxRuntime now consults TamperShield.isTampered() (the union of
            // AntiDebug + IntegrityChecker + VmpInterpreter) instead of only the
            // debugger canary. AntiDebug is a hard dep and must ship with it.
            count += injectOne(out, clsRoot, "com/kbox/runtime/TamperShield", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/AntiDebug", injected, graph);
            // 条目 59/61/62: invokedynamic call-site rewriting links through
            // KboxIndy. Only reference-hiding builds (strength >= 2) emit it.
            if (cfg.getStringEncryptionStrength() >= 2) {
                count += injectOne(out, clsRoot, "com/kbox/runtime/KboxIndy", injected, graph);
            }
        }
        if (cfg.isEnableVmp()) {
            if (cfg.isVmpHetero()) {
                // KH2 independent product: seven standalone engines only. Legacy
                // V1/V2/V3 interpreters are deliberately absent from this graph.
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$Prepared", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$HeteroMethod", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$EnvelopeParams", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$BackendBundle", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$EngineBundle", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/HeteroVmpRuntime$IndependentBundle", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmLinkRegistry", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmLinkBridge", injected, graph);
                String[] engineNested = { "Fault", "Method", "Regs", "Handler", "Program",
                        "ResolvedField", "MethodRef", "Compiled", "Alloc", "SemanticConstructor" };
                String[] letters = { "A", "B", "C", "D", "E", "F", "G" };
                for (String letter : letters) {
                    String base = "com/kbox/runtime/VmEngine" + letter;
                    count += injectOne(out, clsRoot, base, injected, graph);
                    for (String suffix : engineNested) {
                        count += injectOne(out, clsRoot, base + "$" + letter + suffix, injected, graph);
                    }
                }
                count += injectOne(out, clsRoot, "com/kbox/runtime/JnicIndy", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec$Opened", injected, graph);
            } else {
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreter", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreter$1", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreter$Handler", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreter$Ctx", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreter$VmpMethod", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/BfInterpreter", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/BfInterpreter$BfRng", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterNative", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", injected, graph);
            }
        }
            if (!cfg.isVmpHetero() && cfg.getVmpIsa() >= 2) {
                // NextGen1219 VMP 2.0: independent KBX2 authenticated interpreter.
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$1", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$Cell", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$Fault", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$MethodRef", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$Program", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$ResolvedField", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV2$V2Method", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20$Keystream", injected, graph);
            }
            if (!cfg.isVmpHetero() && cfg.getVmpIsa() >= 3) {
                // V3 independent register-machine runtime + AEAD dependencies.
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$Fault", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$V3Method", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$Regs", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$Handler", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$Program", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$ResolvedField", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$MethodRef", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$CompiledV3", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$V3Alloc", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/VmpInterpreterV3$SemanticConstructor", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/JnicIndy", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/ChaCha20Poly1305$PolyState", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec", injected, graph);
                count += injectOne(out, clsRoot, "com/kbox/runtime/KbnlCodec$Opened", injected, graph);
            }
        // BFVM full virtualization runtime: BfRuntime.call is referenced by every
        // BFVM-transformed method stub, and it (transitively) needs BfInterpreter
        // (decode the BF program), VmCore (+ nested State/Cursor/Uninitialized) and
        // the self-contained Opcode/BfVmException. All must ship whenever BFVM is on,
        // or the first call to a virtualized method throws NoClassDefFoundError.
        // P1-4：BFVM 支持自动选方法，因此不能再以 bfvmMethods 非空作为注入条件——
        // 否则 enableBfvm=true + 自动选中方法时，运行期会 NoClassDefFoundError。
        if (cfg.isEnableBfvm() || cfg.isEnableOtp()) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/BfRuntime", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/BfInterpreter", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/VmCore", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/VmCore$Cursor", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/VmCore$State", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/VmCore$Uninitialized", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/Opcode", injected, graph);
            count += injectOne(out, clsRoot, "com/kbox/runtime/bfvm/BfVmException", injected, graph);
        }
        if (cfg.isEnableOtp()) {
            // K-OTP runtime: reconstructs each one-time program from its share,
            // executes it and re-randomises the share in place.
            count += injectOne(out, clsRoot, "com/kbox/runtime/KotpRuntime", injected, graph);
        }
        // Anti-debug and integrity classes are needed by the ResourceGuardLauncher,
        // which calls AntiDebug.check() and IntegrityChecker.check()
        // unconditionally from its main(). Inject whenever the launcher is in
        // play (resource guard or class guard), plus the explicit toggle on.
        boolean needGuard = cfg.isObfuscateResources() || cfg.isEncryptClasses();
        if (cfg.isAntiDebug() || cfg.isIntegrityCheck() || needGuard) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/AntiDebug", injected, graph);
        }
        if (cfg.isIntegrityCheck() || needGuard) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/IntegrityChecker", injected, graph);
        }
        // P1-1: both encrypted-classes.list and jnic-classes.list are masked with
        // KboxListMask at build time; the launcher needs the class to unmask them.
        // (Previously it was never injected, so a JNIC/class-guard build that read
        // a masked list died with NoClassDefFoundError: KboxListMask.)
        if (needGuard || cfg.isEnableJnic()) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/KboxListMask", injected, graph);
        }
        // The class key includes HardwareKeyRing.fingerprint() (a digest of the
        // per-build portable seed, not a physical-device fingerprint),
        // so it must be present whenever class encryption is active. It is ALSO
        // a hard dependency of the VMP key-wrapping (VmpMethod unwraps K under
        // HardwareKeyRing.vmpMaster()), so inject it whenever VMP is on too —
        // otherwise VmpMethod.<init> throws CNFE and every protected method
        // degrades to a noise method. And since S7, KBNL string keys are
        // derived via KbnlKey.derive -> HardwareKeyRing.fingerprint(), so ANY
        // string-encrypted build (even plaintext packaging, no BF/VMP/JNIC)
        // must ship HardwareKeyRing or the string holder <clinit> throws CNFE.
        if (cfg.isEncryptStrings() || cfg.isWhiteboxStrings() || cfg.isScatterStrings()
                || cfg.isEncryptClasses() || cfg.isEnableVmp() || cfg.isEnableJnic()) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/HardwareKeyRing", injected, graph);
        }
        // kboxDedeobfShieldV1 dynamic guard: inject whenever any static/dynamic
        // layer is armed so the entry-poin arming seam resolves at runtime.
        if (cfg.getMethodSplit() > 0 || cfg.getOpaqueStateMachine() > 0
                || cfg.getHoneypotLevel() > 0 || cfg.getBlobMockFill() > 0
                || cfg.getSentinelInterleave() > 0 || cfg.getStackFrameRedirect() > 0
                || cfg.getEntropyTimeAnchor() > 0 || cfg.getSelfWipeSections() > 0
                || cfg.getProcessHeartbeat() > 0 || cfg.getHoneypotPe() > 0
                || cfg.getOneTimeSemantic() > 0 || cfg.getLineageChain() > 0
                || cfg.getSelfRefAuth() > 0 || cfg.getMultiRep() > 0
                || cfg.getPolyGold() > 0 || cfg.getSignalPoison() > 0
                || cfg.getBuildSigBind() > 0) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/KBoxDedeobfGuard", injected, graph);
        }
        // Inject KBoxClassDecryptTweaker when class encryption is actually
        // active (not auto-disabled for Forge mods).  Forge mods are detected
        // by the presence of a TweakClass manifest attribute.
        if (cfg.isEncryptClasses() && !isForgeMod(graph)) {
            count += injectPatched(out, clsRoot, "com/kbox/runtime/KBoxClassDecryptTweaker",
                    injected, graph);
        }
        // AntiDebug is a HARD dependency of the generated string decryptors: the AES
        // decryptor emits `if (AntiDebug.isTampered()) goto noise` unconditionally.
        // Inject it for EVERY string mode (AES/whitebox/scatter) — not just AES — so
        // the reference-closure check can never reject the build and the protected
        // jar can never die with NoClassDefFoundError on the decryptor hot path.
        if (cfg.isEncryptStrings() || cfg.isWhiteboxStrings() || cfg.isScatterStrings()
                || cfg.isAntiDebug() || cfg.isIntegrityCheck() || needGuard) {
            count += injectOne(out, clsRoot, "com/kbox/runtime/AntiDebug", injected, graph);
        }
        return count;
    }

    /** @return true when the class declares at least one {@code native} method. */
    private static boolean declaresNativeMethod(ClassNode cn) {
        if (cn == null || cn.methods == null) return false;
        for (org.objectweb.asm.tree.MethodNode mn : cn.methods) {
            if ((mn.access & org.objectweb.asm.Opcodes.ACC_NATIVE) != 0) return true;
        }
        return false;
    }

    /** @return true when the input jar is a Forge/Fabric mod (has TweakClass). */
    private static boolean isForgeMod(ClassGraph graph) {
        if (graph.getManifest() == null) return false;
        return new String(graph.getManifest(), StandardCharsets.UTF_8).contains("TweakClass:");
    }

    /**
     * BF blob variant of {@link #injectRuntimeClasses}: instead of writing the
     * engine runtime classes as plain jar entries, it places them inside the
     * {@code classes} / {@code resources} maps handed to
     * {@link com.kbox.core.brainfuck.BrainfuckPacker#pack}, so the protection
     * engine itself rides inside the Brainfuck payload. Only the bootstrap triad
     * ({@code BfSecureLoader}/{@code NativeLoader}/{@code ChaCha20}) may stay
     * plaintext, because it must run before the blob is decodable.
     *
     * <p>Classes that must NOT be collected here: the bootstrap triad, plus
     * anything referenced directly by the JNI {@code FindClass} from a context
     * the blob loader cannot satisfy. {@code JnicIndy} is deliberately collected
     * here — the native interpreter's {@code FindClass} runs from inside a
     * native method whose declaring class is a blob class, so it resolves via
     * {@code BfSecureLoader} and finds {@code JnicIndy} in the blob.
     */
    private int collectRuntimeClassesForBlob(ProtectionConfig cfg, ClassGraph graph,
                                             Map<String, byte[]> classes,
                                             Map<String, byte[]> resources) throws IOException {
        int count = 0;
        boolean hasStringRuntime = cfg.isEncryptStrings()
                || graph.getClasses().containsKey("com/kbox/runtime/KBoxRuntime");
        if (hasStringRuntime) {
            count += collectOne(classes, graph, "com/kbox/runtime/KBoxRuntime");
            count += collectOne(classes, graph, "com/kbox/runtime/TamperShield");
            count += collectOne(classes, graph, "com/kbox/runtime/AntiDebug");
        }
        if (cfg.isEnableVmp()) {
            // VmpInterpreter + VmpMethod move into the blob. ChaCha20(+Keystream)
            // stay plaintext — NativeLoader needs ChaCha20 before the blob exists.
            // These six classes are force-collected so their bytes always come from
            // the freshly built (seamed) kbox-core jar, never a stale graph copy:
            // the native VM原生化 route (VmpInterpreter.execute -> tryExecute ->
            // VmpInterpreterNative) must survive into the blob or BF jars silently
            // fall back to the byte-identical Java interpreter.
            if (cfg.isVmpHetero()) {
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$Prepared", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$HeteroMethod", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$EnvelopeParams", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$BackendBundle", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$EngineBundle", true);
                count += collectOne(classes, graph, "com/kbox/runtime/HeteroVmpRuntime$IndependentBundle", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmLinkRegistry", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmLinkBridge", true);
                String[] engineNested = { "Fault", "Method", "Regs", "Handler", "Program",
                        "ResolvedField", "MethodRef", "Compiled", "Alloc", "SemanticConstructor" };
                String[] letters = { "A", "B", "C", "D", "E", "F", "G" };
                for (String letter : letters) {
                    String base = "com/kbox/runtime/VmEngine" + letter;
                    count += collectOne(classes, graph, base, true);
                    for (String suffix : engineNested) {
                        count += collectOne(classes, graph, base + "$" + letter + suffix, true);
                    }
                }
                count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20", true);
                count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20$Keystream", true);
                count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305", true);
                count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305$PolyState", true);
            } else {
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreter", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreter$1", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreter$Handler", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreter$Ctx", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreter$VmpMethod", true);
                count += collectOne(classes, graph, "com/kbox/runtime/BfInterpreter", true);
                count += collectOne(classes, graph, "com/kbox/runtime/BfInterpreter$BfRng", true);
                count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterNative", true);
            }
        }
        if (!cfg.isVmpHetero() && cfg.getVmpIsa() >= 2) {
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$1", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$Cell", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$Fault", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$MethodRef", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$Program", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$ResolvedField", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV2$V2Method", true);
            count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305", true);
            count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305$PolyState", true);
            count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20$Keystream", true);
        }
        if (!cfg.isVmpHetero() && cfg.getVmpIsa() >= 3) {
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$Fault", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$V3Method", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$Regs", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$Handler", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$Program", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$ResolvedField", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$MethodRef", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$CompiledV3", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$V3Alloc", true);
            count += collectOne(classes, graph, "com/kbox/runtime/VmpInterpreterV3$SemanticConstructor", true);
            count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305", true);
            count += collectOne(classes, graph, "com/kbox/runtime/ChaCha20Poly1305$PolyState", true);
        }
        // BFVM runtime: BfRuntime.call is referenced by every virtualized method stub;
        // in the BF blob variant the runtime rides inside the payload so it resolves via
        // the blob loader just like the protected classes.
        if (cfg.isEnableBfvm() || cfg.isEnableOtp()) {
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/BfRuntime");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/BfInterpreter");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/VmCore");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/VmCore$Cursor");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/VmCore$State");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/VmCore$Uninitialized");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/Opcode");
            count += collectOne(classes, graph, "com/kbox/runtime/bfvm/BfVmException");
        }
        if (cfg.isEnableOtp()) {
            count += collectOne(classes, graph, "com/kbox/runtime/KotpRuntime");
        }
        boolean needGuard = cfg.isObfuscateResources() || cfg.isEncryptClasses();
        // AntiDebug rides for every string mode (see the plaintext path for why).
        if (cfg.isEncryptStrings() || cfg.isWhiteboxStrings() || cfg.isScatterStrings()
                || cfg.isAntiDebug() || cfg.isIntegrityCheck() || needGuard) {
            count += collectOne(classes, graph, "com/kbox/runtime/AntiDebug");
        }
        if (cfg.isIntegrityCheck() || needGuard) {
            count += collectOne(classes, graph, "com/kbox/runtime/IntegrityChecker");
        }
        if (cfg.isEncryptStrings() || cfg.isEncryptClasses() || cfg.isEnableVmp()) {
            count += collectOne(classes, graph, "com/kbox/runtime/HardwareKeyRing");
        }
        if (cfg.isEnableJnic() || cfg.getStringEncryptionStrength() >= 2) {
            count += collectOne(classes, graph, "com/kbox/runtime/JnicIndy");
            if (cfg.getStringEncryptionStrength() >= 2) {
                count += collectOne(classes, graph, "com/kbox/runtime/KboxIndy");
            }
        }
        // kboxDedeobfShieldV1 dynamic guard rides the blob when any D/C/X layer is on.
        if (cfg.getMethodSplit() > 0 || cfg.getOpaqueStateMachine() > 0
                || cfg.getHoneypotLevel() > 0 || cfg.getBlobMockFill() > 0
                || cfg.getSentinelInterleave() > 0 || cfg.getStackFrameRedirect() > 0
                || cfg.getEntropyTimeAnchor() > 0 || cfg.getSelfWipeSections() > 0
                || cfg.getProcessHeartbeat() > 0 || cfg.getHoneypotPe() > 0
                || cfg.getOneTimeSemantic() > 0 || cfg.getLineageChain() > 0
                || cfg.getSelfRefAuth() > 0 || cfg.getMultiRep() > 0
                || cfg.getPolyGold() > 0 || cfg.getSignalPoison() > 0
                || cfg.getBuildSigBind() > 0) {
            count += collectOne(classes, graph, "com/kbox/runtime/KBoxDedeobfGuard");
        }
        if (cfg.isLicensed()) {
            count += collectOne(classes, graph, "com/kbox/runtime/LicVerifier");
            try {
                byte[] spki = parseHexLicense(cfg.getLicPublicKey());
                java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
                com.kbox.runtime.LicVerifier.writeMaskedPublicKey(bo, spki);
                resources.put("META-INF/kbox/lic.pub", bo.toByteArray());
                KBoxLog.info(TAG, "Embedded masked license public key into BF blob ("
                        + spki.length + " bytes) + LicVerifier runtime");
            } catch (Exception e) {
                KBoxLog.warn(TAG, "License public key embed failed: " + e.getMessage());
            }
        }
        return count;
    }

    /** Adds one engine runtime class (from the kbox-core classpath) into the
     *  blob {@code classes} map. Self-protection case (input jar already carries
     *  the class) and duplicates are skipped. Returns 1 on success.
     *
     *  <p>When {@code force} is {@code true}, any entry the graph already placed
     *  in {@code classes} for {@code internal} is <b>overwritten</b> by the
     *  freshly loaded classpath bytes (re-serialized). This is required for the
     *  VM原生化 seam ({@code VmpInterpreter}/{@code VmpInterpreterNative}): a
     *  graph copy that was serialized from stale original bytes would silently
     *  drop the {@code tryExecute} native-routing call, making the BfSecureLoader
     *  run the byte-identical Java interpreter instead of the native one. Always
     *  forcing the seamed bytes guarantees the native seam survives the blob.</p>
     */
    private int collectOne(Map<String, byte[]> classes, ClassGraph graph,
                           String internal) throws IOException {
        return collectOne(classes, graph, internal, false);
    }

    private int collectOne(Map<String, byte[]> classes, ClassGraph graph,
                           String internal, boolean force) throws IOException {
        String outName = rtName(activeCfg, internal);
        if (!force) {
            if (classes.containsKey(internal) || classes.containsKey(outName)) return 0;
            if (graph.getClasses().containsKey(internal)) return 0; // already in blob map
        }
        boolean wasPresent = classes.containsKey(internal)
                || classes.containsKey(outName)
                || graph.getClasses().containsKey(internal);
        byte[] raw = loadClasspathResource(internal + ".class");
        if (raw == null) {
            if (wasPresent) return 0;   // keep the existing graph bytes if classpath misses
            KBoxLog.warn(TAG, internal + ".class not found on classpath");
            return 0;
        }
        byte[] bytes = reSerializeRuntimeClass(raw, internal,
                activeCfg == null ? null : activeCfg.getRuntimeRenameMap());
        if (bytes == null) {
            bytes = raw;
            outName = internal;   // raw bytes keep their original internal name
        }
        classes.put(outName, bytes);
        return 1;
    }

    /** Injects a single runtime class; returns 1 on success, 0 on miss or duplicate. */
    private int injectOne(ZipOutputStream out, String clsRoot, String internal,
                          java.util.Set<String> injected, ClassGraph graph) throws IOException {
        if (injected.contains(internal)) return 0;
        // If the input jar already contains this class (self-protection case),
        // it was already written in step 1 — skip to avoid duplicate entry.
        if (graph.getClasses().containsKey(internal)) {
            injected.add(internal);
            return 0;
        }
        byte[] raw = loadClasspathResource(internal + ".class");
        if (raw == null) {
            KBoxLog.warn(TAG, internal + ".class not found on classpath");
            return 0;
        }
        // Re-serialize the runtime class with proper StackMapTable frame
        // computation to avoid VerifyError ("Expecting a stackmap frame").
        // Raw compiler output may have incomplete frames for some code
        // patterns; COMPUTE_FRAMES recalculates them from scratch.
        // P3-15: apply the per-build BF rename map (no-op for other classes).
        byte[] bytes = reSerializeRuntimeClass(raw, internal,
                activeCfg == null ? null : activeCfg.getRuntimeRenameMap());
        // Rename only when the rewrite actually happened: raw fallback bytes
        // still carry the ORIGINAL internal name and must keep the original path.
        String outName = bytes != null ? rtName(activeCfg, internal) : internal;
        if (bytes != null) {
            putEntry(out, clsRoot + outName + ".class", bytes);
            injected.add(internal);
            return 1;
        }
        // Fallback: write raw bytes as-is.
        putEntry(out, clsRoot + outName + ".class", raw);
        injected.add(internal);
        return 1;
    }

    /**
     * Injects a bootstrap class like {@link #injectOne}, but first obfuscates it
     * (string encryption + opaque predicates) when {@code obs != null}, so the
     * boot classes ship hardened instead of the constants plaintext.
     *
     * <p>BF 专用：bootstrap 类（BfSecureLoader/NativeLoader/KbnlKey/ChaCha20/
     * HardwareKeyRing）是 JVM 先加载的明文 Main-Class 依赖，必须无条件从混淆器
     * classpath 注入**原始字节**。即使在自混淆场景（输入 jar 就是混淆器自身，
     * graph 里已含这些类），graph 中的同名副本也已进入 blob（classes.bf.rle）
     * 而非明文条目——若因「graph 已有」而跳过注入，产物将缺失明文 launcher，
     * JVM 报 ClassNotFoundException: com.kbox.runtime.BfSecureLoader。
     */
    private int injectBoot(ZipOutputStream out, String clsRoot, String internal,
                           java.util.Set<String> injected, ClassGraph graph,
                           com.kbox.core.stringenc.BootstrapObfuscator obs) throws IOException {
        if (injected.contains(internal)) return 0;
        byte[] raw = loadClasspathResource(internal + ".class");
        if (raw == null) {
            KBoxLog.warn(TAG, internal + ".class not found on classpath");
            return 0;
        }
        byte[] bytes = raw;
        /* BfSecureLoader must ship byte-identical to the build-time baseline:
         * the native decoder bakes FNV hashes of its key methods (main/
         * failIfAgentPresent/<init>/entry-read) and verifies them via JVMTI
         * GetBytecodes at startup. Skipping the BootstrapObfuscator rewrite
         * for THIS class keeps those bytes deterministic (an obfuscated main
         * would change its code[] and false-positive every clean artifact).
         * Its strings carry no secret, so the skipped hardening is harmless. */
        if (obs != null && !internal.equals("com/kbox/runtime/BfSecureLoader")) {
            bytes = obs.obfuscate(raw);
        }
        // P3-15: per-build BF runtime rename (see injectOne).
        byte[] fin = reSerializeRuntimeClass(bytes, internal,
                activeCfg == null ? null : activeCfg.getRuntimeRenameMap());
        String outName = internal;
        if (fin != null) { bytes = fin; outName = rtName(activeCfg, internal); }
        putEntry(out, clsRoot + outName + ".class", bytes);
        injected.add(internal);
        return 1;
    }

    /** Writes a synthetic, pre-generated class entry (e.g. the boot decryptor holder). */
    private int injectBootClass(ZipOutputStream out, String clsRoot, String internal,
                                byte[] bytes, java.util.Set<String> injected) throws IOException {
        if (injected.contains(internal)) return 0;
        byte[] fin = reSerializeRuntimeClass(bytes, internal);
        if (fin != null) bytes = fin;
        putEntry(out, clsRoot + internal + ".class", bytes);
        injected.add(internal);
        return 1;
    }

    /** Licensing runtime injection: embed LicVerifier + HardwareKeyRing and write
     *  the masked public key resource the verifier un-wraps at runtime. */
    private int injectRuntimeClassesLicensing(java.util.zip.ZipOutputStream out, String clsRoot,
                                              com.kbox.core.config.ProtectionConfig cfg,
                                              ClassGraph graph, java.util.Set<String> injected) throws java.io.IOException {
        int count = 0;
        count += injectOne(out, clsRoot, "com/kbox/runtime/LicVerifier", injected, graph);
        count += injectOne(out, clsRoot, "com/kbox/runtime/HardwareKeyRing", injected, graph);
        // Write the masked public key (whitespace: not raw X.509 bytes on disk).
        try {
            byte[] spki = parseHexLicense(cfg.getLicPublicKey());
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            com.kbox.runtime.LicVerifier.writeMaskedPublicKey(bo, spki);
            putEntry(out, clsRoot + "META-INF/kbox/lic.pub", bo.toByteArray());
            KBoxLog.info(TAG, "Embedded masked license public key ("
                    + spki.length + " bytes) + LicVerifier runtime");
        } catch (Exception e) {
            KBoxLog.warn(TAG, "License public key embed failed: " + e.getMessage());
        }
        return count;
    }

    private static byte[] parseHexLicense(String hex) {
        if (hex == null) return new byte[0];
        String h = hex.trim();
        if (h.length() % 2 != 0) return new byte[0];
        byte[] out = new byte[h.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    /**
     * Derive a per-output engine tamper-seal. Binds the produced jar to the
     * input jar's content hash so the seal is deterministic per input and does
     * not depend on any engine license state.
     */
    private static byte[] sealOutput(com.kbox.core.config.ProtectionConfig cfg, Path inputJar) {
        java.security.MessageDigest md;
        try {
            md = java.security.MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            return new byte[0];
        }
        byte[] session;
        try {
            session = md.digest(java.nio.file.Files.readAllBytes(inputJar));
        } catch (Exception e) {
            session = new byte[32];
        }
        md.update(session);
        md.update("KBox|".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
        md.update(System.getProperty("kbox.seed.salt", "kbox-1").getBytes(
                java.nio.charset.StandardCharsets.ISO_8859_1));
        return md.digest();
    }

    /**
     * Re-serializes a runtime class bytecode with COMPUTE_FRAMES to ensure
     * correct StackMapTable. The raw compiler output may have incomplete or
     * missing stack-map frames that cause VerifyError at runtime.
     *
     * <p><b>Deterministic</b>: identical {@code raw} always yields identical
     * output, so {@code BfNativeBuilder} reproduces exactly the bytes
     * {@code injectBoot} will write for the loader (used to bake the loader's
     * expected FNV hash into the native decoder). Public so the builder can
     * share the SAME implementation — any drift would break the native
     * loader-tamper check.
     *
     * @return re-serialized bytes, or null if class cannot be parsed
     */
    public static byte[] reSerializeRuntimeClass(byte[] raw, String internal) {
        return reSerializeRuntimeClass(raw, internal, null);
    }

    /** P3-15 variant: re-serialize, then apply the per-build BF runtime rename
     *  map. {@code BfNativeBuilder} uses the same call so the loader-method
     *  hashes are computed over exactly the bytes that ship. */
    public static byte[] reSerializeRuntimeClass(byte[] raw, String internal,
                                                 java.util.Map<String, String> rename) {
        byte[] base = reSerializeRuntimeClassRaw(raw, internal);
        if (base == null || rename == null || rename.isEmpty()) return base;
        try {
            return RuntimeRename.remap(base, rename);
        } catch (Throwable t) {
            KBoxLog.warn(TAG, "runtime rename failed for " + internal + ": " + t.getMessage());
            return base;
        }
    }

    private static byte[] reSerializeRuntimeClassRaw(byte[] raw, String internal) {
        try {
            org.objectweb.asm.ClassReader cr = new org.objectweb.asm.ClassReader(raw);
            org.objectweb.asm.tree.ClassNode cn = new org.objectweb.asm.tree.ClassNode();
            cr.accept(cn, org.objectweb.asm.ClassReader.EXPAND_FRAMES);

            // P1-2: injected runtime classes are not part of the input graph, so
            // the DebugMetadataEraser never saw them — 34 of them shipped their
            // SourceFile (NativeLoader.java / VmCore.java / ...). Strip here so
            // every injected/boot/blob runtime class is metadata-clean too.
            cn.sourceFile = null;
            cn.sourceDebug = null;
            stripDebugInfo(cn);

            // Target V1_7 to support CONSTANT_MethodType (tag 16).
            cn.version = org.objectweb.asm.Opcodes.V1_7;

            // First try COMPUTE_FRAMES — produces correct StackMapTable
            // for Java 7+ verification.
            try {
                org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                        org.objectweb.asm.ClassWriter.COMPUTE_FRAMES);
                cn.accept(cw);
                return cw.toByteArray();
            } catch (Exception frameEx) {
                // COMPUTE_FRAMES failed. Fall back: strip frames,
                // downgrade to V1_6 (inference verifier).
                stripFrameNodes(cn);
                cn.version = org.objectweb.asm.Opcodes.V1_6;
                org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(
                        org.objectweb.asm.ClassWriter.COMPUTE_MAXS);
                cn.accept(cw);
                return cw.toByteArray();
            }
        } catch (Exception e) {
            KBoxLog.warn(TAG, "re-serialize failed for " + internal
                    + ": " + e.getMessage() + " — using raw bytes");
            return null;
        }
    }

    /**
     * Injects a runtime class like {@link #injectOne}, but first patches the
     * bytecode via {@link #patchDecryptTweaker} so that the injected class
     * implements {@code net/minecraft/launchwrapper/ITweaker} and
     * {@code net/minecraft/launchwrapper/IClassTransformer} without requiring
     * launchwrapper at the core's compile time.
     */
    private int injectPatched(ZipOutputStream out, String clsRoot, String internal,
                              java.util.Set<String> injected, ClassGraph graph) throws IOException {
        if (injected.contains(internal)) return 0;
        if (graph.getClasses().containsKey(internal)) {
            injected.add(internal);
            return 0;
        }
        byte[] bytes = loadClasspathResource(internal + ".class");
        if (bytes != null) {
            bytes = patchDecryptTweaker(bytes);
            putEntry(out, clsRoot + internal + ".class", bytes);
            injected.add(internal);
            return 1;
        }
        KBoxLog.warn(TAG, internal + ".class not found on classpath");
        return 0;
    }

    /**
     * Patches KBoxClassDecryptTweaker bytecode at injection time:
     * <ol>
     *   <li>Adds {@code net/minecraft/launchwrapper/ITweaker} and
     *       {@code net/minecraft/launchwrapper/IClassTransformer} to the
     *       class's interface list.</li>
     *   <li>Rewrites {@code injectIntoClassLoader(Ljava/lang/Object;)V} to
     *       {@code injectIntoClassLoader(Lnet/minecraft/launchwrapper/LaunchClassLoader;)V}
     *       so it matches the ITweaker interface contract.</li>
     * </ol>
     */
    private static byte[] patchDecryptTweaker(byte[] classBytes) {
        ClassReader cr = com.kbox.core.compat.ClassFileCompat.reader(classBytes);
        ClassWriter cw = new ClassWriter(0);
        cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {
            @Override
            public void visit(int version, int access, String name,
                              String signature, String superName, String[] interfaces) {
                // Append ITweaker and IClassTransformer to the interface list.
                String[] newInterfaces = java.util.Arrays.copyOf(
                        interfaces, interfaces.length + 2);
                newInterfaces[interfaces.length] = "net/minecraft/launchwrapper/ITweaker";
                newInterfaces[interfaces.length + 1] = "net/minecraft/launchwrapper/IClassTransformer";
                super.visit(version, access, name, signature, superName, newInterfaces);
            }

            @Override
            public MethodVisitor visitMethod(int access, String name,
                                             String descriptor, String signature,
                                             String[] exceptions) {
                // Rewrite injectIntoClassLoader parameter from Object to LaunchClassLoader.
                if (name.equals("injectIntoClassLoader")
                        && descriptor.equals("(Ljava/lang/Object;)V")) {
                    descriptor = "(Lnet/minecraft/launchwrapper/LaunchClassLoader;)V";
                }
                return super.visitMethod(access, name, descriptor, signature, exceptions);
            }
        }, 0);
        return cw.toByteArray();
    }

    /** Loads a class file resource from the kbox-core classpath, or null if absent. */
    private static byte[] loadClasspathResource(String resourcePath) throws IOException {
        ClassLoader cl = Packager.class.getClassLoader();
        InputStream is = cl.getResourceAsStream(resourcePath);
        if (is == null) {
            // Fall back to the system loader (some environments don't expose the class loader).
            is = ClassLoader.getSystemResourceAsStream(resourcePath);
        }
        if (is == null) return null;
        try {
            return readAll(is);
        } finally {
            is.close();
        }
    }

    /** 打包阶段「逐类 → 字节」的结果。计算在并行段，写出/日志在串行段。 */
    static final class PreparedClass {
        String entryName;
        String newInternal;
        byte[] bytes;
        boolean skip;
        boolean rolledBack;
        boolean verifyFails;
        boolean encrypted;
        /** 与串行版本逐字相同的告警文本，按类内原顺序在写出段输出。 */
        final java.util.List<String> warnings = new java.util.ArrayList<>(2);
    }

    static PreparedClass requirePreparedClass(PreparedClass prepared, String classEntry)
            throws IOException {
        if (prepared == null) {
            throw new IOException("Class preparation did not complete for "
                    + classEntry + "; refusing to emit an incomplete jar");
        }
        if (prepared.skip || prepared.bytes == null) {
            throw new IOException("Cannot package class " + prepared.newInternal
                    + ": serialization failed and no safe rollback bytes are available");
        }
        return prepared;
    }

    /** Rethrows an arbitrary Throwable without wrapping it in a new RuntimeException. */
    private static RuntimeException propagate(Throwable t) {
        if (t instanceof RuntimeException) throw (RuntimeException) t;
        if (t instanceof Error) throw (Error) t;
        throw new RuntimeException(t);
    }

    /**
     * 单个类的完整打包流水：序列化 → 深校验 → 失败回滚 → 可选加密。
     *
     * <p>与最终产物无关的失败信息只收集到 {@link PreparedClass#warnings}，由
     * 串行写出段按原顺序输出，所以并行化不会改变日志内容或顺序。zip 写入、
     * 完整性哈希、{@code written} 顺序仍在调用方串行执行。</p>
     */
    private PreparedClass prepareClassEntry(String oldInternal, ClassNode cn,
                                            ClassGraph graph, ProtectionConfig cfg,
                                            Map<String, String> classMap,
                                            Mapping mapping,
                                            Map<String, String> reverseClassMap,
                                            String clsRoot, byte[] classSeed, byte[] licMat,
                                            boolean classGuard, Set<String> nativePlainClosure) {
        PreparedClass p = new PreparedClass();
        p.newInternal = mapName(classMap, oldInternal);
        p.entryName = clsRoot + p.newInternal + ".class";
        // Only classes the pipeline was allowed to transform need deep verification.
        // Untouched library classes still get serialized / remapped, but running
        // CheckClassAdapter + dataflow on all 7k classes dominated packaging wall
        // time. They also keep their original (valid) StackMapTable, so no frame
        // recompute is needed.
        boolean deepVerify = cfg == null
                || cfg.shouldProtectClass(oldInternal)
                || oldInternal.startsWith("com/kbox/runtime/");
        byte[] bytes = serialize(cn, graph, cfg, !deepVerify);
        if (bytes == null) {
            // Serialization failed entirely. Roll back to original bytes when the
            // flag is on (default), so the build never produces a broken jar —
            // worst case the class is unobfuscated.
            if (cfg.isRollbackToOriginalBytes()) {
                byte[] orig = lookupOriginalBytes(oldInternal, reverseClassMap, graph);
                if (orig != null) {
                    bytes = remapRollbackBytes(orig, mapping, graph, reverseClassMap);
                    p.rolledBack = true;
                    p.warnings.add("Rolled back " + p.newInternal
                            + " to original bytes (serialization failed)");
                } else {
                    p.warnings.add("Skipping class " + p.newInternal
                            + " (serialization failed, no original bytes)");
                    p.skip = true;
                    return p;
                }
            } else {
                p.warnings.add("Skipping class " + p.newInternal + " (serialization failed)");
                p.skip = true;
                return p;
            }
        }

        // === JVM Bytecode Verification ===
        // One parse + one dataflow analysis per class: structural
        // (CheckClassAdapter) and stack/frame consistency are merged, so protected
        // classes are no longer parsed and analyzed twice. On failure, roll back to
        // the original (pre-obfuscation) bytes.
        String verifyErr = deepVerify ? verifyTransformedClass(bytes, p.newInternal) : null;
        if (verifyErr != null) {
            byte[] orig = lookupOriginalBytes(oldInternal, reverseClassMap, graph);
            // Regression gate. [STACK-FAIL] comes from a dataflow oracle
            // (Analyzer + BasicVerifier) that ALSO mis-flags the pristine input —
            // 285 methods of the raw LiquidBounce jar, almost all Kotlin coroutine
            // state machines — because it reports an inflated stack size for them.
            // A verdict that reproduces on the untouched original bytes is therefore
            // an oracle artifact, not damage we introduced: keep the protected
            // bytes instead of throwing the hardening away.
            if (orig != null && verifyErr.startsWith("[STACK-FAIL]")
                    && checkStackAtReturn(orig) != null) {
                verifyErr = null;
            }
        }
        if (verifyErr != null) {
            if (!dumpDiagnosticClassFile("kbox-verify-dump-", p.newInternal, bytes)) {
                p.warnings.add("  [DIAG] dump skipped for " + p.newInternal + " ("
                        + bytes.length + " bytes; set -Dkbox.diag.dump=true to write)");
            }
            byte[] orig = lookupOriginalBytes(oldInternal, reverseClassMap, graph);
            if (orig != null) {
                p.warnings.add("Verify failed: " + verifyErr
                        + " — rolling back to original bytes");
                bytes = remapRollbackBytes(orig, mapping, graph, reverseClassMap);
                p.verifyFails = true;
            } else if (!isNeverLoadedSynthetic(oldInternal)) {
                throw new IllegalStateException("Verification failed for " + p.newInternal
                        + " and no original bytes are available for rollback: " + verifyErr);
            }
        }
        if (classGuard && shouldEncryptClass(cn, graph, p.newInternal,
                oldInternal, cfg, nativePlainClosure)) {
            try {
                bytes = encryptClassBody(bytes, classSeed, licMat);
                p.encrypted = true;
            } catch (Exception ex) {
                p.warnings.add("Class encryption failed for " + p.newInternal + ": " + ex.getMessage());
            }
        }
        p.bytes = bytes;
        return p;
    }

    /**
     * Serializes a ClassNode. Tries {@code COMPUTE_FRAMES | COMPUTE_MAXS} first
     * (the correct mode — recomputes all stack-map frames from scratch so every
     * transform we applied stays valid). If frame computation fails (most
     * commonly on the anti-decompiler's synthetic {@code _KboxAntiDec} class,
     * whose 500-entry exception bomb and dead-code goto-chains confuse ASM's
     * {@code Frame.merge}), fall back to {@code COMPUTE_MAXS} alone. The
     * fallback preserves existing frames for unmodified methods and writes no
     * StackMapTable for synthetic anti-decompiler methods — which is safe
     * because {@code _KboxAntiDec} is never loaded by the JVM at runtime (it
     * exists solely to crash decompiler UIs that scan every class).
     */
    private byte[] serialize(ClassNode cn, ClassGraph graph, ProtectionConfig cfg) {
        return serialize(cn, graph, cfg, false);
    }

    /**
     * @param preserveFrames when true, the class was never transformed (library /
     *        body-excluded): its existing StackMapTable is still valid (renaming
     *        uses ClassRemapper, which remaps frame types), so serialize with
     *        COMPUTE_MAXS only instead of paying a full COMPUTE_FRAMES dataflow.
     *        Falls back to the normal recompute path if that fails.
     */
    private byte[] serialize(ClassNode cn, ClassGraph graph, ProtectionConfig cfg,
                             boolean preserveFrames) {
        byte[] out = serializeRaw(cn, graph, cfg, preserveFrames);
        if (out == null) return null;
        java.util.Map<String, String> rt = cfg == null ? null : cfg.getRuntimeRenameMap();
        if (rt == null || rt.isEmpty()) return out;
        // P3-15: rewrite references to the renamed BF runtime surface (VMP/BFVM
        // stubs, attach() hooks and Class.forName string constants all point at
        // the original names at this stage).
        try {
            return RuntimeRename.remap(out, rt);
        } catch (Throwable t) {
            KBoxLog.warn(TAG, "runtime rename failed for " + cn.name + ": " + t.getMessage());
            return out;
        }
    }

    private byte[] serializeRaw(ClassNode cn, ClassGraph graph, ProtectionConfig cfg) {
        return serializeRaw(cn, graph, cfg, false);
    }

    private byte[] serializeRaw(ClassNode cn, ClassGraph graph, ProtectionConfig cfg,
                                boolean preserveFrames) {
        // Clean up invalid try-catch blocks: after CF, exception-jump, and
        // anti-decompiler transforms, some try-catch blocks may reference
        // LabelNodes that are no longer in the instruction list.  Orphaned
        // labels produce "Illegal exception table range" ClassFormatError
        // at JVM load time because start_pc/end_pc/handler_pc point to
        // non-existent bytecode offsets.
        cleanupTryCatchBlocks(cn);

        // Strip stale debug info. When fakeDebugInfo is enabled, the forged
        // LocalVariableTable is intentionally kept (it references real slots
        // and real labels, so it is verifier-safe and effective at misleading
        // decompilers). Otherwise strip it unconditionally — after any
        // transform the LocalVariableTable may reference slots that no longer
        // exist, causing VerifyError ("Local variable table overflow").
        if (cfg == null || !cfg.isFakeDebugInfo()) {
            stripDebugInfo(cn);
        }

        // Untouched classes (library / body-excluded) still carry javac's valid
        // StackMapTable: ClassRemapper only rewrites the types named in frames,
        // never their shapes. Preserve them and skip the expensive dataflow.
        if (preserveFrames) {
            try {
                byte[] result = serializeWithMode(cn, graph, false);
                if (result != null) return result;
            } catch (Exception | AssertionError e) {
                // Unexpected here (no frame computation), but fall through to the
                // always-correct recompute path rather than failing the build.
                KBoxLog.warn(TAG, "COMPUTE_MAXS preserve failed for " + cn.name
                        + " (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
            }
        }

        // Always strip stale frame nodes and recompute from scratch.
        // IMPORTANT: after identifier renaming, the ClassNode's name may differ
        // from the original name stored in the CF-modification tracker, causing
        // graph.isCfModified(cn.name) to return false even though the class was
        // modified.  The non-CF path (COMPUTE_MAXS with existing frames) can
        // then produce wrong maxLocals (e.g. astore_1 with maxLocals=1), which
        // causes VerifyError at runtime.  Stripping frames and using the CF
        // path unconditionally is slightly slower but always correct.
        stripFrameNodes(cn);

        // CF + compute frames path (preferred).
        try {
            byte[] result = serializeWithMode(cn, graph, true);
            if (result != null) return result;
        } catch (Exception | AssertionError e) {
            // ASM signals malformed input bytecode with AssertionError (an Error,
            // not an Exception) from Frame.putAbstractType during
            // computeAllFrames. Without it here the whole pipeline dies on one
            // bad class instead of rolling that class back to its original
            // bytes, which defeats the neverFail/rollbackToOriginalBytes contract.
            KBoxLog.warn(TAG, "COMPUTE_FRAMES failed for " + cn.name
                    + " (" + e.getClass().getSimpleName() + ": " + e.getMessage() + ")");
            dumpDiagnosticClass(cn, graph);
        }

        // COMPUTE_MAXS fallback (no frames recomputed) produces a class that is
        // ONLY safe when it is never loaded by the JVM: a version>=51 class with
        // a missing/wrong StackMapTable fails at runtime with VerifyError. The
        // only classes guaranteed never to be loaded are our synthetic
        // anti-decompiler classes (com/kbox/runtime/*). For any real, loadable
        // class we signal failure (null) and let the caller roll it back to its
        // original bytes, which always verify.
        if (isNeverLoadedSynthetic(cn.name)) {
            try {
                return serializeWithMode(cn, graph, false);
            } catch (Exception e2) {
                KBoxLog.warn(TAG, "COMPUTE_MAXS fallback failed for " + cn.name
                        + ": " + e2.getMessage());
                return null;
            }
        }
        return null;
    }

    /** TEMP-DIAG: dump the COMPUTE_FRAMES-failing class bytes for post-mortem analysis. */
    private void dumpDiagnosticClass(ClassNode cn, ClassGraph graph) {
        // 关闭诊断时不要为了 dump 再跑一次完整序列化（COMPUTE_MAXS 也是一次
        // 全类重写）；失败信息已由上层日志记录。
        if (!diagDump) return;
        try {
            int flags = ClassWriter.COMPUTE_MAXS;
            ClassWriter cw = graphAwareWriter(graph, flags);
            cn.accept(cw);
            byte[] bytes = cw.toByteArray();
            dumpDiagnosticClassFile("_cfdump-", cn.name, bytes);
        } catch (Throwable t) {
            KBoxLog.warn(TAG, "  [CF-DUMP] failed to dump " + cn.name + ": " + t);
        }
    }

    /**
     * NAT-17: diagnostic dumps go to the system temp dir (delete-on-exit)
     * instead of the current working directory — the build machine must not
     * keep intermediate artifacts (deobfuscation-mapping hints) and CI
     * sandboxes often have a read-only CWD.
     */
    private boolean dumpDiagnosticClassFile(String prefix, String internalName, byte[] bytes) {
        if (!diagDump) return false;
        try {
            java.io.File f = java.io.File.createTempFile(
                    prefix + internalName.replace('/', '_') + "-", ".class");
            java.nio.file.Files.write(f.toPath(), bytes);
            f.deleteOnExit();
            KBoxLog.warn(TAG, "  [DIAG] wrote " + f + " (" + bytes.length + " bytes)");
            return true;
        } catch (Throwable t) {
            KBoxLog.warn(TAG, "  [DIAG] failed to dump " + internalName + ": " + t);
            return false;
        }
    }

    /** True for kbox synthetic classes that exist only to crash decompiler UIs
     *  and are never loaded by the JVM at runtime. */
    private static boolean isNeverLoadedSynthetic(String internal) {
        // P2-3: only the synthetic decoy / holder classes (name starts with '_'
        // in the runtime package). Real runtime classes (NativeLoader, ...) MUST
        // still be verified — narrowing this from the old "all com/kbox/runtime/"
        // also stops the oversized anti-decompiler sink from being silently
        // skipped in a way that hid genuine errors on real runtime classes.
        return internal != null && internal.startsWith("com/kbox/runtime/_");
    }

    /**
     * After identifier renaming, classes that originally shared a package may
     * be scattered into different packages.  Package-private classes, methods,
     * fields, and constructors lose accessibility from their former
     * package-mates, causing {@code IllegalAccessError} at runtime.
     *
     * <p>Scans every instruction in every class for cross-package references
     * and widens non-public targets:
     * <ul>
     *   <li>Package-private <b>classes</b> → public</li>
     *   <li>Package-private / private <b>methods & constructors</b> → public</li>
     *   <li>Package-private / private <b>fields</b> → public</li>
     * </ul>
     *
     * @param graph    the class graph (all ClassNodes)
     * @param classMap old-internal → new-internal name mappings
     */
    private static void fixCrossPackageClassAccess(ClassGraph graph, Map<String, String> classMap) {
        if (classMap == null || classMap.isEmpty()) return;

        // Build index: newInternalName → ClassNode
        Map<String, ClassNode> byName = new java.util.HashMap<>();
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            String old = e.getKey();
            String newName = classMap.getOrDefault(old, old);
            byName.put(newName, e.getValue());
        }

        int widenedClass = 0;
        int widenedMethod = 0;
        int widenedField = 0;

        for (Map.Entry<String, ClassNode> entry : graph.getClasses().entrySet()) {
            ClassNode caller = entry.getValue();
            String callerNew = classMap.getOrDefault(entry.getKey(), entry.getKey());
            String callerPkg = packageOf(callerNew);

            for (org.objectweb.asm.tree.MethodNode mn :
                    (List<org.objectweb.asm.tree.MethodNode>) caller.methods) {
                if (mn.instructions == null) continue;
                for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {

                    String refOwner = null;
                    boolean isMethod = false, isField = false;
                    String refName = null, refDesc = null;

                    if (insn instanceof org.objectweb.asm.tree.TypeInsnNode) {
                        refOwner = ((org.objectweb.asm.tree.TypeInsnNode) insn).desc;
                    } else if (insn instanceof org.objectweb.asm.tree.MethodInsnNode) {
                        org.objectweb.asm.tree.MethodInsnNode mi =
                                (org.objectweb.asm.tree.MethodInsnNode) insn;
                        refOwner = mi.owner;
                        refName = mi.name;
                        refDesc = mi.desc;
                        isMethod = true;
                    } else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode) {
                        org.objectweb.asm.tree.FieldInsnNode fi =
                                (org.objectweb.asm.tree.FieldInsnNode) insn;
                        refOwner = fi.owner;
                        refName = fi.name;
                        refDesc = fi.desc;
                        isField = true;
                    }
                    if (refOwner == null) continue;
                    if (refOwner.startsWith("[")) continue; // arrays

                    ClassNode target = byName.get(refOwner);
                    if (target == null) continue;
                    String targetPkg = packageOf(refOwner);
                    if (targetPkg.equals(callerPkg)) continue; // same package → ok

                    // --- Class-level access ---
                    if ((target.access & Opcodes.ACC_PUBLIC) == 0) {
                        target.access |= Opcodes.ACC_PUBLIC;
                        widenedClass++;
                    }

                    // --- Method-level access ---
                    if (isMethod) {
                        for (org.objectweb.asm.tree.MethodNode tm :
                                (List<org.objectweb.asm.tree.MethodNode>) target.methods) {
                            if (tm.name.equals(refName) && tm.desc.equals(refDesc)) {
                                if ((tm.access & Opcodes.ACC_PUBLIC) == 0) {
                                    // Widen from private / protected / package-private → public.
                                    // Preserve static, final, native, etc.
                                    tm.access = (tm.access & ~(Opcodes.ACC_PRIVATE
                                            | Opcodes.ACC_PROTECTED)) | Opcodes.ACC_PUBLIC;
                                    widenedMethod++;
                                }
                                break;
                            }
                        }
                    }

                    // --- Field-level access ---
                    if (isField) {
                        for (org.objectweb.asm.tree.FieldNode tf :
                                (List<org.objectweb.asm.tree.FieldNode>) target.fields) {
                            if (tf.name.equals(refName) && tf.desc.equals(refDesc)) {
                                if ((tf.access & Opcodes.ACC_PUBLIC) == 0) {
                                    tf.access = (tf.access & ~(Opcodes.ACC_PRIVATE
                                            | Opcodes.ACC_PROTECTED)) | Opcodes.ACC_PUBLIC;
                                    widenedField++;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        if (widenedClass > 0 || widenedMethod > 0 || widenedField > 0) {
            KBoxLog.info(TAG, "Cross-package access fix: "
                    + widenedClass + " classes, "
                    + widenedMethod + " methods, "
                    + widenedField + " fields widened to public");
        }
    }

    private static String packageOf(String internalName) {
        int slash = internalName.lastIndexOf('/');
        return slash >= 0 ? internalName.substring(0, slash) : "";
    }

    /**
     * Repairs field/method references that become dangling after identifier
     * renaming. {@code NameObfuscator.KBoxRemapper.resolve*} walks the owner's
     * super + interface chain, but a reference to a member declared in an
     * interface (accessed via an implementing class) or via a super-interface
     * can occasionally escape and keep its ORIGINAL name while the declaration
     * was renamed — producing {@code NoSuchFieldError} /
     * {@code NoSuchMethodError} at runtime.
     *
     * <p>This pass re-resolves every reference against the FINAL renamed graph:
     * if the current {@code owner.name.desc} does not resolve, it walks the
     * owner's hierarchy and, when it finds a class that declares the member
     * under its ORIGINAL name, rewrites the reference {@code owner} and
     * {@code name} to the declaring class's renamed form.
     *
     * @param graph   the class graph (keys are the RENAMED class names)
     * @param mapping the rename mapping (original → renamed)
     */
    @SuppressWarnings("unchecked")
    private static void repairDanglingMemberReferences(ClassGraph graph, Mapping mapping) {
        if (mapping == null || mapping.getClassMap().isEmpty()) return;
        Map<String, String> reverse = new java.util.HashMap<>();
        for (Map.Entry<String, String> e : mapping.getClassMap().entrySet()) {
            reverse.putIfAbsent(e.getValue(), e.getKey());
        }
        int fixedField = 0, fixedMethod = 0;
        int dangling = 0;
        for (ClassNode cn : graph.getClasses().values()) {
            if (cn.methods == null) continue;
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.instructions == null) continue;
                for (AbstractInsnNode ins = mn.instructions.getFirst();
                     ins != null; ins = ins.getNext()) {
                    if (ins instanceof org.objectweb.asm.tree.FieldInsnNode) {
                        org.objectweb.asm.tree.FieldInsnNode fi =
                                (org.objectweb.asm.tree.FieldInsnNode) ins;
                        if (isExternalRef(fi.owner)) continue;
                        if (resolvesField(graph, fi.owner, fi.name, fi.desc)) continue;
                        dangling++;
                        String[] fix = resolveRenamedMember(graph, reverse, mapping,
                                fi.owner, fi.name, fi.desc, false);
                        if (fix != null && !fix[1].equals(fi.name)) {
                            KBoxLog.debug(TAG, "Repair field " + cn.name + "." + mn.name
                                    + ": " + fi.owner + "." + fi.name + fi.desc
                                    + " -> " + fix[0] + "." + fix[1]);
                            fi.owner = fix[0];
                            fi.name = fix[1];
                            fixedField++;
                        }
                    } else if (ins instanceof org.objectweb.asm.tree.MethodInsnNode) {
                        org.objectweb.asm.tree.MethodInsnNode mi =
                                (org.objectweb.asm.tree.MethodInsnNode) ins;
                        if (mi.name.charAt(0) == '<' || isExternalRef(mi.owner)) continue;
                        if (resolvesMethod(graph, mi.owner, mi.name, mi.desc)) continue;
                        dangling++;
                        String[] fix = resolveRenamedMember(graph, reverse, mapping,
                                mi.owner, mi.name, mi.desc, true);
                        if (fix != null && !fix[1].equals(mi.name)) {
                            KBoxLog.debug(TAG, "Repair method " + cn.name + "." + mn.name
                                    + ": " + mi.owner + "." + mi.name + mi.desc
                                    + " -> " + fix[0] + "." + fix[1]);
                            mi.owner = fix[0];
                            mi.name = fix[1];
                            fixedMethod++;
                        }
                    }
                }
            }
        }
        KBoxLog.info(TAG, "Dangling-ref repair pass: " + dangling + " dangling, "
                + fixedField + " fields fixed, " + fixedMethod + " methods fixed");
    }

    private static boolean isExternalRef(String owner) {
        return owner.startsWith("java/") || owner.startsWith("javax/") || owner.startsWith("sun/")
                || owner.startsWith("com/sun/") || owner.startsWith("jdk/") || owner.startsWith("com/google/")
                || owner.startsWith("org/apache/") || owner.startsWith("org/jetbrains/")
                || owner.startsWith("com/viaversion/") || owner.startsWith("io/netty/")
                || owner.startsWith("org/slf4j/") || owner.startsWith("org/objectweb/")
                || owner.startsWith("net/minecraft/") || owner.startsWith("com/mojang/")
                || owner.startsWith("net/fabricmc/") || owner.startsWith("org/spongepowered/")
                || owner.startsWith("net/neoforged/") || owner.startsWith("net/minecraftforge/")
                || owner.startsWith("org/bukkit/") || owner.startsWith("org/lwjgl/")
                || owner.startsWith("org/joml/");
    }

    /** True if {@code owner.name.desc} resolves to a member in {@code owner}'s
     *  renamed hierarchy (superclasses + interfaces). */
    private static boolean resolvesField(ClassGraph graph, String owner,
                                         String name, String desc) {
        return findMember(graph, owner, name, desc, false) != null;
    }

    private static boolean resolvesMethod(ClassGraph graph, String owner,
                                          String name, String desc) {
        return findMember(graph, owner, name, desc, true) != null;
    }

    /** BFS over owner's super + interface chain looking for a declared member. */
    private static String findMember(ClassGraph graph, String owner, String name,
                                     String desc, boolean isMethod) {
        java.util.Set<String> visited = new java.util.HashSet<>(8);
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
        queue.add(owner);
        visited.add(owner);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            if (cur.startsWith("java/")) continue;
            if (declares(graph, cur, name, desc, isMethod)) return cur;
            ClassNode cn = graph.getClasses().get(cur);
            if (cn == null) continue;
            if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
            if (cn.interfaces != null) {
                for (String itf : (List<String>) cn.interfaces) {
                    if (visited.add(itf)) queue.add(itf);
                }
            }
        }
        return null;
    }

    private static boolean declares(ClassGraph graph, String owner, String name,
                                    String desc, boolean isMethod) {
        ClassNode cn = graph.getClasses().get(owner);
        if (cn == null) return false;
        if (isMethod) {
            if (cn.methods == null) return false;
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                if (mn.name.equals(name) && mn.desc.equals(desc)) return true;
            }
        } else {
            if (cn.fields == null) return false;
            for (org.objectweb.asm.tree.FieldNode fn : (List<org.objectweb.asm.tree.FieldNode>) cn.fields) {
                if (fn.name.equals(name) && fn.desc.equals(desc)) return true;
            }
        }
        return false;
    }

    /**
     * For a dangling reference whose member name is the ORIGINAL (pre-rename)
     * identifier, find the renamed declaring class + renamed member name by
     * walking the renamed hierarchy and consulting the mapping (via the reverse
     * class map: renamed class → original class).
     *
     * @return {@code [declaringRenamedClass, renamedMemberName]}, or null.
     */
    private static String[] resolveRenamedMember(ClassGraph graph,
                                                 Map<String, String> reverse,
                                                 Mapping mapping, String owner,
                                                 String name, String desc,
                                                 boolean isMethod) {
        java.util.Set<String> visited = new java.util.HashSet<>(8);
        java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
        queue.add(owner);
        visited.add(owner);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            if (cur.startsWith("java/")) continue;
            String orig = reverse.get(cur);
            if (orig != null) {
                // The reference's desc uses RENAMED class names; the mapping is
                // keyed by ORIGINAL descs, so translate the desc back first.
                String origDesc = unmapDesc(desc, reverse);
                boolean hit = isMethod ? mapping.hasMethod(orig, name, origDesc)
                        : mapping.hasField(orig, name, origDesc);
                if (hit) {
                    String renamedName = isMethod ? mapping.mapMethod(orig, name, origDesc)
                            : mapping.mapField(orig, name, origDesc);
                    return new String[]{cur, renamedName};
                }
            }
            ClassNode cn = graph.getClasses().get(cur);
            if (cn == null) continue;
            if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
            if (cn.interfaces != null) {
                for (String itf : (List<String>) cn.interfaces) {
                    if (visited.add(itf)) queue.add(itf);
                }
            }
        }
        return null;
    }

    /**
     * Translates every class reference inside a method/field descriptor from a
     * RENAMED internal name back to its ORIGINAL name using the reverse class
     * map. Descriptors not containing a renamed class are returned unchanged.
     */
    private static String unmapDesc(String desc, Map<String, String> reverse) {
        if (desc == null || desc.indexOf('L') < 0 || reverse.isEmpty()) return desc;
        StringBuilder sb = null;
        int last = 0;
        int len = desc.length();
        for (int i = 0; i < len; i++) {
            if (desc.charAt(i) != 'L') continue;
            int end = desc.indexOf(';', i);
            if (end < 0) break;
            String cls = desc.substring(i + 1, end);
            String orig = reverse.get(cls);
            if (orig != null) {
                if (sb == null) sb = new StringBuilder(len + 16);
                sb.append(desc, last, i).append('L').append(orig).append(';');
                last = end + 1;
            }
            i = end;
        }
        if (sb == null) return desc;
        if (last < len) sb.append(desc, last, len);
        return sb.toString();
    }

    /**
     * Removes try-catch blocks whose start, end, or handler LabelNodes are
     * no longer present in the instruction list.  Orphaned labels produce
     * {@code ClassFormatError: Illegal exception table range} because the
     * JVM verifier cannot resolve {@code start_pc}/{@code end_pc}/
     * {@code handler_pc} to valid code offsets.
     *
     * <p>Also removes blocks where start comes after end (reversed range),
     * which can happen when pipeline transforms reorder instructions.
     */
    private static void cleanupTryCatchBlocks(ClassNode cn) {
        for (org.objectweb.asm.tree.MethodNode mn :
                ((java.util.List<org.objectweb.asm.tree.MethodNode>) cn.methods)) {
            if (mn.tryCatchBlocks == null || mn.tryCatchBlocks.isEmpty()) continue;
            if (mn.instructions == null || mn.instructions.size() == 0) {
                mn.tryCatchBlocks.clear();
                continue;
            }
            // Collect all LabelNode instances currently in the instruction list.
            java.util.Set<org.objectweb.asm.tree.LabelNode> live = new java.util.HashSet<>();
            for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                 insn != null; insn = insn.getNext()) {
                if (insn instanceof org.objectweb.asm.tree.LabelNode) {
                    live.add((org.objectweb.asm.tree.LabelNode) insn);
                }
            }
            // Build an index map of instruction positions for range validation.
            java.util.Map<org.objectweb.asm.tree.AbstractInsnNode, Integer> posMap =
                    new java.util.HashMap<>();
            int idx = 0;
            for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                 insn != null; insn = insn.getNext()) {
                posMap.put(insn, idx++);
            }
            java.util.Iterator<org.objectweb.asm.tree.TryCatchBlockNode> it =
                    mn.tryCatchBlocks.iterator();
            while (it.hasNext()) {
                org.objectweb.asm.tree.TryCatchBlockNode tcb = it.next();
                if (!live.contains(tcb.start) || !live.contains(tcb.end)
                        || !live.contains(tcb.handler)) {
                    it.remove();
                    continue;
                }
                Integer startPos = posMap.get(tcb.start);
                Integer endPos = posMap.get(tcb.end);
                if (startPos == null || endPos == null || startPos >= endPos) {
                    it.remove();
                }
            }
        }
    }

    /**
     * Removes all FrameNode entries from every method in the class.
     * Stale frames (from before CF obfuscation modified instructions)
     * cause COMPUTE_FRAMES to fail with NullPointerException.
     * Stripping them forces ASM to recompute clean frames.
     */
    private static void stripFrameNodes(ClassNode cn) {
        for (org.objectweb.asm.tree.MethodNode mn : ((java.util.List<org.objectweb.asm.tree.MethodNode>) cn.methods)) {
            if (mn.instructions == null) continue;
            java.util.Iterator<org.objectweb.asm.tree.AbstractInsnNode> it = mn.instructions.iterator();
            while (it.hasNext()) {
                org.objectweb.asm.tree.AbstractInsnNode n = it.next();
                if (n instanceof org.objectweb.asm.tree.FrameNode) {
                    it.remove();
                }
            }
        }
    }

    /**
     * Strips stale debug attributes from every method in the class. After
     * control-flow transforms, LocalVariableTable / LocalVariableTypeTable
     * entries reference local slots that no longer exist, causing
     * {@code VerifyError: Local variable table overflow} at JVM load time.
     * Debug info is not needed for execution, so we strip it unconditionally
     * before serialization.
     */
    @SuppressWarnings("unchecked")
    private static void stripDebugInfo(ClassNode cn) {
        for (org.objectweb.asm.tree.MethodNode mn :
                (List<org.objectweb.asm.tree.MethodNode>) cn.methods) {
            mn.localVariables = null;
            mn.visibleLocalVariableAnnotations = null;
            mn.invisibleLocalVariableAnnotations = null;
            mn.visibleParameterAnnotations = null;
            mn.invisibleParameterAnnotations = null;
        }
    }

    private byte[] serializeWithMode(ClassNode cn, ClassGraph graph, boolean computeFrames) {
        int flags = ClassWriter.COMPUTE_MAXS | (computeFrames ? ClassWriter.COMPUTE_FRAMES : 0);
        final boolean[] imprecise = new boolean[1];
        ClassWriter cw = graphAwareWriter(graph, flags, imprecise);
        cn.accept(cw);
        if (computeFrames && imprecise[0]) {
            // At least one branch join needed a common supertype we could neither
            // read from the graph nor load reflectively, so a frame had to be
            // widened to java/lang/Object. That widening is not always legal —
            // FlatLaf.getDisabledIcon merges `ImageFilter` with a RENAMED
            // GrayFilter subclass and the widened `Object` frame was rejected at
            // class load (VerifyError: ... not assignable to java/awt/image/ImageFilter).
            // The original bytes carry javac's own (correct) StackMapTable, so
            // rolling back is always safe; shipping wrong frames is not.
            KBoxLog.warn(TAG, "Frames not precisely computable for " + cn.name
                    + " (unresolvable common supertype) -> rolling back to original bytes");
            return null;
        }
        return cw.toByteArray();
    }

    /**
     * Builds a {@link ClassWriter} whose {@code getCommonSuperClass} resolves
     * types from the {@link ClassGraph} instead of the system classloader, so
     * frame computation never needs Minecraft/skija/viaversion on the classpath.
     *
     * @param imprecise optional out-flag: set to {@code true} when a common
     *                  supertype could not be determined and {@code java/lang/Object}
     *                  had to be assumed, so the caller can fall back to the
     *                  original bytes instead of shipping possibly-invalid frames.
     */
    private static ClassWriter graphAwareWriter(ClassGraph graph, int flags) {
        return graphAwareWriter(graph, flags, null);
    }

    private static ClassWriter graphAwareWriter(ClassGraph graph, int flags,
                                                final boolean[] imprecise) {
        return new ClassWriter(flags) {
            @Override
            protected String getCommonSuperClass(String type1, String type2) {
                // Avoid loading classes via the system loader; use the graph first.
                if (type1.equals(type2)) return type1;
                ClassNode n1 = graph.getClasses().get(type1);
                ClassNode n2 = graph.getClasses().get(type2);
                if (n1 != null && n2 != null) {
                    String a = type1, b = type2;
                    while (a != null) {
                        String t = b;
                        while (t != null) {
                            if (a.equals(t)) return a;
                            ClassNode tn = graph.getClasses().get(t);
                            t = tn == null ? null : tn.superName;
                        }
                        ClassNode an = graph.getClasses().get(a);
                        a = an == null ? null : an.superName;
                    }
                }
                // At least one type is not in the class graph (a JDK type such as
                // java/awt/image/ImageFilter, or a RENAMED in-jar type the tool's own
                // classpath cannot load). Resolving these straight to java/lang/Object
                // silently downgrades recomputed frames and the JVM then rejects the
                // class. Real case: FlatLaf.getDisabledIcon merges `ImageFilter`
                // (from a checkcast) with a renamed GrayFilter subclass at a branch
                // join; the frame was written as Object, and `Object` is not
                // assignable to the ImageFilter the invokedynamic declares ->
                //   VerifyError: Bad type on operand stack ... invokedynamic
                // So first compare the superclass-name chains, which stay exact even
                // once a chain leaves the graph.
                String byChain = commonSuperByChain(type1, type2, graph);
                if (byChain != null) return byChain;
                // Needs at least one reflective load. When a side cannot be loaded
                // at all, the answer is a guess: report it so the caller can keep
                // the original, valid bytes for this class.
                Class<?> c1 = loadClass(type1, graph);
                Class<?> c2 = loadClass(type2, graph);
                if (c1 == null || c2 == null) {
                    if (imprecise != null) imprecise[0] = true;
                    return "java/lang/Object";
                }
                return commonSuperClassReflective(type1, type2, graph);
            }
        };
    }

    /**
     * Superclass-name chain of {@code type}, following {@code superName} while the
     * graph knows the node. The chain keeps the name of the first node that leaves
     * the graph (that name is still exact) and then stops, because deeper links are
     * unknowable without loading the class.
     */
    private static java.util.List<String> superChain(String type, ClassGraph graph) {
        java.util.List<String> chain = new java.util.ArrayList<>();
        String cur = type;
        for (int guard = 0; cur != null && guard < 128; guard++) {
            chain.add(cur);
            ClassNode cn = graph.getClasses().get(cur);
            cur = (cn == null) ? null : cn.superName;
        }
        return chain;
    }

    /**
     * Common superclass decided purely from superclass-name chains: the first name
     * of {@code type1}'s chain that also occurs in {@code type2}'s chain. Returns
     * {@code null} when the chains share no known name.
     *
     * <p>Only {@code superName} is followed (never interfaces) because ASM's
     * {@code getCommonSuperClass} contract wants a class, and a StackMapTable entry
     * carrying an interface type is not accepted where a class is required.
     */
    private static String commonSuperByChain(String type1, String type2, ClassGraph graph) {
        java.util.List<String> c1 = superChain(type1, graph);
        java.util.List<String> c2 = superChain(type2, graph);
        for (String a : c1) {
            if (c2.contains(a)) return a;
        }
        return null;
    }

    /**
     * Reflectively computes the common super class of two internal class names,
     * consulting the class graph when a type is present and {@link Class#forName}
     * otherwise (JDK / ASM / third-party types the tool itself loads). Returns
     * {@code java/lang/Throwable} etc. precisely, so COMPUTE_FRAMES keeps
     * exception-handler local types (like {@code Throwable}) intact.
     */
    private static String commonSuperClassReflective(String type1, String type2, ClassGraph graph) {
        if (type1.equals(type2)) return type1;
        Class<?> c1 = loadClass(type1, graph);
        Class<?> c2 = loadClass(type2, graph);
        if (c1 == null || c2 == null) return "java/lang/Object";
        if (c1.isAssignableFrom(c2)) return c1.getName().replace('.', '/');
        if (c2.isAssignableFrom(c1)) return c2.getName().replace('.', '/');
        if (c1.isInterface() || c2.isInterface()) return "java/lang/Object";
        // Walk up the super chain of the deeper class until one is a super of the
        // other; guaranteed to terminate at java/lang/Object.
        do {
            c1 = c1.getSuperclass();
            if (c1 == null) return "java/lang/Object";
        } while (!c1.isAssignableFrom(c2));
        return c1.getName().replace('.', '/');
    }

    /** Resolve an internal class name to its {@link Class} via the graph or the classloader. */
    private static Class<?> loadClass(String internalName, ClassGraph graph) {
        try {
            return Class.forName(internalName.replace('/', '.'), false, Packager.class.getClassLoader());
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * Re-serializes a class byte array with {@code COMPUTE_FRAMES} so its
     * StackMapTable is recomputed from scratch and guaranteed to match the
     * bytecode. Returns the original bytes unchanged if re-serialization fails.
     */
    private static byte[] recomputeFrames(byte[] bytes, ClassGraph graph) {
        if (bytes == null) return null;
        try {
            ClassNode cn = com.kbox.core.compat.ClassFileCompat.read(bytes, 0);
            stripFrameNodes(cn);
            ClassWriter cw = graphAwareWriter(graph, ClassWriter.COMPUTE_FRAMES);
            cn.accept(cw);
            return cw.toByteArray();
        } catch (Exception e) {
            return bytes;
        }
    }

    private static String mapName(Map<String, String> classMap, String internal) {
        return classMap.getOrDefault(internal, internal);
    }

    /**
     * Resolves the ORIGINAL class bytes for a class given its (possibly
     * renamed) graph key. After identifier renaming the graph keys are the
     * renamed names, but {@code ClassGraph.originalBytes} is keyed by the
     * ORIGINAL names — so a direct lookup by the renamed key misses and the
     * rollback silently no-ops. Resolve via the reverse class map first.
     */
    private static byte[] lookupOriginalBytes(String graphKey,
                                              Map<String, String> reverseClassMap,
                                              ClassGraph graph) {
        byte[] b = graph.getOriginalBytes().get(graphKey);
        if (b != null) return b;
        String orig = reverseClassMap.get(graphKey);
        if (orig != null) return graph.getOriginalBytes().get(orig);
        return null;
    }

    /**
     * Re-applies the FULL rename mapping (classes + fields + methods) to a
     * class's ORIGINAL bytes when a rollback happens. This is critical: a
     * rolled-back class must be renamed consistently with every other class,
     * otherwise it references original field/method names that the defining
     * class has already renamed (e.g. an interface static field accessed via
     * an implementing class) -> NoSuchFieldError / NoSuchMethodError.
     */
    static byte[] remapRollbackBytes(byte[] current, Mapping mapping, ClassGraph graph, java.util.Map<String, String> reverseClassMap) {
        // 不再因"无改名映射"直接返回：即使没有重命名，回滚类也必须擦掉调试元数据。
        try {
            ClassReader cr = com.kbox.core.compat.ClassFileCompat.reader(current);
            Mapping effectiveMapping = mapping != null ? mapping : new Mapping();
            String expectedName = effectiveMapping.mapClass(cr.getClassName());
            // 必须用 new ClassWriter(0)（而不是 new ClassWriter(cr, 0)）：后者会**整表复制**
            // 原常量池，即使属性被丢弃，`HelloWorld.java` 这类字符串仍留在池里可被 grep 出来。
            // 新建 writer 会按实际引用重建常量池；frames 仍按 visitFrame 原样写出，不受影响。
            ClassWriter cw = new ClassWriter(0);
            // 回滚类同样要擦掉调试/结构元数据：被回滚的类是把<b>原始字节</b>重新写回产物，
            // 若不擦，它的 SourceFile（原类名）会原样带回，改名照样可被反查。
            // （实测：HelloWorld 主类因校验失败回滚，产物里仍能读到 "HelloWorld.java"。）
            org.objectweb.asm.ClassVisitor strip =
                    new org.objectweb.asm.ClassVisitor(org.objectweb.asm.Opcodes.ASM9, cw) {
                        @Override
                        public void visitSource(String source, String debug) {
                            // 丢弃 SourceFile / SourceDebugExtension
                        }

                        @Override
                        public org.objectweb.asm.MethodVisitor visitMethod(int access, String name,
                                String descriptor, String signature, String[] exceptions) {
                            org.objectweb.asm.MethodVisitor mv =
                                    super.visitMethod(access, name, descriptor, null, exceptions);
                            if (mv == null) return null;
                            return new org.objectweb.asm.MethodVisitor(org.objectweb.asm.Opcodes.ASM9, mv) {
                                @Override
                                public void visitLineNumber(int line, org.objectweb.asm.Label start) {
                                    // 丢弃 LineNumberTable
                                }

                                @Override
                                public void visitLocalVariable(String n, String d, String sig,
                                        org.objectweb.asm.Label s, org.objectweb.asm.Label e, int idx) {
                                    // 丢弃 LocalVariableTable
                                }

                                @Override
                                public void visitParameter(String n, int a) {
                                    // 丢弃 MethodParameters
                                }
                            };
                        }
                    };
            ClassRemapper remap = new ClassRemapper(strip,
                    new FullRollbackRemapper(effectiveMapping, graph, reverseClassMap));
            cr.accept(remap, 0);
            // Deliberately NO frame recomputation here. `current` is the pristine
            // input class, so its StackMapTable was produced by javac against the
            // real library hierarchy and is already correct; ClassRemapper renamed
            // the types inside it consistently. Recomputing frames from our
            // classpath-limited graph is what downgraded e.g. a merged
            // `ImageFilter` frame to `Object` and produced
            //   VerifyError: Bad type on operand stack ... invokedynamic
            // on a rolled-back class — i.e. the rollback itself broke a class that
            // was valid. Keep the original frames.
            byte[] remappedBytes = cw.toByteArray();
            String actualName = com.kbox.core.compat.ClassFileCompat.reader(remappedBytes).getClassName();
            verifyRollbackClassName(actualName, expectedName);
            return remappedBytes;
        } catch (Exception e) {
            KBoxLog.warn(TAG, "Rollback byte remap failed: " + e.getMessage());
            throw new IllegalStateException("Could not safely remap rollback bytes", e);
        }
    }

    static void verifyRollbackClassName(String actualName, String expectedName) {
        if (!expectedName.equals(actualName)) {
            throw new IllegalStateException("Rollback mapping produced class " + actualName
                    + " but expected " + expectedName);
        }
    }

    /**
     * Remaps class/field/method names from the {@link Mapping}, walking the
     * super class AND interface chain so references made through an
     * implementing class resolve to the member's renamed declaration.
     */
    private static final class FullRollbackRemapper extends Remapper {
        private final Mapping mapping;
        private final ClassGraph graph;
        private final java.util.Map<String, String> reverse;

        FullRollbackRemapper(Mapping mapping, ClassGraph graph,
                              java.util.Map<String, String> reverse) {
            this.mapping = mapping;
            this.graph = graph;
            this.reverse = reverse;
        }

        /** Renamed internal name -> original internal name (identity if unknown). */
        private String orig(String n) {
            String o = reverse.get(n);
            return o != null ? o : n;
        }

        @Override
        public String map(String internalName) {
            return mapping.mapClass(internalName);
        }

        @Override
        public String mapMethodName(String owner, String name, String desc) {
            if (name.charAt(0) == '<') return name;
            String mapped = resolve(owner, name, desc, true);
            return mapped != null ? mapped : name;
        }

        /**
         * LambdaMetafactory 的 invokedynamic 名字就是函数式接口的 SAM 方法名。
         *
         * <p>回滚类（序列化失败 → 原始字节 + 仅名字重映射）此前只映射了
         * {@code invokeinterface} 等符号引用，没有映射 indy 名字：接口方法被改成
         * {@code db}，而 lambda 生成类仍实现旧的 {@code apply}，运行期直接
         * {@code AbstractMethodError: ... does not define or inherit an
         * implementation of 'abstract int db(int,int)'}。这里与
         * {@code NameObfuscator.KBoxRemapper} 保持同样的解析逻辑（indy 描述符的
         * 返回类型即函数式接口，沿接口/父类链查 (owner,name) 的新名）。</p>
         */
        @Override
        public String mapInvokeDynamicMethodName(String name, String descriptor) {
            if (name == null || descriptor == null || name.isEmpty()) return name;
            if (name.charAt(0) == '<') return name;
            org.objectweb.asm.Type ret;
            try {
                ret = org.objectweb.asm.Type.getReturnType(descriptor);
            } catch (RuntimeException bad) {
                return name;
            }
            if (ret.getSort() != org.objectweb.asm.Type.OBJECT) return name;
            String itf = ret.getInternalName();
            if (itf == null || itf.startsWith("java/") || itf.startsWith("javax/")) return name;
            java.util.Set<String> visited = new java.util.HashSet<>(8);
            java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
            queue.add(itf);
            visited.add(itf);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                String curOrig = orig(cur);
                if (curOrig.startsWith("java/")) continue;
                String mapped = mapping.mapMethodByName(curOrig, name);
                if (mapped != null) return mapped;
                ClassNode cn = graph.getClasses().get(mapping.mapClass(curOrig));
                if (cn == null) cn = graph.getClasses().get(cur);
                if (cn == null) continue;
                if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
                if (cn.interfaces != null) {
                    for (Object it : cn.interfaces) {
                        String s = String.valueOf(it);
                        if (visited.add(s)) queue.add(s);
                    }
                }
            }
            return name;
        }

        @Override
        public String mapFieldName(String owner, String name, String desc) {
            String mapped = resolve(owner, name, desc, false);
            return mapped != null ? mapped : name;
        }

        private String resolve(String owner, String name, String desc, boolean method) {
            java.util.Set<String> visited = new java.util.HashSet<>(8);
            java.util.ArrayDeque<String> queue = new java.util.ArrayDeque<>();
            queue.add(owner);
            visited.add(owner);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                // Mapping keys are ORIGINAL names. The hierarchy reached through a
                // renamed ClassNode carries RENAMED super/interface names, so
                // normalize before every lookup (otherwise a rollback class keeps
                // calling get() while the declaration was renamed to jzd()).
                String curOrig = orig(cur);
                if (curOrig.startsWith("java/")) continue;
                boolean hit = method ? mapping.hasMethod(curOrig, name, desc)
                        : mapping.hasField(curOrig, name, desc);
                if (hit) {
                    return method ? mapping.mapMethod(curOrig, name, desc)
                            : mapping.mapField(curOrig, name, desc);
                }
                ClassNode cn = graph.getClasses().get(mapping.mapClass(curOrig));
                if (cn == null) cn = graph.getClasses().get(cur);
                if (cn == null) continue;
                if (cn.superName != null && visited.add(cn.superName)) queue.add(cn.superName);
                if (cn.interfaces != null) {
                    for (String itf : (List<String>) cn.interfaces) {
                        if (visited.add(itf)) queue.add(itf);
                    }
                }
            }
            return null;
        }
    }

    private static String dotted(String internal) {
        return internal == null ? null : internal.replace('/', '.');
    }

    /**
     * BF-MC hybrid: prepends {@code BfSecureLoader.attach()} to the class'
     * {@code <clinit>} (creating one if absent) so the blob is decoded when the
     * mod loader first touches a plaintext entry class. attach() is idempotent,
     * so multiple entry classes calling it are harmless. INVOKESTATIC is stack
     * neutral, so inserting at the head of a clinit is always frame-safe.
     */
    private static void injectBfAttach(org.objectweb.asm.tree.ClassNode cn) {
        org.objectweb.asm.tree.MethodNode clinit = null;
        for (Object mo : cn.methods) {
            org.objectweb.asm.tree.MethodNode m = (org.objectweb.asm.tree.MethodNode) mo;
            if ("<clinit>".equals(m.name)) { clinit = m; break; }
        }
        org.objectweb.asm.tree.InsnList insns = new org.objectweb.asm.tree.InsnList();
        insns.add(new org.objectweb.asm.tree.MethodInsnNode(
                org.objectweb.asm.Opcodes.INVOKESTATIC,
                "com/kbox/runtime/BfSecureLoader", "attach", "()V", false));
        if (clinit == null) {
            clinit = new org.objectweb.asm.tree.MethodNode(
                    org.objectweb.asm.Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(insns);
            clinit.instructions.add(new org.objectweb.asm.tree.InsnNode(
                    org.objectweb.asm.Opcodes.RETURN));
            clinit.maxStack = 1;
            cn.methods.add(clinit);
        } else {
            clinit.instructions.insert(insns);
            if (clinit.maxStack < 1) clinit.maxStack = 1;
        }
    }

    /**
     * P2-9: plaintext {@code -cp} entry stub.
     *
     * <p>Writes a class at the ORIGINAL entry-point name whose only method is
     * {@code main(String[])}. It lets {@code java -cp out.jar <OriginalMain>}
     * start a build whose real entry was renamed, encrypted or hidden in the BF
     * blob. The stub references nothing but the bootstrap target, so loading and
     * verifying it never touches protected bytecode.</p>
     *
     * @param guardHook true → call {@code ResourceGuardLauncher.bootstrapCp}
     *                  (installs the guard loader and re-dispatches);
     *                  false → forward straight to {@code target.main}.
     */
    private static byte[] cpEntryStub(String originalDotted, String targetDotted,
                                      boolean guardHook) {
        String internal = originalDotted.replace('.', '/');
        String targetInternal = targetDotted.replace('.', '/');
        org.objectweb.asm.ClassWriter cw = new org.objectweb.asm.ClassWriter(0);
        cw.visit(org.objectweb.asm.Opcodes.V1_8,
                org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_SUPER,
                internal, null, "java/lang/Object", null);
        org.objectweb.asm.MethodVisitor mv = cw.visitMethod(
                org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_STATIC,
                "main", "([Ljava/lang/String;)V", null,
                new String[]{"java/lang/Throwable"});
        mv.visitCode();
        mv.visitVarInsn(org.objectweb.asm.Opcodes.ALOAD, 0);
        if (guardHook) {
            // ResourceGuardLauncher.bootstrapCp(args) installs the guard loader and
            // re-dispatches the real main; the boolean result is irrelevant here.
            mv.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESTATIC, targetInternal,
                    "bootstrapCp", "([Ljava/lang/String;)Z", false);
            mv.visitInsn(org.objectweb.asm.Opcodes.POP);
        } else {
            mv.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESTATIC, targetInternal, "main",
                    "([Ljava/lang/String;)V", false);
        }
        mv.visitInsn(org.objectweb.asm.Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    /**
     * P2-9: {@code -cp} hook for the case where the entry class was NOT renamed
     * (so a stub cannot occupy the same name). Prepends
     * {@code if (ResourceGuardLauncher.bootstrapCp(args)) return;} to
     * {@code main}, which redirects a plain {@code java -cp} launch through the
     * guard launcher while the {@code -jar} path (already bootstrapped) falls
     * through to the real body.
     */
    private static void injectCpPrologue(ClassGraph graph, String internalName) {
        org.objectweb.asm.tree.ClassNode cn = graph.getClasses().get(internalName);
        if (cn == null) return;
        for (Object mo : cn.methods) {
            org.objectweb.asm.tree.MethodNode mn = (org.objectweb.asm.tree.MethodNode) mo;
            if (!"main".equals(mn.name) || !"([Ljava/lang/String;)V".equals(mn.desc)) continue;
            int need = org.objectweb.asm.Opcodes.ACC_STATIC | org.objectweb.asm.Opcodes.ACC_PUBLIC;
            if ((mn.access & need) != need) continue;
            org.objectweb.asm.tree.LabelNode cont = new org.objectweb.asm.tree.LabelNode();
            org.objectweb.asm.tree.InsnList il = new org.objectweb.asm.tree.InsnList();
            il.add(new org.objectweb.asm.tree.VarInsnNode(org.objectweb.asm.Opcodes.ALOAD, 0));
            il.add(new org.objectweb.asm.tree.MethodInsnNode(
                    org.objectweb.asm.Opcodes.INVOKESTATIC,
                    "com/kbox/runtime/ResourceGuardLauncher", "bootstrapCp",
                    "([Ljava/lang/String;)Z", false));
            il.add(new org.objectweb.asm.tree.JumpInsnNode(org.objectweb.asm.Opcodes.IFEQ, cont));
            il.add(new org.objectweb.asm.tree.InsnNode(org.objectweb.asm.Opcodes.RETURN));
            il.add(cont);
            mn.instructions.insert(il);
            KBoxLog.info(TAG, "Injected -cp bootstrap hook into " + internalName + ".main");
            return;
        }
        KBoxLog.warn(TAG, "Entry class " + internalName + " has no main(String[]) — "
                + "`java -cp` launch cannot be routed through the guard launcher");
    }

    private static void putEntry(ZipOutputStream out, String name, byte[] data) throws IOException {
        trackIntegrityEntry(name, data);
        ZipEntry e = new ZipEntry(name);
        out.putNextEntry(e);
        out.write(data);
        out.closeEntry();
    }

    /** Records real .class entries for the whole-jar integrity digest. */
    private static void trackIntegrityEntry(String name, byte[] data) {
        if (name == null || !name.endsWith(".class")) return;
        // KBox runtime classes are injected verbatim and excluded on both sides;
        // decoys under META-INF are excluded on both sides as well.
        if (name.startsWith("com/kbox/runtime/")) return;
        if (name.contains("/META-INF/")) return;
        WRITTEN_CLASSES.get().put(name, data);
    }

    /**
     * Writes an entry STORED (uncompressed) with an explicit CRC-32.
     *
     * <p>Required for {@code BOOT-INF/lib/*.jar}: Spring Boot's boot loader maps
     * each nested jar as a contiguous byte window of the outer archive, so the
     * nested bytes must not be deflated. Deflating them makes every nested jar —
     * and with it every library class and every {@code META-INF} resource it
     * carries ({@code AutoConfiguration.imports}, SLF4J providers, …) —
     * unresolvable at runtime, while the application's own
     * {@code BOOT-INF/classes} entries keep working, which makes the failure look
     * like a Spring configuration problem instead of a packaging one.
     * {@code spring-boot-maven-plugin} stores these entries uncompressed for
     * exactly the same reason.
     */
    private static void putStoredEntry(ZipOutputStream out, String name, byte[] data)
            throws IOException {
        trackIntegrityEntry(name, data);
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        crc.update(data);
        ZipEntry e = new ZipEntry(name);
        e.setMethod(ZipEntry.STORED);
        e.setSize(data.length);
        e.setCompressedSize(data.length);
        e.setCrc(crc.getValue());
        out.putNextEntry(e);
        out.write(data);
        out.closeEntry();
    }

    // ------------------------------------------------------------------
    // Anti-unpack decoys (task #6)
    // ------------------------------------------------------------------
    // Low-risk tricks that make extractor/repacker tools choke a little while
    // the JVM keeps running (none of these entries is ever requested at run time,
    // and all are valid ZIP entries so java.util.zip/ZipOutputStream can emit them):
    //   1. Foo.class/ directory masquerade — a ZIP "directory" whose name looks like
    //      a class file; naive unzippers try to create a FILE and a DIRECTORY with
    //      the same path and fail/abort.
    //   2. junk pseudo-class — a genuine .class-named entry whose body is NOT valid
    //      bytecode; tools that glob **/*.class and naively re-process the dump hit
    //      verification errors instead of clean vectors (safe: it lives under
    //      META-INF/kbox/, which the JVM never treats as a classpath root).
    //   3. decoy native lib — an inert native-looking file that lures disk extractors
    //      that dump *.dll/*.so (the real native blob is packed+encrypted, never these).
    // (A bit-reliable bad-CRC header or a same-name duplicate entry is intentionally
    // NOT used: ZipOutputStream.closeEntry() re-validates STORED CRC / rejects
    // duplicate names and aborts the build — not acceptable.)
    /** True when the input declares any known Minecraft mod/plugin metadata. */
    private static boolean isMinecraftModJar(ClassGraph graph) {
        if (graph == null) return false;
        java.util.Map<String, byte[]> r = graph.getResources();
        return r.containsKey("fabric.mod.json")
                || r.containsKey("META-INF/mods.toml")
                || r.containsKey("META-INF/neoforge.mods.toml")
                || r.containsKey("mcmod.info")
                || r.containsKey("plugin.yml")
                || r.containsKey("paper-plugin.yml");
    }

    private static void writeAntiUnpackDecoys(ZipOutputStream out, boolean modJar) throws IOException {
        String stamp = "Kbox-" + Integer.toHexString(java.util.concurrent.ThreadLocalRandom.current().nextInt());
        String fakePkg = "META-INF/kbox/" + stamp + "/";
        // 1. Dir/file masquerade under a decoy package path (never a real class).
        putEntry(out, fakePkg + "com/kbox/protect/Foo.class/", new byte[0]);
        putEntry(out, fakePkg + "com/kbox/protect/Foo.class/.git", "x".getBytes(StandardCharsets.UTF_8));
        putEntry(out, fakePkg + "com/kbox/protect/Bar.java/", new byte[0]);
        putEntry(out, fakePkg + "com/kbox/protect/Bar.java/.keep", new byte[0]);
        // 2. Junk pseudo-class for naive **/*.class dump reprocessors. Skipped for
        //    Minecraft mod jars: FML/NeoForge ASM-parse every *.class entry while
        //    discovering @Mod classes, and one intentionally-invalid file makes the
        //    loader reject the whole jar ("probably a corrupt zip").
        if (!modJar) {
            byte[] junkCls = new byte[]{ (byte)0xCA, (byte)0xFE, (byte)0xBA, (byte)0xBE,
                                         0x00, 0x00, 0x00, 0x3B, /* bogus minor/major */
                                         0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00 }; // junk header, invalid body
            putEntry(out, fakePkg + "META-INF/services/Factory.class", junkCls);
            putEntry(out, fakePkg + "META-INF/services/Factory$Loader.class", junkCls);
        }
        // 3. Decoy native lib for disk-dumping extractors.
        byte[] dll = {0x4D, 0x5A, 0x00, 0x00}; // "MZ\x00\x00" inert fake PE header
        putEntry(out, fakePkg + "native/native-trap.dll", dll);
        putEntry(out, fakePkg + "native/native-trap.so", new byte[]{0x7F, 0x45, 0x4C, 0x46}); // ELF magic
        KBoxLog.info(TAG, "Wrote anti-unpack decoys (dir-masquerade + junk pseudo-class + native decoy) @ kbox/" + stamp);
    }

    /**
     * S5 — two-layer mock fill (kboxDedeobfShieldV1 packaging decoys).
     * Emits a second tier of <em>individually valid</em> pseudo-classes (real
     * CAFEBABE, correct structure) plus a fake second-level mock index / native
     * blob. None of these names ever appear in the real payload index (neither the
     * normal class map nor the BF KBII header), and loading is fail-closed, so at
     * runtime they are inert; a static tool that dumps/{@code **&#47;*.class}-recompiles
     * or enumerates the blob by name instead spends effort on a convincing mock
     * goldmine and cannot separate real entries from decoys from the container alone.
     */
    private static void writeMockFill(ZipOutputStream out, ProtectionConfig cfg) throws IOException {
        int lvl = cfg.getBlobMockFill();
        if (lvl <= 0) return;
        int ncls = lvl >= 3 ? 12 : (lvl == 2 ? 8 : 4);
        java.util.concurrent.ThreadLocalRandom r = java.util.concurrent.ThreadLocalRandom.current();
        StringBuilder tb = new StringBuilder();
        final String hex = "0123456789abcdef";
        for (int i = 0; i < 8; i++) tb.append(hex.charAt(r.nextInt(16)));
        String stamp = tb.toString();
        for (int i = 0; i < ncls; i++) {
            String name = "com/kbox/mock/_M" + stamp + "_" + i;
            putEntry(out, name + ".class", mockClassBytes(name + "_x"));
        }
        // fake second-level mock index (looks like a class/entry manifest)
        byte[] mockIdx = buildMockIndex(stamp, ncls);
        putEntry(out, "META-INF/kbox/mock-" + stamp + ".idx", mockIdx);
        // bogus MZ/ELF native blob decoy
        byte[] fakeBlob = new byte[512];
        r.nextBytes(fakeBlob);
        fakeBlob[0] = 0x4D; fakeBlob[1] = 0x5A;
        putEntry(out, "META-INF/kbox/mock-" + stamp + ".bin", fakeBlob);
        KBoxLog.info(TAG, "S5 two-layer mock fill: " + ncls + " pseudo-classes + mock index "
                + mockIdx.length + "b + fake native @ kbox/mock-" + stamp);
    }

    /** Build a minimal valid class file whose only member is a no-op ctor. */
    private static byte[] mockClassBytes(String simple) {
        org.objectweb.asm.ClassWriter cw =
                new org.objectweb.asm.ClassWriter(org.objectweb.asm.ClassWriter.COMPUTE_MAXS);
        cw.visit(org.objectweb.asm.Opcodes.V1_8, org.objectweb.asm.Opcodes.ACC_PUBLIC | org.objectweb.asm.Opcodes.ACC_FINAL,
                "com/kbox/mock/" + simple, null, "java/lang/Object", null);
        org.objectweb.asm.MethodVisitor mv = cw.visitMethod(org.objectweb.asm.Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        mv.visitCode();
        mv.visitVarInsn(org.objectweb.asm.Opcodes.ALOAD, 0);
        mv.visitMethodInsn(org.objectweb.asm.Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        mv.visitInsn(org.objectweb.asm.Opcodes.RETURN);
        mv.visitMaxs(1, 1);
        mv.visitEnd();
        cw.visitEnd();
        return cw.toByteArray();
    }

    private static byte[] buildMockIndex(String stamp, int ncls) {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        java.io.DataOutputStream d = new java.io.DataOutputStream(bo);
        try {
            d.writeInt(0x4B4D4949 ^ 0x7A3D88C1); // masked, NOT ASCII "KMII"
            d.writeInt(ncls);
            for (int i = 0; i < ncls; i++) {
                String s = "com/kbox/mock/_M" + stamp + "_" + i;
                d.writeInt(s.length());
                d.write(s.getBytes(StandardCharsets.UTF_8));
                d.writeInt((int) ((i * 2654435761L) >>> 0));
                d.writeInt((i = i)); // harmless self-assign keeps byte-order noisy-ish
                d.writeInt(0xFFFF & (i * 31));
            }
        } catch (java.io.IOException ignored) {
            // unreachable for an in-memory stream
        }
        return bo.toByteArray();
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
        return bo.toByteArray();
    }
}
