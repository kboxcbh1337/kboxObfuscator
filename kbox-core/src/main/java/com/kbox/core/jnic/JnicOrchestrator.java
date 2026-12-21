package com.kbox.core.jnic;

import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.log.KBoxLog;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.LdcInsnNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Orchestrates the JNIC pipeline for the whole graph:
 * <ol>
 *   <li>For each method in the user's {@code nativeMethod} config that has a
 *       matching declaration, translate the body to C via {@link JniCTranslator}.
 *       Each translated function gets an opaque symbol ({@code _kfnN}).</li>
 *   <li>If translation succeeds for at least one method, write the assembled
 *       C source (including a {@code JNI_OnLoad} registrar that calls
 *       {@code RegisterNatives}) and invoke {@link NativeCompiler} to produce
 *       a shared lib.</li>
 *   <li><b>Compress + encrypt</b> the shared lib with {@link NativePacker}
 *       (LZ77/DEFLATE + ChaCha20). The packed blob is returned so the
 *       {@link com.kbox.core.packaging.Packager} can embed it as
 *       {@code META-INF/kbox/native.bin}; the raw {@code .dll}/{@code .so} is
 *       never stored in the jar.</li>
 *   <li>For every successfully-translated method, mark it {@code ACC_NATIVE} and
 *       strip its bytecode.</li>
 *   <li>Inject a {@code <clinit>} call to {@code NativeLoader.load()} in the
 *       first class of the graph. {@code NativeLoader} reads the blob, decrypts
 *       and decompresses it, writes the lib to a temp file and calls
 *       {@code System.load}.</li>
 *   <li>Methods that failed translation are <em>not</em> touched: they continue
 *       through the obfuscation pipeline (graceful fall-back).</li>
 * </ol>
 */
public final class JnicOrchestrator {

    private static final String TAG = "jnic";
    private static final String LIB_NAME = "kbox_native";
    /** Runtime class that unpacks + loads the compressed/encrypted native lib. */
    private static final String NATIVE_LOADER = "com/kbox/runtime/NativeLoader";

    /**
     * K-OTP 原生构建种子：只在本次构建的 JNIC 原生库内以常量形式存在。
     * 非 0 表示原生库已成功产出，K-OTP 阶段可以据此生成一次性程序 share。
     * NAT-18: 实例字段而非进程级静态——并发构建各持各的 orchestrator，种子
     * 不再互相覆盖（跨构建串扰由 PL-18 的 run() 互斥 + 本字段双重消除）。
     */
    private long otpNativeSeed;

    /** @return 本次构建可用的 K-OTP 原生种子；0 表示原生库未产出（K-OTP 应跳过）。 */
    public long getOtpNativeSeed() { return otpNativeSeed; }
    private final ClassGraph graph;
    private final ProtectionConfig cfg;
    private final NativeCompiler compiler;

    public JnicOrchestrator(ClassGraph graph, ProtectionConfig cfg) {
        this.graph = graph;
        this.cfg = cfg;
        this.compiler = new NativeCompiler(cfg.getCc());
    }

    public static final class Result {
        public final Path libraryPath;
        /** Packed (compressed+encrypted) native-lib blob, or null when JNIC is off/failed. */
        public final byte[] packedBlob;
        public final boolean enabled;
        public final Map<String, String> failed; // method key -> reason
        /** How many configured methods were actually translated and marked native. */
        public final int translatedCount;
        /** How many method keys the configuration asked for. */
        public final int configuredCount;
        /** JNIC interpreter ISA selected for this run (3 or 4). */
        public final int isa;
        public Result(Path lib, byte[] blob, boolean enabled, Map<String, String> failed) {
            this(lib, blob, enabled, failed, 0, 0, 3);
        }
        public Result(Path lib, byte[] blob, boolean enabled, Map<String, String> failed,
                      int translatedCount, int configuredCount) {
            this(lib, blob, enabled, failed, translatedCount, configuredCount, 3);
        }
        public Result(Path lib, byte[] blob, boolean enabled, Map<String, String> failed,
                      int translatedCount, int configuredCount, int isa) {
            this.libraryPath = lib; this.packedBlob = blob;
            this.enabled = enabled; this.failed = failed;
            this.translatedCount = translatedCount;
            this.configuredCount = configuredCount;
            this.isa = isa;
        }
    }

    public Result run(Path workDir) throws IOException {
        otpNativeSeed = 0L;
        int isa = cfg.getJnicIsa();
        if (!cfg.isEnableJnic()) {
            return new Result(null, null, false, new HashMap<>(), 0, 0, isa);
        }
        Map<String, String> failures = new HashMap<>();
        List<JniBytecodeInterp.InterpFn> fns = new ArrayList<>();
        Map<String, MethodNode> toMark = new HashMap<>();
        // Every class that ends up with at least one JNIC-native method. Each such
        // class must load the native library from its <clinit>, otherwise calling
        // a native method on a class whose <clinit> never ran yields
        // UnsatisfiedLinkError (JNIC full-coverage sinks entry-point classes too).
        java.util.Set<ClassNode> nativeClasses = new java.util.LinkedHashSet<>();

        // Method-name multiplicity per class (ALL methods, not just the JNIC
        // ones) — the JVM decides between the short and long JNI export symbol
        // from the class's full method table, so translated methods must know
        // whether their name is overloaded in their owner class.
        java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts = new HashMap<>();
        for (ClassNode cn : graph.getClasses().values()) {
            java.util.Map<String, Integer> nameCounts =
                    classMethodCounts.computeIfAbsent(cn.name, k -> new HashMap<>());
            for (MethodNode mn : cn.methods) {
                nameCounts.merge(mn.name, 1, Integer::sum);
            }
        }

        KBoxLog.info(TAG, "Native methods to find: " + cfg.getNativeMethods().size()
                + " keys: " + new ArrayList<>(cfg.getNativeMethods()));
        // NextGen20261220: report coverage per run instead of only listing failures.
        final int configuredJnic = cfg.getNativeMethods().size();
        int translatedJnic = 0;
        int index = 0;
        Set<String> matchedKeys = new HashSet<>();
        int matchedCount = 0;
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            ClassNode cn = e.getValue();
            // Body-sinking eligibility: use shouldProtectClass (NOT shouldTransformClass)
            // so a KEPT entry-point class can still have its method bodies sunk to
            // native — same gate as every other body-protection pass (control-flow,
            // string-encrypt, VMP) and exactly what the AutoJnicVmpSelector used when it
            // selected the native methods. shouldTransformClass excludes kept classes
            // and would silently drop every selected method for a single-class app whose
            // only class is the auto-kept Main, leaving JNIC to produce no native blob.
            if (!cfg.shouldProtectClass(cn.name)) {
                KBoxLog.debug(TAG, "  skip " + cn.name + " (shouldTransform=false)");
                continue;
            }
            if (!cfg.isJnicEligible(cn.name)) {
                KBoxLog.debug(TAG, "  skip " + cn.name + " (native-excluded prefix)");
                continue;
            }
            for (MethodNode mn : cn.methods) {
                String key = ProtectionConfig.memberKey(cn.name, mn.name, mn.desc);
                boolean isNative = cfg.getNativeMethods().contains(key);
                if ((mn.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) != 0) {
                    if (isNative) {
                        matchedKeys.add(key);
                        matchedCount++;
                        failures.put(key, "method is already abstract/native");
                    }
                    continue;
                }
                if (isNative) {
                    matchedKeys.add(key);
                    matchedCount++;
                    KBoxLog.debug(TAG, "  MATCH: " + key + " -> " + cn.name + "." + mn.name + mn.desc);
                }
                if (!isNative) continue;
                if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
                    failures.put(key, "constructors/class initializers are not JNIC-eligible");
                    KBoxLog.warn(TAG, "JNIC skip " + key + ": constructor/class initializer");
                    continue;
                }
                int argCount = org.objectweb.asm.Type.getArgumentTypes(mn.desc).length;
                if (argCount > 32) {
                    failures.put(key, "argument count exceeds 32: " + argCount);
                    KBoxLog.warn(TAG, "JNIC skip " + key + ": argument count " + argCount + " > 32");
                    continue;
                }
                // Check for unsupported bytecode instructions in the JNIC interpreter.
                String unsupported = checkUnsupportedInsns(mn);
                if (unsupported != null) {
                    failures.put(key, "contains unsupported instruction: " + unsupported);
                    KBoxLog.warn(TAG, "JNIC skip " + key + ": contains " + unsupported + " (not yet supported by interpreter)");
                    continue;
                }
                // Reject frames too large for the fixed-size native interpreter
                // arrays (kbox_ctx_t.stack[256] / locals[256]); exceeding them would
                // overrun the heap-allocated context (buffer overflow).
                if (mn.maxLocals > 256 || mn.maxStack > 256) {
                    failures.put(key, "frame too large: maxLocals=" + mn.maxLocals
                            + " maxStack=" + mn.maxStack);
                    KBoxLog.warn(TAG, "JNIC skip " + key + ": frame too large (maxLocals="
                            + mn.maxLocals + ", maxStack=" + mn.maxStack + ")");
                    continue;
                }
                try {
                    // Use the interpreter-based translator: packages raw bytecode
                    // + CP refs, calls kbox_jvm_interp() in the native library.
                    JniBytecodeInterp.InterpFn fn = JniBytecodeInterp.translate(cn.name, mn, index++, isa);
                    fns.add(fn);
                    translatedJnic++;
                    toMark.put(fn.symbol, mn);
                    nativeClasses.add(cn);
                    KBoxLog.info(TAG, "Interp-translated " + key + " -> " + fn.symbol
                            + " (javaClass=" + fn.javaClass + ")");
                } catch (Exception ex) {
                    failures.put(key, ex.getMessage());
                    KBoxLog.warn(TAG, "JNIC interp failed for " + key + ": " + ex.getMessage()
                            + " (falling back to obfuscation)");
                }
            }
        }
        // Unmatched configured keys must be reported; silently counting them as
        // translated was a coverage-report correctness bug.
        for (String wanted : cfg.getNativeMethods()) {
            if (!matchedKeys.contains(wanted)) {
                failures.putIfAbsent(wanted, "configured method not found in protected class graph");
            }
        }
        if (fns.isEmpty()) {
            KBoxLog.warn(TAG, "No methods eligible for JNIC; skipping native lib");
            return new Result(null, null, true, failures, 0, configuredJnic, isa);
        }

        // Compile: generate sharded stub sources + interpreter source, compile
        // all C files in parallel (-c) and link once. Sharding is the JNIC
        // speedup: one monolithic stub file meant a single gcc -O2 run of tens
        // of minutes on large jars.
        Path cDir = workDir.resolve("kbox-native-src");
        Files.createDirectories(cDir);

        // Write interpreter source.
        Path interpSrc = NativeCompiler.writeInterpreterSource(cDir, isa);

        // Write sharded stub sources. The main file (index 0) carries
        // JNI_OnLoad + registerNatives0; each shard carries a part of the
        // stubs + its JNI exports. shardCount = cores (or configured threads).
        int shardCount = cfg.getParallelThreads();
        if (shardCount <= 0) shardCount = Runtime.getRuntime().availableProcessors();
        // K-OTP: generate the per-build native seed now and bake it into the C
        // source. It is exported through registerNatives0(KotpRuntime.class) and
        // never appears on the Java side.
        long otpSeed = 0L;
        if (cfg.isEnableOtp()) {
            long s = new java.security.SecureRandom().nextLong();
            otpSeed = s == 0L ? 0x5DEECE66D1D3CL : s;
        }
        java.util.List<String> shardSources =
                NativeCompiler.assembleInterpSourceSharded(fns, classMethodCounts, shardCount, otpSeed, isa);
        List<Path> srcFiles = new ArrayList<>();
        for (int i = 0; i < shardSources.size(); i++) {
            // Native shell hardening: encrypt function-body literals (class names,
            // method signatures) in the generated JNI stubs and mutate any matched
            // guard functions. Fail-safe — unknown contexts are left verbatim.
            String hardened = com.kbox.core.nativeshell.NativeShellGuard.guardSource(shardSources.get(i));
            srcFiles.add(NativeCompiler.writeSource(cDir, LIB_NAME + "_p" + i, hardened));
        }
        if (interpSrc != null) srcFiles.add(interpSrc);

        NativeCompiler.Result cres = compiler.compileSharded(srcFiles, cDir, LIB_NAME);
        if (!cres.success) {
            KBoxLog.error(TAG, "Native compilation failed: " + cres.log);
            try {
                java.nio.file.Files.write(
                        java.nio.file.Paths.get(System.getProperty("user.dir"), "jnic-gcc.log"),
                        cres.log.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            } catch (Exception ignored) {}
            if (cfg.isFailOnNativeError()) {
                throw new RuntimeException("JNIC compile failed: " + cres.log);
            }
            KBoxLog.warn(TAG, "Native compile failed; all JNIC methods left as Java");
            for (JniBytecodeInterp.InterpFn fn : fns) {
                failures.putIfAbsent(ProtectionConfig.memberKey(fn.javaClass, fn.javaName, fn.javaDesc),
                        "native compilation failed; method left as Java");
            }
            return new Result(null, null, true, failures, 0, configuredJnic, isa);
        }

        // Pack the native lib. shieldNativeOutput 开启时先做 kboXShield PE 加壳
        // （函数级虚拟化/变异/平坦化），再 KBNL 打包 → 产物是「KBNL 外层容器 +
        // 内层 PE 壳/VM」两层；关闭时只做 KBNL。加壳失败自动降级。
        byte[] blob = null;
        try {
            NativePacker.Packed packed = cfg.isShieldNativeOutput()
                    ? NativePacker.packShielded(cres.library, workDir, "jnic")
                    : NativePacker.pack(cres.library);
            blob = packed.blob;
            KBoxLog.info(TAG, "Native lib packed: " + blob.length + " bytes (blob)"
                    + (packed.shielded ? " [inner PE shell + VM]" : ""));
        } catch (Exception ex) {
            if (cfg.isFailOnNativeError()) {
                throw new IOException("JNIC native packing failed: " + ex.getMessage(), ex);
            }
            KBoxLog.error(TAG, "Native packing failed: " + ex.getMessage()
                    + " — all JNIC methods stay as Java (no partial native marking)");
        }
        // K-OTP can only work when the native image that carries the seed is
        // actually shipped in the jar.
        otpNativeSeed = (blob != null) ? otpSeed : 0L;
        if (otpSeed != 0L && blob == null) {
            KBoxLog.warn(TAG, "K-OTP disabled: native blob was not produced");
        }
        if (blob == null) {
            for (JniBytecodeInterp.InterpFn fn : fns) {
                failures.putIfAbsent(ProtectionConfig.memberKey(fn.javaClass, fn.javaName, fn.javaDesc),
                        "native packing failed; method left as Java");
            }
            return new Result(cres.library, null, true, failures, 0, configuredJnic, isa);
        }

        // Mark methods native only after a loadable packed blob exists.
        for (JniBytecodeInterp.InterpFn fn : fns) {
            MethodNode mn = toMark.get(fn.symbol);
            mn.access |= Opcodes.ACC_NATIVE;
            mn.instructions.clear();
            if (mn.tryCatchBlocks != null) mn.tryCatchBlocks.clear();
            mn.localVariables = null;
        }

        // Inject NativeLoader.load() into EVERY class that carries a JNIC-native
        // method (not just the first one). Each such class's <clinit> loads the
        // native lib, so any native method is guaranteed to be resolvable even
        // when the entry-point class itself was sunk to native.
        for (ClassNode nc : nativeClasses) {
            injectNativeLoader(nc);
        }
        return new Result(cres.library, blob, true, failures, translatedJnic, configuredJnic, isa);
    }

    /**
     * NextGen20261220: plain-text coverage report for one JNIC run. Kept public and
     * side-effect free (returns the text) so the pipeline writes exactly what the
     * unit test asserts. The pipeline wrapper only adds I/O.
     */
    public static String coverageReport(Result result) {
        StringBuilder sb = new StringBuilder();
        sb.append("KBox JNIC coverage report\n");
        sb.append("=========================\n");
        sb.append("isa                : v").append(result.isa).append('\n');
        sb.append("configured         : ").append(result.configuredCount).append('\n');
        sb.append("translated         : ").append(result.translatedCount).append('\n');
        sb.append("failed             : ").append(result.failed.size()).append('\n');
        sb.append("native blob        : ")
                .append(result.packedBlob == null ? "none" : result.packedBlob.length + " bytes")
                .append('\n');
        int pct = result.configuredCount == 0 ? 0
                : (100 * result.translatedCount / result.configuredCount);
        sb.append("coverage           : ").append(result.translatedCount).append('/')
                .append(result.configuredCount).append(" (").append(pct).append("%)\n");
        sb.append('\n');
        sb.append("failures:\n");
        for (java.util.Map.Entry<String, String> e : result.failed.entrySet()) {
            sb.append("  - ").append(e.getKey()).append(" -> ").append(e.getValue()).append('\n');
        }
        return sb.toString();
    }

    /** Adds {@code NativeLoader.load()} at the start of <clinit>. */
    @SuppressWarnings("unchecked")
    private void injectNativeLoader(ClassNode cn) {
        MethodNode clinit = null;
        for (MethodNode m : (List<MethodNode>) cn.methods) {
            if (m.name.equals("<clinit>") && m.desc.equals("()V")) { clinit = m; break; }
        }
        if (clinit == null) {
            clinit = new MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null);
            clinit.instructions.add(new org.objectweb.asm.tree.InsnNode(Opcodes.RETURN));
            clinit.maxStack = 1;
            cn.methods.add(clinit);
        }
        org.objectweb.asm.tree.InsnList head = new org.objectweb.asm.tree.InsnList();
        head.add(new MethodInsnNode(Opcodes.INVOKESTATIC, NATIVE_LOADER, "load",
                "()V", false));
        clinit.instructions.insert(head);
        clinit.maxStack = Math.max(clinit.maxStack, 1);
    }

    /**
     * Opcodes the JNIC v3 interpreter has no dispatch-table entry for (see
     * {@code kbox_init_table()} in kbox_jnic_interp_v3.c). Everything else the
     * C interpreter handles natively. {@code LDC_W}/{@code LDC2_W} are absent on
     * purpose: the serializer normalises both to {@code LDC} (0x12) with a tagged
     * 16-bit CP operand, so they never appear in the serialised stream. The four
     * opcodes below are legacy control-flow forms that have no native handler and
     * whose encoding ({@code insnSize}/{@code writeInsn}) is not implemented, so a
     * method containing any of them is rejected and left to the Java obfuscator.
     */
    private static final Set<Integer> UNSUPPORTED_JNIC_OPCODES = new HashSet<>();
    static {
        UNSUPPORTED_JNIC_OPCODES.add(Opcodes.JSR);    // 0xA8
        UNSUPPORTED_JNIC_OPCODES.add(Opcodes.RET);    // 0xA9
        UNSUPPORTED_JNIC_OPCODES.add(0xC8);           // GOTO_W (not in ASM Opcodes)
        UNSUPPORTED_JNIC_OPCODES.add(0xC9);           // JSR_W  (not in ASM Opcodes)
        // INVOKEDYNAMIC: the interpreter has to leave native code, rebuild the
        // bootstrap arguments (boxing every primitive by hand), call back into
        // com.kbox.runtime.JnicIndy, then unbox the result. That round trip is by
        // far the most fragile path in the C interpreter and it is NOT worth
        // sinking: inside a 1.8.9 Forge client it produced a hard JVM crash —
        //   EXCEPTION_ACCESS_VIOLATION reading 0x0, native frames
        //   <injected.dll> -> jvm.dll, Java frame "<renamed>()Ljava/util/concurrent/Future;+0"
        // with the method reached straight from a Mixin handler on the game loop.
        // Lambda-heavy (invokedynamic) bodies stay ordinary Java instead; every
        // other protection still applies to them.
        UNSUPPORTED_JNIC_OPCODES.add(Opcodes.INVOKEDYNAMIC); // 0xBA
    }

    /**
     * Checks if a method contains bytecode instructions not supported by
     * the JNIC v3 interpreter. Returns the unsupported opcode name or null.
     *
     * <p>The C interpreter natively handles the full modern JVM instruction
     * set — including {@code TABLESWITCH}, {@code LOOKUPSWITCH},
     * {@code MULTIANEWARRAY}, {@code WIDE} (emitted by the serializer for
     * large local indices) and the exception table — so this guard only trips
     * on the legacy JSR/RET/GOTO_W/JSR_W forms.
     *
     * <p><b>KBX-NAT-16:</b> {@code INVOKEDYNAMIC} is <em>also rejected</em> (see
     * the whitelist above): the {@code JnicIndy} resolver path (leaving native
     * code, hand-boxing bootstrap arguments, calling back into Java) exists but
     * is unreachable by design — it produced a hard JVM crash
     * (EXCEPTION_ACCESS_VIOLATION) under a Mixin-heavy 1.8.9 Forge client.
     * Lambda-heavy bodies stay ordinary Java; every other protection still
     * applies to them. The JnicIndy machinery is retained dead code for a
     * possible re-enable with end-to-end validation (audit R3: this javadoc
     * previously advertised indy support, contradicting the whitelist).</p>
     */
    @SuppressWarnings("unchecked")
    static String checkUnsupportedInsns(MethodNode mn) {
        if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
            return "constructor/class initializer";
        }
        if (org.objectweb.asm.Type.getArgumentTypes(mn.desc).length > 32) {
            return "argument count > 32";
        }
        for (AbstractInsnNode insn = mn.instructions.getFirst(); insn != null; insn = insn.getNext()) {
            int op = insn.getOpcode();
            if (op < 0) continue; // labels / frames / line numbers
            if (UNSUPPORTED_JNIC_OPCODES.contains(op)) {
                return opcodeName(op);
            }
            // LDC of MethodType (asm Type, sort METHOD), MethodHandle (asm Handle)
            // or ConstantDynamic has no slot in the native sequential CP: the old
            // path silently fell through to tag=0/string-index-0, pushing a WRONG
            // object and corrupting the stack. Reject at selection time.
            if (op == Opcodes.LDC) {
                Object cst = ((LdcInsnNode) insn).cst;
                if (cst instanceof org.objectweb.asm.Handle) {
                    return "LDC MethodHandle constant";
                }
                if (cst instanceof org.objectweb.asm.ConstantDynamic) {
                    return "LDC ConstantDynamic constant";
                }
                if (cst instanceof org.objectweb.asm.Type
                        && ((org.objectweb.asm.Type) cst).getSort() == org.objectweb.asm.Type.METHOD) {
                    return "LDC MethodType constant";
                }
            }
        }
        return null;
    }

    private static String opcodeName(int op) {
        switch (op) {
            case Opcodes.JSR:    return "JSR";
            case Opcodes.RET:    return "RET";
            case 0xC8:           return "GOTO_W";
            case 0xC9:           return "JSR_W";
            default: return String.format("0x%02X", op);
        }
    }
}
