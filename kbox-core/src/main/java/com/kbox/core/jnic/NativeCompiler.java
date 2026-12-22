package com.kbox.core.jnic;

import com.kbox.core.log.KBoxLog;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Compiles a generated C source file into a shared library for the current
 * platform. Detects the C compiler in this order:
 * <ol>
 *   <li>User-configured {@code cc} (explicit)</li>
 *   <li>{@code CC} environment variable</li>
 *   <li>Auto-discovery: cl.exe (MSVC) on Windows, gcc/clang elsewhere</li>
 * </ol>
 *
 * Output file naming:
 * <ul>
 *   <li>Windows: {@code kbox_native.dll}</li>
 *   <li>Linux: {@code libkbox_native.so}</li>
 *   <li>macOS: {@code libkbox_native.dylib}</li>
 * </ul>
 *
 * JNI header include path is resolved from {@code JAVA_HOME}/include + the
 * platform subdirectory ({@code win32}, {@code linux}, {@code darwin}).
 */
public final class NativeCompiler {

    private static final String TAG = "native";

    /** Result of a compile attempt. {@code success=false} means the caller falls back. */
    public static final class Result {
        public final boolean success;
        public final Path library;
        public final String log;
        public Result(boolean success, Path library, String log) {
            this.success = success; this.library = library; this.log = log;
        }
    }

    private final String userCc;
    private final Path javaHome;

    public NativeCompiler(String userCc) {
        this.userCc = userCc;
        this.javaHome = Paths.get(System.getProperty("java.home")).getParent();
    }

    /**
     * 条目 74/75: build matrix. Compiles with the first working compiler from
     * {@link #compilerCandidates()} and falls back to the next one when a
     * toolchain rejects the source (different GCC/Clang/MSVC dialects), so a
     * build never dies just because the highest-priority compiler is broken.
     */
    public Result compile(Path cSource, Path outputDir, String libName) {
        List<String> candidates = compilerCandidates();
        if (candidates.isEmpty()) {
            return new Result(false, null,
                    "No C compiler found (set cc= in config or install gcc/clang/MSVC).");
        }
        Result last = null;
        for (String cc : candidates) {
            Result r = compileWith(cc, cSource, outputDir, libName);
            if (r.success) return r;
            last = r;
            KBoxLog.warn(TAG, "Compiler " + cc + " failed; trying next candidate");
        }
        return last != null ? last : new Result(false, null, "all compilers failed");
    }

    /** All usable compilers in priority order (user > env > auto-discovery). */
    private List<String> compilerCandidates() {
        List<String> out = new ArrayList<>();
        if (userCc != null && !userCc.isEmpty()) {
            out.add(userCc);
            return out;
        }
        String envCc = System.getenv("CC");
        if (envCc != null && !envCc.isEmpty()) {
            out.add(envCc);
            return out;
        }
        String[] cands = isWindows()
                ? new String[]{"cl.exe", "C:\\msys64\\mingw64\\bin\\gcc.exe",
                    "C:\\msys64\\mingw32\\bin\\gcc.exe",
                    "C:\\msys64\\clang64\\bin\\clang.exe",
                    "C:\\Program Files\\LLVM\\bin\\clang.exe",
                    "gcc.exe", "clang.exe", "clang-cl.exe"}
                : new String[]{"gcc", "clang", "cc"};
        for (String c : cands) {
            String resolved = findOnPath(c);
            if (resolved != null && !out.contains(c)) out.add(c);
        }
        return out;
    }

    // NAT-11: hardening flags shared by ALL native compile entry points — they
    // used to be hand-copied per entry and the sharded/multi paths silently
    // lost RELRO and the MSVC stack cookie.
    private static final String[] GCC_HARDEN_CFLAGS = {
            "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-fno-plt" };
    private static final String[] GCC_HARDEN_LDFLAGS = { "-Wl,-z,relro,-z,now" };
    private static final String[] MSVC_HARDEN_FLAGS = { "/GS", "/guard:cf" };

    private static boolean isMsvc(String cc) {
        String s = cc.toLowerCase(Locale.ROOT);
        return s.endsWith("cl.exe") || s.endsWith("cl");
    }

    /**
     * NAT-14: emits the K-OTP nativeSeed() export with the seed XOR-split into
     * three per-build random .rdata immediates, recombined in registers at
     * call time. A single 64-bit immediate previously sat in .rdata where one
     * disassembly pass extracted the whole JNIC bytecode-decryption key root.
     * The three constants are individually meaningless; the recombination
     * happens only in registers, so the product contains no contiguous seed.
     */
    private static void appendKotpSeedExport(StringBuilder out, long otpSeed) {
        java.util.concurrent.ThreadLocalRandom r = java.util.concurrent.ThreadLocalRandom.current();
        long c2 = r.nextLong();
        long c3 = r.nextLong();
        long c1 = otpSeed ^ c2 ^ c3;   // s = c1 ^ c2 ^ c3
        out.append("/* === K-OTP native build seed (one-time-program key root). === */\n");
        out.append("JNIEXPORT jlong JNICALL Java_com_kbox_runtime_KotpRuntime_nativeSeed\n");
        out.append("    (JNIEnv* env, jclass cls) {\n");
        out.append("  (void)env; (void)cls;\n");
        out.append("  const uint64_t _p1 = 0x").append(String.format("%016x", c1)).append("ULL;\n");
        out.append("  const uint64_t _p2 = 0x").append(String.format("%016x", c2)).append("ULL;\n");
        out.append("  const uint64_t _p3 = 0x").append(String.format("%016x", c3)).append("ULL;\n");
        out.append("  uint64_t s = (_p1 ^ _p2) ^ _p3;\n");
        out.append("  return (jlong)(s ^ (s >> 33) ^ 0xA24BAED4963EE407ULL);\n");
        out.append("}\n\n");
    }

    private Result compileWith(String cc, Path cSource, Path outputDir, String libName) {
        // NAT-16: on Windows, GCC's CRT receives argv in the active ANSI code page,
        // so a workspace path containing CJK characters is mangled into '?' and
        // gcc fails with "can't create ... No such file or directory". Stage every
        // compiler input/output in an ASCII-only temp directory, then copy the
        // produced library back to outputDir. Paths without non-ASCII characters
        // are passed through unchanged (zero overhead for ASCII-only workspaces).
        Path libOut = outputDir.resolve(libFileName(libName));
        boolean stage = needsAsciiStage(cSource, outputDir);
        Path stageDir = null;
        Path stageSrc = cSource;
        Path stageLib = libOut;
        try {
            if (stage) {
                stageDir = createAsciiStageDir();
                stageSrc = stageDir.resolve("source.c");
                Files.copy(cSource, stageSrc, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                // Preserve sibling C headers/sources needed by quote includes
                // (kbox_bf_loader.c #includes "kbox_reflect_loader.c").  The
                // compiler receives an ASCII-only staged path when the workspace
                // itself contains CJK or other non-ASCII characters.
                Path srcParent = cSource.toAbsolutePath().getParent();
                if (srcParent != null && Files.isDirectory(srcParent)) {
                    try (java.util.stream.Stream<Path> siblings = Files.list(srcParent)) {
                        for (Path sibling : siblings.collect(java.util.stream.Collectors.toList())) {
                            if (!Files.isRegularFile(sibling)) continue;
                            String name = sibling.getFileName().toString();
                            if (name.equals(cSource.getFileName().toString())) continue;
                            String lower = name.toLowerCase(Locale.ROOT);
                            if (lower.endsWith(".c") || lower.endsWith(".h")) {
                                Files.copy(sibling, stageDir.resolve(name),
                                        java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                            }
                        }
                    }
                }
                stageLib = stageDir.resolve(libFileName(libName));
            }
        } catch (IOException e) {
            return new Result(false, null, "Compile staging failed: " + e);
        }
        try {
            List<String> cmd = new ArrayList<>();
            cmd.add(cc);
            cmd.add("-shared");
            cmd.add("-fPIC");              // ignored by MSVC; harmless on gcc/clang
            cmd.add("-fvisibility=hidden"); // hide non-JNIEXPORT symbols (only JNI_OnLoad exported)
            cmd.add("-s");                 // strip .symtab: no static identifier names (leaks KBOX_* table names)
            cmd.add("-O1");                // -O1 vs -O2: ~2-3x faster gcc, ~same interpreter throughput
            // 条目 73: LLVM/GCC-level hardening. Stack protector keeps the
            // interpreter's dispatch frames intact under smash attempts, FORTIFY
            // turns unchecked libc calls into checked ones, and -fno-plt removes
            // the PLT indirection that hooking tools patch first.
            if (!isMsvc(cc)) {
                for (String f : GCC_HARDEN_CFLAGS) cmd.add(f);
            }
            cmd.add("-I"); cmd.add(normalizeJdkInclude());
            String plat = platformInclude();
            if (plat != null) {
                Path p = Paths.get(normalizeJdkInclude()).resolve(plat);
                cmd.add("-I"); cmd.add(p.toString());
            }
            // MSVC uses different syntax; detect and switch.
            if (isMsvc(cc)) {
                cmd.clear();
                cmd.add(cc);
                cmd.add("/LD");                 // build DLL
                cmd.add("/O1");                 // /O2 was the JNIC gcc bottleneck; /O1 keeps interp throughput
                for (String f : MSVC_HARDEN_FLAGS) cmd.add(f);   // stack cookie + CFG
                cmd.add("/I"); cmd.add(normalizeJdkInclude());
                if (plat != null) cmd.add("/I:" + normalizeJdkInclude() + "/" + plat);
                cmd.add(stageSrc.toString());
                cmd.add("/Fe:" + stageLib.toString());
            } else {
                // ELF-only link hardening: RELRO + immediate binding removes the
                // writable GOT window used by PLT/GOT hijack hooks.
                if (!isWindows()) {
                    for (String f : GCC_HARDEN_LDFLAGS) cmd.add(f);
                }
                cmd.add("-o"); cmd.add(stageLib.toString());
                cmd.add(stageSrc.toString());
            }
            KBoxLog.info(TAG, "Compiling native lib: " + String.join(" ", cmd));
            try {
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                enrichPath(pb, cc);
                Process p = pb.start();
                // Consume output in background thread to avoid pipe deadlock.
                java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
                Thread drainer = new Thread(() -> {
                    try {
                        drain(p.getInputStream(), outBuf);
                    } catch (IOException ignored) {}
                });
                drainer.start();
                int code = p.waitFor();
                drainer.join(5000);
                String out = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
                if (code == 0 && Files.exists(stageLib)) {
                    if (stage) {
                        Files.copy(stageLib, libOut, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                        cleanupStage(stageDir);
                    }
                    KBoxLog.info(TAG, "Native lib built: " + libOut);
                    return new Result(true, libOut, out);
                }
                return new Result(false, null, out);
            } catch (IOException | InterruptedException e) {
                return new Result(false, null, "Compile failed: " + e);
            }
        } finally {
            if (stageDir != null) cleanupStage(stageDir);
        }
    }

    /** True when a compiler-visible path contains characters outside US-ASCII. */
    private static boolean hasNonAscii(Path p) {
        String s = p.toAbsolutePath().toString();
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7F) return true;
        }
        return false;
    }

    private static boolean needsAsciiStage(Path cSource, Path outputDir) {
        if (!isWindows()) return false;
        return hasNonAscii(cSource) || hasNonAscii(outputDir);
    }

    /** Creates a private ASCII scratch dir under java.io.tmpdir (falls back to C:\\Windows\\Temp). */
    private static Path createAsciiStageDir() throws IOException {
        List<Path> bases = new ArrayList<>();
        String tmp = System.getProperty("java.io.tmpdir");
        if (tmp != null) bases.add(Paths.get(tmp));
        if (isWindows()) {
            String wt = System.getenv("WINDIR");
            if (wt != null) bases.add(Paths.get(wt).resolve("Temp"));
        }
        for (Path base : bases) {
            if (base == null || hasNonAscii(base)) continue;
            try {
                if (!Files.isDirectory(base)) Files.createDirectories(base);
                Path d = Files.createTempDirectory(base, "kboxcc_");
                if (!hasNonAscii(d)) return d;
            } catch (IOException ignored) {}
        }
        throw new IOException("no ASCII-safe temp directory available for native compile");
    }

    private static void cleanupStage(Path stageDir) {
        cleanupStageDir(stageDir);
    }



    /** Recursively deletes an ASCII stage directory (sources + objects + library). */
    private static void cleanupStageDir(Path dir) {
        if (dir == null) return;
        try {
            if (Files.isDirectory(dir)) {
                try (java.util.stream.Stream<Path> s = Files.list(dir)) {
                    for (Path p : s.collect(java.util.stream.Collectors.toList())) {
                        Files.deleteIfExists(p);
                    }
                }
            }
            Files.deleteIfExists(dir);
        } catch (Exception ignored) {}
    }

    /** Selects a compiler: user config > env > auto-discover. */
    private String pickCompiler() {
        List<String> c = compilerCandidates();
        return c.isEmpty() ? null : c.get(0);
    }

    private String findOnPath(String exe) {
        String path = System.getenv("PATH");
        if (path == null) return null;
        for (String dir : path.split(isWindows() ? ";" : ":")) {
            if (dir.isEmpty()) continue;
            try {
                Path p = Paths.get(dir).resolve(exe);
                if (Files.exists(p)) return p.toString();
            } catch (Exception ignored) {}
        }
        return null;
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private static String normalizeJdkInclude() {
        // Prefer JAVA_HOME (a full JDK ships jni.h; some JREs do not), then the
        // running JVM's java.home, then java.home's parent. Verify the platform
        // subdir (win32/darwin/linux) exists so the returned path always works.
        String[] candidates = {
                System.getenv("JAVA_HOME"),
                System.getProperty("java.home"),
        };
        String plat = platformInclude();
        for (String h : candidates) {
            if (h == null || h.isEmpty()) continue;
            java.nio.file.Path inc = java.nio.file.Paths.get(h).resolve("include");
            if (java.nio.file.Files.isDirectory(inc)) return inc.toString();
            // JRE layout: java.home/lib vs JDK layout: $JAVA_HOME.
            if (java.nio.file.Files.isDirectory(inc.resolve(plat))) return inc.toString();
        }
        java.nio.file.Path jh = java.nio.file.Paths.get(System.getProperty("java.home"));
        java.nio.file.Path inc = jh.resolve("include");
        if (java.nio.file.Files.isDirectory(inc)) return inc.toString();
        java.nio.file.Path parent = jh.getParent();
        if (parent != null) {
            inc = parent.resolve("include");
            if (java.nio.file.Files.isDirectory(inc)) return inc.toString();
        }
        return jh.resolve("include").toString();
    }

    private static String platformInclude() {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) return "win32";
        if (os.contains("mac") || os.contains("darwin")) return "darwin";
        if (os.contains("nux") || os.contains("nix")) return "linux";
        return null;
    }

    private static String libFileName(String base) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) return base + ".dll";
        if (os.contains("mac") || os.contains("darwin")) return "lib" + base + ".dylib";
        return "lib" + base + ".so";
    }

    /** Escapes backslash and double-quote for embedding in a C string literal. */
    private static String escapeC(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 4);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\') sb.append("\\\\");
            else if (c == '"') sb.append("\\\"");
            else sb.append(c);
        }
        return sb.toString();
    }

    /** Java-8-safe {@code InputStream.transferTo(OutputStream)} replacement. */
    private static void drain(InputStream in, java.io.ByteArrayOutputStream out) throws IOException {
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
    }

    /** Java-8-safe {@code InputStream.readAllBytes()} replacement. */
    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
        drain(in, bo);
        return bo.toByteArray();
    }

    /**
     * Assembles C source for interpreter-based stubs (no JNI_OnLoad needed —
     * the interpreter is linked directly). Each stub is a self-contained C
     * function with its bytecode and CP arrays baked in.
     *
     * @param classMethodCounts owner class (internal, '/'-separated) -> method
     *        name -> number of methods with that name in the class. The JVM
     *        resolves a native method's JNI symbol by the SHORT name when the
     *        method name is unique in its class, and by the LONG name
     *        ({@code __} + JNI-mangled argument list) when the class overloads
     *        it. The count must therefore cover every method of the class
     *        (translated or not) so the emitted export symbol always matches
     *        what the VM looks up.
     */
    public static String assembleInterpSource(List<JniBytecodeInterp.InterpFn> fns,
                                              java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts) {
        return assembleInterpSource(fns, classMethodCounts, 0L, 3);
    }

    /**
     * @param otpSeed K-OTP 原生种子（0 = 不生成）。非 0 时额外导出
     *                {@code Java_com_kbox_runtime_KotpRuntime_nativeSeed}，并在
     *                {@code registerNatives0} 中把它绑定到
     *                {@code com.kbox.runtime.KotpRuntime.nativeSeed()J}。种子以
     *                XOR 三段拆分形式存在于该原生库内（库本身还会被 KBNL +
     *                kboXShield 加壳），重组仅在寄存器中瞬时完成，产物中不含
     *                连续的 64 位种子立即数（NAT-14）。
     */
    public static String assembleInterpSource(List<JniBytecodeInterp.InterpFn> fns,
                                              java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts,
                                              long otpSeed) {
        return assembleInterpSource(fns, classMethodCounts, otpSeed, 3);
    }

    public static String assembleInterpSource(List<JniBytecodeInterp.InterpFn> fns,
                                              java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts,
                                              long otpSeed, int isa) {
        requireInterpIsa(isa);
        StringBuilder sb = new StringBuilder();
        appendInterpHeader(sb, isa);
        for (JniBytecodeInterp.InterpFn fn : fns) {
            sb.append(fn.cBody).append("\n");
        }

        // Group by javaClass.
        java.util.Map<String, java.util.List<JniBytecodeInterp.InterpFn>> byClass = new java.util.LinkedHashMap<>();
        for (JniBytecodeInterp.InterpFn f : fns) {
            byClass.computeIfAbsent(f.javaClass, k -> new java.util.ArrayList<>()).add(f);
        }

        // === JNI_OnLoad: minimal. ===
        sb.append("\n/* === JNI_OnLoad: minimal. === */\n");
        sb.append("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {\n");
        sb.append("  (void)reserved;\n");
        sb.append("  return JNI_VERSION_1_8;\n");
        sb.append("}\n\n");

        // === Java-side RegisterNatives entry point. ===
        // Called from ResourceGuardClassLoader after the JNIC class is loaded.
        if (otpSeed != 0L) {
            // Forward declaration: registerNatives0 references this export below.
            sb.append("JNIEXPORT jlong JNICALL Java_com_kbox_runtime_KotpRuntime_nativeSeed(JNIEnv*, jclass);\n\n");
        }
        sb.append("/* === registerNatives0 (called from Java). === */\n");
        sb.append("JNIEXPORT void JNICALL Java_com_kbox_runtime_NativeLoader_registerNatives0\n");
        sb.append("    (JNIEnv* env, jclass loaderClass, jclass targetClass) {\n");
        sb.append("  (void)loaderClass;\n");
        sb.append("  char _targetName[512] = {0};\n");
        sb.append("  {\n");
        sb.append("    jclass _clsCls = (*env)->GetObjectClass(env, targetClass);\n");
        sb.append("    jmethodID _nm = _clsCls ? (*env)->GetMethodID(env, _clsCls, \"getName\", \"()Ljava/lang/String;\") : NULL;\n");
        sb.append("    jstring _ns = _nm ? (jstring)(*env)->CallObjectMethod(env, targetClass, _nm) : NULL;\n");
        sb.append("    const char* _c = _ns ? (*env)->GetStringUTFChars(env, _ns, NULL) : NULL;\n");
        sb.append("    if (_c) { strncpy(_targetName, _c, sizeof(_targetName)-1); (*env)->ReleaseStringUTFChars(env, _ns, _c); }\n");
        sb.append("    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
        sb.append("  }\n");
        int regIdx = 0;
        for (java.util.Map.Entry<String, java.util.List<JniBytecodeInterp.InterpFn>> e : byClass.entrySet()) {
            java.util.List<JniBytecodeInterp.InterpFn> group = e.getValue();
            String dotted = e.getKey().replace('/', '.');
            sb.append("  static JNINativeMethod _methods").append(regIdx).append("[] = {\n");
            for (JniBytecodeInterp.InterpFn f : group) {
                sb.append("    { \"").append(escapeC(f.javaName)).append("\", \"")
                        .append(escapeC(f.javaDesc)).append("\", (void*)").append(f.symbol).append(" },\n");
            }
            sb.append("  };\n");
            sb.append("  if (strcmp(_targetName, \"").append(escapeC(dotted)).append("\") == 0) {\n");
            sb.append("    if ((*env)->RegisterNatives(env, targetClass, _methods").append(regIdx)
                    .append(", ").append(group.size()).append(") != 0) {\n");
            sb.append("      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
            sb.append("    }\n");
            sb.append("  }\n");
            regIdx++;
        }
        if (otpSeed != 0L) {
            // K-OTP: bind nativeSeed() on com.kbox.runtime.KotpRuntime through the
            // same RegisterNatives path used for app classes — works for classes
            // defined by the guard / BF loader, unlike loader-scoped JNI lookup.
            sb.append("  static JNINativeMethod _methodsKotp[] = {\n");
            sb.append("    { \"nativeSeed\", \"()J\", (void*)Java_com_kbox_runtime_KotpRuntime_nativeSeed },\n");
            sb.append("  };\n");
            sb.append("  if (strcmp(_targetName, \"com.kbox.runtime.KotpRuntime\") == 0) {\n");
            sb.append("    if ((*env)->RegisterNatives(env, targetClass, _methodsKotp, 1) != 0) {\n");
            sb.append("      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
            sb.append("    }\n");
            sb.append("  }\n");
        }
        sb.append("}\n\n");

        if (otpSeed != 0L) {
            // The K-OTP seed root lives only inside the packed native image;
            // it is XOR-split into per-build random segments (NAT-14) so a
            // single .rdata immediate no longer yields the key offline.
            appendKotpSeedExport(sb, otpSeed);
        }

        // === JNI-named exports with correct parameter types. ===
        // The JVM validates declared JNI parameter types against the Java signature.
        // Using 'jobject' for arrays causes "Non-array passed to JNI array operations"
        // crashes; we must emit 'jobjectArray' for any array descriptor.
        sb.append("/* === JNI-named exports (correct param types). === */\n");
        for (JniBytecodeInterp.InterpFn fn : fns) {
            // JNI-named export. The JVM resolves a native method by the SHORT
            // name `Java_pkg_Cls_meth` when the class has no other method with
            // the same name, and by the LONG name (`__` + JNI-mangled argument
            // list) when the name is overloaded. Emit the exact symbol the VM
            // looks up for this method. (RegisterNatives0, the primary path for
            // guard-loader products, is unaffected — it binds the opaque
            // interpreter stub symbols directly.) Overloaded methods (same
            // name, different desc) would collide on the bare symbol and fail
            // gcc with "redefinition/conflicting types", which is why the
            // long name is mandatory for them.
            boolean overloaded = false;
            java.util.Map<String, Integer> nameCounts = classMethodCounts.get(fn.javaClass);
            if (nameCounts != null && nameCounts.getOrDefault(fn.javaName, 0) > 1) {
                overloaded = true;
            }
            String shortSym = "Java_" + mangleJni(fn.javaClass) + "_" + mangleJni(fn.javaName);
            String longSym = shortSym + jniSigSuffix(fn.javaDesc);
            String bodySym = overloaded ? longSym : shortSym;
            // KBX-NAT-02: forward the JVM-provided 2nd argument instead of NULL.
            // Via dynamic JNI lookup the JVM passes the receiver (jobject) for
            // instance methods and the declaring jclass for static methods —
            // exactly what the interpreter stub expects in _recv for each case
            // (owner anchor via GetObjectClass / (jclass) cast, and locals[0]
            // for instance methods). Forwarding NULL crashed instance methods
            // (GetObjectClass(env,NULL) → NULL owner) and broke static-method
            // class resolution in plain-launch / third-party-loader products.
            String secondParam = fn.isStatic ? "jclass cls" : "jobject cls";
            StringBuilder cParams = new StringBuilder("JNIEnv* env, ").append(secondParam);
            StringBuilder callArgs = new StringBuilder("env, ").append(fn.isStatic ? "cls" : "(jobject)cls");
            int argIdx = 0;
            if (fn.javaDesc != null && fn.javaDesc.startsWith("(")) {
                int endIdx = fn.javaDesc.indexOf(')');
                for (int i = 1; i < endIdx; ) {
                    char ch = fn.javaDesc.charAt(i);
                    if (ch == '[') {
                        // Array type — emit jobjectArray regardless of nesting/element.
                        cParams.append(", jobjectArray a").append(argIdx);
                        // Skip all '[' and the element type.
                        while (i < endIdx && fn.javaDesc.charAt(i) == '[') i++;
                        if (i < endIdx && fn.javaDesc.charAt(i) == 'L') {
                            while (i < endIdx && fn.javaDesc.charAt(i) != ';') i++;
                        }
                        i++; // skip element type char or ';'
                    } else if (ch == 'L') {
                        // Object type.
                        cParams.append(", jobject a").append(argIdx);
                        while (i < endIdx && fn.javaDesc.charAt(i) != ';') i++;
                        i++; // skip ';'
                    } else {
                        // Primitive.
                        if (ch == 'Z') cParams.append(", jboolean a").append(argIdx);
                        else if (ch == 'B') cParams.append(", jbyte a").append(argIdx);
                        else if (ch == 'C') cParams.append(", jchar a").append(argIdx);
                        else if (ch == 'S') cParams.append(", jshort a").append(argIdx);
                        else if (ch == 'I') cParams.append(", jint a").append(argIdx);
                        else if (ch == 'J') cParams.append(", jlong a").append(argIdx);
                        else if (ch == 'F') cParams.append(", jfloat a").append(argIdx);
                        else if (ch == 'D') cParams.append(", jdouble a").append(argIdx);
                        else cParams.append(", jobject a").append(argIdx);
                        i++;
                    }
                    // The interpreter stub (`<symbol>`) declares each parameter with its
                    // JVM-matching C type (jobject for object/array, jint/jlong/... for
                    // primitives). Cast each argument to THAT type so primitives are not
                    // widened to a pointer (which would corrupt the primitive value and
                    // fail to compile with -Wint-conversion).
                    callArgs.append(", (").append(cArgType(fn.javaDesc, argIdx)).append(")a").append(argIdx);
                    argIdx++;
                }
            }
            String returnPart = fn.javaDesc.substring(fn.javaDesc.indexOf(')') + 1);
            // The interpreter stub stores all 32-bit primitives in a jint slot and
            // declares its C return type accordingly (jint for I/Z/B/C/S). Keep the
            // export's declared return type identical to the stub so the direct
            // `return fn.symbol(...)` compiles without -Wint-conversion (the JNI
            // descriptor string determines the true JVM signature at registration).
            String retC;
            if ("V".equals(returnPart)) retC = "void";
            else if ("I".equals(returnPart) || "Z".equals(returnPart)
                    || "B".equals(returnPart) || "C".equals(returnPart)
                    || "S".equals(returnPart)) retC = "jint";
            else if ("J".equals(returnPart)) retC = "jlong";
            else if ("F".equals(returnPart)) retC = "jfloat";
            else if ("D".equals(returnPart)) retC = "jdouble";
            else retC = "jobject";
            emitJniExport(sb, retC, bodySym, cParams.toString(), callArgs.toString(), returnPart, fn.symbol);
            // Extra symbols so either lookup style resolves:
            //   - non-overloaded: the VM uses the short name, but a long-name
            //     wrapper keeps overload-style lookups working too.
            //   - overloaded no-arg: the long name is the bare symbol; some VMs
            //     append `__` with an empty argument list, so cover that too.
            if (!overloaded) {
                if (!longSym.equals(shortSym)) {
                    emitJniWrapper(sb, retC, longSym, cParams.toString(), callArgs.toString(), shortSym, returnPart);
                }
            } else if (jniSigSuffix(fn.javaDesc).isEmpty()) {
                emitJniWrapper(sb, retC, shortSym + "__", cParams.toString(), callArgs.toString(), shortSym, returnPart);
            }
        }
        sb.append("\n");
        return sb.toString();
    }

    /** Common include block + interpreter forward-declaration for JNIC C files. */
    private static void appendInterpHeader(StringBuilder sb) {
        appendInterpHeader(sb, 3);
    }

    private static void requireInterpIsa(int isa) {
        if (isa != 3 && isa != 4) {
            throw new IllegalArgumentException("Unsupported JNIC ISA version " + isa
                    + " (supported: 3, 4)");
        }
    }

    private static void appendInterpHeader(StringBuilder sb, int isa) {
        requireInterpIsa(isa);
        sb.append("/* KBox-JNIC interpreter-based stubs. Do not edit. */\n");
        sb.append("#include <jni.h>\n");
        sb.append("#include <stdint.h>\n");
        sb.append("#include <stdlib.h>\n");
        sb.append("#include <string.h>\n");
        sb.append("#include <stdio.h>\n");
        // <math.h> supplies the NAN / INFINITY macros used by generated hex-float
        // and special-value constant arrays (NaN, +-Infinity LDC constants).
        sb.append("#include <math.h>\n");
        // NAT-09: generated stubs spin with sched_yield() while another thread
        // runs the one-time CP initialization (POSIX only; Windows uses Sleep).
        sb.append("#if !defined(_WIN32)\n#include <sched.h>\n#else\n#include <windows.h>\n#include <intrin.h>\n#endif\n");
        sb.append("#ifdef _MSC_VER\n#define KBOX_ALIGNED(x) __declspec(align(x))\n#else\n#define KBOX_ALIGNED(x) __attribute__((aligned(x)))\n#endif\n\n");
        // Forward-declare the selected JNIC interpreter ABI.
        sb.append("typedef union KBOX_ALIGNED(8) { jint i; jlong j; jlong l; jfloat f; jdouble d; jobject o; void* ptr; } kbox_slot_t;\n");
        sb.append("typedef kbox_slot_t kbox_value_t;\n");
        sb.append("typedef struct KBOX_ALIGNED(8) { uint8_t tag; uint8_t raw_slots; uint16_t reserved; kbox_slot_t value; } kbox_arg_t;\n");
        sb.append("typedef struct KBOX_ALIGNED(8) { uint8_t status; uint8_t tag; uint16_t reserved; kbox_slot_t value; } kbox_v4_result_t;\n");
        if (isa == 3) {
            sb.append("kbox_value_t kbox_jvm_interp_v3(JNIEnv*, jobject, const unsigned char*, int, void**, int, int, uint8_t*);\n\n");
        } else {
            sb.append("kbox_v4_result_t kbox_jvm_interp_v4(JNIEnv*, jobject, int, const unsigned char*, int, void**, const kbox_arg_t*, int, int, int, uint8_t*);\n\n");
        }
        // Class resolution that matches JVM semantics (lc/invoke use the
        // declaring class's loader first; a mention of an absent class must not
        // fail a method that never executes that branch). Generated array/
        // method-id stubs call this, and the sharded build compiles every part
        // as a SEPARATE translation unit — so the helper must live in this
        // common header block, not only in the interpreter source.
        sb.append("static jclass kbox_find_class(JNIEnv* env, jclass owner, const char* internal) {\n");
        sb.append("  jclass c = (*env)->FindClass(env, internal);\n");
        sb.append("  if (c) return c;\n");
        sb.append("  if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
        sb.append("  if (!owner) return NULL;\n");
        sb.append("  char buf[1024];\n");
        sb.append("  size_t n = strlen(internal);\n");
        sb.append("  if (n >= sizeof(buf)) return NULL;\n");
        sb.append("  for (size_t i = 0; i <= n; i++) buf[i] = (internal[i] == '/') ? '.' : internal[i];\n");
        sb.append("  jclass cc = (*env)->FindClass(env, \"java/lang/Class\");\n");
        sb.append("  if (!cc) { (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("  jmethodID gcl = (*env)->GetMethodID(env, cc, \"getClassLoader\", \"()Ljava/lang/ClassLoader;\");\n");
        sb.append("  jmethodID fn  = (*env)->GetStaticMethodID(env, cc, \"forName\",\n");
        sb.append("                      \"(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;\");\n");
        sb.append("  if (!gcl || !fn) { (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("  jobject loader = (*env)->CallObjectMethod(env, owner, gcl);\n");
        sb.append("  if ((*env)->ExceptionCheck(env)) { (*env)->ExceptionClear(env); return NULL; }\n");
        sb.append("  jstring nm = (*env)->NewStringUTF(env, buf);\n");
        sb.append("  jclass r = (jclass)(*env)->CallStaticObjectMethod(env, cc, fn, nm, JNI_FALSE, loader);\n");
        sb.append("  if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
        sb.append("  return r;\n");
        sb.append("}\n\n");
    }

    /**
     * Sharded variant of {@link #assembleInterpSource}: splits the interpreter
     * stubs into {@code shards} independent C files (plus one main file holding
     * {@code JNI_OnLoad} + {@code registerNatives0}). Each shard compiles in its
     * own gcc process, so the JNIC stage scales across cores instead of gcc
     * chewing on one giant file sequentially.
     *
     * <p>The main file declares one {@code void kbox_register_partN(JNIEnv*, jclass,
     * const char* _targetName)} per shard; {@code registerNatives0} resolves the
     * target class name once and fans out to every part, each of which matches its
     * own class groups (same {@code strcmp} logic as the monolithic source). Stub
     * functions stay {@code static} inside their shard; part functions are
     * non-static but never JNIEXPORTed, so {@code -fvisibility=hidden} keeps them
     * out of the dynamic symbol table.
     *
     * @return shards + 1 sources; index 0 is the main file, 1..shards the parts.
     */
    public static java.util.List<String> assembleInterpSourceSharded(
            List<JniBytecodeInterp.InterpFn> fns,
            java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts,
            int shards) {
        return assembleInterpSourceSharded(fns, classMethodCounts, shards, 0L, 3);
    }

    public static java.util.List<String> assembleInterpSourceSharded(
            List<JniBytecodeInterp.InterpFn> fns,
            java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts,
            int shards, long otpSeed) {
        return assembleInterpSourceSharded(fns, classMethodCounts, shards, otpSeed, 3);
    }

    public static java.util.List<String> assembleInterpSourceSharded(
            List<JniBytecodeInterp.InterpFn> fns,
            java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts,
            int shards, long otpSeed, int isa) {
        requireInterpIsa(isa);
        if (shards <= 1) {
            return java.util.Collections.singletonList(
                    assembleInterpSource(fns, classMethodCounts, otpSeed, isa));
        }
        shards = Math.min(shards, Math.max(1, fns.size()));
        // Deterministic round-robin split (build-reproducible).
        @SuppressWarnings("unchecked")
        java.util.List<JniBytecodeInterp.InterpFn>[] groups = new java.util.List[shards];
        for (int i = 0; i < shards; i++) groups[i] = new java.util.ArrayList<>();
        for (int i = 0; i < fns.size(); i++) groups[i % shards].add(fns.get(i));

        java.util.List<String> out = new java.util.ArrayList<>();
        // ---- Main file: header + part decls + JNI_OnLoad + registerNatives0. ----
        StringBuilder main = new StringBuilder();
        appendInterpHeader(main, isa);
        main.append("void kbox_register_part0(JNIEnv*, jclass, const char*);\n");
        for (int i = 1; i < shards; i++) {
            main.append("void kbox_register_part").append(i).append("(JNIEnv*, jclass, const char*);\n");
        }
        main.append("\n/* === JNI_OnLoad: minimal. === */\n");
        main.append("JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {\n");
        main.append("  (void)reserved;\n");
        main.append("  return JNI_VERSION_1_8;\n");
        main.append("}\n\n");
        main.append("/* === registerNatives0 (called from Java). === */\n");
        if (otpSeed != 0L) {
            main.append("JNIEXPORT jlong JNICALL Java_com_kbox_runtime_KotpRuntime_nativeSeed(JNIEnv*, jclass);\n\n");
        }
        main.append("JNIEXPORT void JNICALL Java_com_kbox_runtime_NativeLoader_registerNatives0\n");
        main.append("    (JNIEnv* env, jclass loaderClass, jclass targetClass) {\n");
        main.append("  (void)loaderClass;\n");
        main.append("  char _targetName[512] = {0};\n");
        main.append("  {\n");
        main.append("    jclass _clsCls = (*env)->GetObjectClass(env, targetClass);\n");
        main.append("    jmethodID _nm = _clsCls ? (*env)->GetMethodID(env, _clsCls, \"getName\", \"()Ljava/lang/String;\") : NULL;\n");
        main.append("    jstring _ns = _nm ? (jstring)(*env)->CallObjectMethod(env, targetClass, _nm) : NULL;\n");
        main.append("    const char* _c = _ns ? (*env)->GetStringUTFChars(env, _ns, NULL) : NULL;\n");
        main.append("    if (_c) { strncpy(_targetName, _c, sizeof(_targetName)-1); (*env)->ReleaseStringUTFChars(env, _ns, _c); }\n");
        main.append("    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
        main.append("  }\n");
        for (int i = 0; i < shards; i++) {
            main.append("  kbox_register_part").append(i).append("(env, targetClass, _targetName);\n");
        }
        if (otpSeed != 0L) {
            main.append("  static JNINativeMethod _methodsKotp[] = {\n");
            main.append("    { \"nativeSeed\", \"()J\", (void*)Java_com_kbox_runtime_KotpRuntime_nativeSeed },\n");
            main.append("  };\n");
            main.append("  if (strcmp(_targetName, \"com.kbox.runtime.KotpRuntime\") == 0) {\n");
            main.append("    if ((*env)->RegisterNatives(env, targetClass, _methodsKotp, 1) != 0) {\n");
            main.append("      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
            main.append("    }\n");
            main.append("  }\n");
        }
        main.append("}\n\n");
        if (otpSeed != 0L) {
            appendKotpSeedExport(main, otpSeed);
        }
        out.add(main.toString());

        // ---- Shard files: header + stubs + part register + JNI-named exports. ----
        for (int i = 0; i < shards; i++) {
            StringBuilder sb = new StringBuilder();
            appendInterpHeader(sb, isa);
            for (JniBytecodeInterp.InterpFn fn : groups[i]) {
                sb.append(fn.cBody).append("\n");
            }
            // Group this shard's fns by class and emit the part register fn.
            java.util.Map<String, java.util.List<JniBytecodeInterp.InterpFn>> byClass = new java.util.LinkedHashMap<>();
            for (JniBytecodeInterp.InterpFn f : groups[i]) {
                byClass.computeIfAbsent(f.javaClass, k -> new java.util.ArrayList<>()).add(f);
            }
            sb.append("void kbox_register_part").append(i).append("(JNIEnv* env, jclass targetClass, const char* _targetName) {\n");
            int regIdx = 0;
            for (java.util.Map.Entry<String, java.util.List<JniBytecodeInterp.InterpFn>> e : byClass.entrySet()) {
                java.util.List<JniBytecodeInterp.InterpFn> group = e.getValue();
                String dotted = e.getKey().replace('/', '.');
                sb.append("  static JNINativeMethod _m").append(regIdx).append("[] = {\n");
                for (JniBytecodeInterp.InterpFn f : group) {
                    sb.append("    { \"").append(escapeC(f.javaName)).append("\", \"")
                            .append(escapeC(f.javaDesc)).append("\", (void*)").append(f.symbol).append(" },\n");
                }
                sb.append("  };\n");
                sb.append("  if (strcmp(_targetName, \"").append(escapeC(dotted)).append("\") == 0) {\n");
                sb.append("    if ((*env)->RegisterNatives(env, targetClass, _m").append(regIdx)
                        .append(", ").append(group.size()).append(") != 0) {\n");
                sb.append("      if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);\n");
                sb.append("    }\n");
                sb.append("  }\n");
                regIdx++;
            }
            sb.append("}\n\n");
            // JNI-named exports for this shard (identical logic to the monolithic path).
            sb.append("/* === JNI-named exports (correct param types). === */\n");
            for (JniBytecodeInterp.InterpFn fn : groups[i]) {
                emitShardExport(sb, fn, classMethodCounts);
            }
            sb.append("\n");
            out.add(sb.toString());
        }
        return out;
    }

    /** Emits the JNI-named export (+ long-name wrapper) for one interp fn. */
    private static void emitShardExport(StringBuilder sb, JniBytecodeInterp.InterpFn fn,
                                        java.util.Map<String, java.util.Map<String, Integer>> classMethodCounts) {
        boolean overloaded = false;
        java.util.Map<String, Integer> nameCounts = classMethodCounts.get(fn.javaClass);
        if (nameCounts != null && nameCounts.getOrDefault(fn.javaName, 0) > 1) {
            overloaded = true;
        }
        String shortSym = "Java_" + mangleJni(fn.javaClass) + "_" + mangleJni(fn.javaName);
        String longSym = shortSym + jniSigSuffix(fn.javaDesc);
        String bodySym = overloaded ? longSym : shortSym;
        String secondParam = fn.isStatic ? "jclass cls" : "jobject cls";
        StringBuilder cParams = new StringBuilder("JNIEnv* env, ").append(secondParam);
        StringBuilder callArgs = new StringBuilder("env, ").append(fn.isStatic ? "cls" : "(jobject)cls");
        int argIdx = 0;
        if (fn.javaDesc != null && fn.javaDesc.startsWith("(")) {
            int endIdx = fn.javaDesc.indexOf(')');
            for (int i = 1; i < endIdx; ) {
                char ch = fn.javaDesc.charAt(i);
                if (ch == '[') {
                    cParams.append(", jobjectArray a").append(argIdx);
                    while (i < endIdx && fn.javaDesc.charAt(i) == '[') i++;
                    if (i < endIdx && fn.javaDesc.charAt(i) == 'L') {
                        while (i < endIdx && fn.javaDesc.charAt(i) != ';') i++;
                    }
                    i++;
                } else if (ch == 'L') {
                    cParams.append(", jobject a").append(argIdx);
                    while (i < endIdx && fn.javaDesc.charAt(i) != ';') i++;
                    i++;
                } else {
                    if (ch == 'Z') cParams.append(", jboolean a").append(argIdx);
                    else if (ch == 'B') cParams.append(", jbyte a").append(argIdx);
                    else if (ch == 'C') cParams.append(", jchar a").append(argIdx);
                    else if (ch == 'S') cParams.append(", jshort a").append(argIdx);
                    else if (ch == 'I') cParams.append(", jint a").append(argIdx);
                    else if (ch == 'J') cParams.append(", jlong a").append(argIdx);
                    else if (ch == 'F') cParams.append(", jfloat a").append(argIdx);
                    else if (ch == 'D') cParams.append(", jdouble a").append(argIdx);
                    else cParams.append(", jobject a").append(argIdx);
                    i++;
                }
                callArgs.append(", (").append(cArgType(fn.javaDesc, argIdx)).append(")a").append(argIdx);
                argIdx++;
            }
        }
        String returnPart = fn.javaDesc.substring(fn.javaDesc.indexOf(')') + 1);
        String retC;
        if ("V".equals(returnPart)) retC = "void";
        else if ("I".equals(returnPart) || "Z".equals(returnPart)
                || "B".equals(returnPart) || "C".equals(returnPart)
                || "S".equals(returnPart)) retC = "jint";
        else if ("J".equals(returnPart)) retC = "jlong";
        else if ("F".equals(returnPart)) retC = "jfloat";
        else if ("D".equals(returnPart)) retC = "jdouble";
        else retC = "jobject";
        emitJniExport(sb, retC, bodySym, cParams.toString(), callArgs.toString(), returnPart, fn.symbol);
        if (!overloaded) {
            if (!longSym.equals(shortSym)) {
                emitJniWrapper(sb, retC, longSym, cParams.toString(), callArgs.toString(), shortSym, returnPart);
            }
        } else if (jniSigSuffix(fn.javaDesc).isEmpty()) {
            emitJniWrapper(sb, retC, shortSym + "__", cParams.toString(), callArgs.toString(), shortSym, returnPart);
        }
    }

    /** Emits a JNI-exported function body that forwards to the interpreter stub. */
    private static void emitJniExport(StringBuilder sb, String retC, String sym,
                                      String cParams, String callArgs, String returnPart, String stubSym) {
        sb.append("JNIEXPORT ").append(retC).append(" JNICALL ").append(sym)
                .append("(").append(cParams).append(") {\n");
        sb.append("  (void)env; (void)cls;\n");
        if ("V".equals(returnPart)) {
            sb.append("  ").append(stubSym).append("(").append(callArgs).append(");\n");
            sb.append("  return;\n");
        } else {
            sb.append("  return ").append(stubSym).append("(").append(callArgs).append(");\n");
        }
        sb.append("}\n");
    }

    /** Emits a JNI-exported wrapper that forwards to another export symbol. */
    private static void emitJniWrapper(StringBuilder sb, String retC, String sym,
                                       String cParams, String callArgs, String target, String returnPart) {
        sb.append("JNIEXPORT ").append(retC).append(" JNICALL ").append(sym)
                .append("(").append(cParams).append(") {\n");
        sb.append("  (void)env; (void)cls;\n");
        if ("V".equals(returnPart)) {
            sb.append("  ").append(target).append("(").append(callArgs).append(");\n");
            sb.append("  return;\n");
        } else {
            sb.append("  return ").append(target).append("(").append(callArgs).append(");\n");
        }
        sb.append("}\n");
    }

    /**
     * Returns the C type used by the interpreter stub ({@code <symbol>}) for the
     * given argument index, matching {@link JniCTranslator#cType}. The JNI-named
     * export declares the precise JVM type (jboolean/jbyte/jchar/jshort/jint) but
     * the interpreter stub collapses all of these to {@code jint}, so the call
     * argument must be cast to that collapsed type to keep primitives as values
     * rather than widening them to pointers.
     */
    private static String cArgType(String desc, int argIdx) {
        int endIdx = desc.indexOf(')');
        for (int idx = 0, p = 1; p < endIdx; ) {
            char ch = desc.charAt(p);
            if (ch == '[') {
                while (p < endIdx && desc.charAt(p) == '[') p++;
                if (p < endIdx && desc.charAt(p) == 'L') {
                    while (p < endIdx && desc.charAt(p) != ';') p++;
                }
                p++;
                if (idx == argIdx) return "jobject";
                idx++;
            } else if (ch == 'L') {
                while (p < endIdx && desc.charAt(p) != ';') p++;
                p++;
                if (idx == argIdx) return "jobject";
                idx++;
            } else {
                if (idx == argIdx) {
                    switch (ch) {
                        case 'J': return "jlong";
                        case 'F': return "jfloat";
                        case 'D': return "jdouble";
                        case 'Z': case 'B': case 'C': case 'S': case 'I':
                        default:  return "jint";
                    }
                }
                idx++;
                p++;
            }
        }
        return "jobject";
    }

    /**
     * JNI signature suffix used in the LONG export symbol for overloaded
     * methods: {@code __} + the JNI-mangled parameter list (primitive letters
     * kept, reference types as {@code 'L' + mangled class name + "_2"} for the
     * trailing ';', arrays as '_3' + element).
     * Returns "" for a descriptor with no parameters — the long name of a
     * no-arg method is the bare symbol.
     */
    private static String jniSigSuffix(String desc) {
        if (desc == null || !desc.startsWith("(")) return "";
        int endIdx = desc.indexOf(')');
        if (endIdx <= 1) return ""; // no parameters -> bare symbol
        StringBuilder sb = new StringBuilder("__");
        for (int p = 1; p < endIdx; ) {
            char ch = desc.charAt(p);
            if (ch == '[') {
                sb.append("_3");
                p++;
            } else if (ch == 'L') {
                sb.append('L'); // JNI long names KEEP the leading 'L' of an
                                // object type: e.g. (Ljava/lang/String;I) is
                                // mangled as __Ljava_lang_String_2I. Dropping
                                // it made every overloaded export unresolvable.
                p++;
                int start = p;
                while (p < endIdx && desc.charAt(p) != ';') p++;
                sb.append(mangleJni(desc.substring(start, p)));
                if (p < endIdx) {
                    sb.append("_2"); // trailing ';' of the reference type
                    p++;
                }
            } else {
                sb.append(ch); // Z B C S I J F D
                p++;
            }
        }
        return sb.toString();
    }

    /**
     * JNI symbol mangling per the JNI naming rules: '/'→'_', '_'→"_1",
     * ';'→"_2", '['→"_3", '$'→"_00024" and any other non-alphanumeric
     * character→"_0xxxx" (4 lowercase hex digits). Applied to the class name
     * and method name parts of both the short and long JNI export symbols.
     */
    private static String mangleJni(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '/') sb.append('_');
            else if (c == '_') sb.append("_1");
            else if (c == ';') sb.append("_2");
            else if (c == '[') sb.append("_3");
            else if (c == '$') sb.append("_00024");
            else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')) sb.append(c);
            else sb.append(String.format("_0%04x", (int) c));
        }
        return sb.toString();
    }

    /** Helper invoked by the packager to write the C source to disk. */
    public static Path writeSource(Path dir, String libName, String src) throws IOException {
        Files.createDirectories(dir);
        Path p = dir.resolve(libName + ".c");
        Files.write(p, src.getBytes(StandardCharsets.UTF_8));
        return p;
    }

    /**
     * Writes the KBox JNIC bytecode interpreter (v3 enhanced) alongside generated stubs.
     * Returns the path to the written file, or null if the resource is not found.
     *
     * <p>v3 ({@code kbox_jnic_interp_v3.c}) is the only interpreter and is always
     * bundled in the same jar as this class, so there is deliberately no legacy
     * fallback: the legacy {@code kbox_jvm_interp.c} used a different (sequential)
     * CP/bytecode layout and exported a different symbol, so falling back to it
     * would guarantee a link failure against the generated {@code kbox_jvm_interp_v3}
     * stubs. If v3 is ever absent we fail cleanly rather than emit a broken build.
     */
    public static Path writeInterpreterSource(Path dir) throws IOException {
        return writeInterpreterSource(dir, 3);
    }

    public static Path writeInterpreterSource(Path dir, int isa) throws IOException {
        requireInterpIsa(isa);
        Files.createDirectories(dir);
        Path p = dir.resolve("kbox_jnic_interp.c");
        String resource = isa == 3 ? "kbox_jnic_interp_v3.c" : "kbox_jnic_interp_v4.c";
        java.io.InputStream is = NativeCompiler.class.getClassLoader().getResourceAsStream(resource);
        if (is == null) {
            throw new IOException("Missing JNIC ISA-" + isa + " interpreter resource: " + resource);
        }
        byte[] data = readAll(is);
        is.close();
        String src = com.kbox.core.nativeshell.NativeShellGuard.guardSource(
                new String(data, StandardCharsets.UTF_8));
        Files.write(p, src.getBytes(StandardCharsets.UTF_8));
        KBoxLog.info(TAG, "Wrote ISA-" + isa + " interpreter: " + p);
        return p;
    }

    /**
     * Writes the KBox VMP native interpreter source ({@code kbox_vmp_core.c})
     * from the engine resources to disk. Returns the path, or null if the
     * resource is not present in this engine build.
     */
    public static Path writeVmpSource(Path dir) throws IOException {
        Files.createDirectories(dir);
        Path p = dir.resolve("kbox_vmp_core.c");
        java.io.InputStream is = NativeCompiler.class.getClassLoader()
                .getResourceAsStream("kbox_vmp_core.c");
        if (is == null) {
            KBoxLog.warn(TAG, "kbox_vmp_core.c not found in resources (VM原生化 unavailable)");
            return null;
        }
        byte[] data = readAll(is);
        is.close();
        String src = com.kbox.core.nativeshell.NativeShellGuard.guardSource(
                new String(data, StandardCharsets.UTF_8));
        Files.write(p, src.getBytes(StandardCharsets.UTF_8));
        KBoxLog.info(TAG, "Wrote VMP interpreter source: " + p);
        return p;
    }

    /**
     * Compiles the VMP native interpreter ({@code kbox_vmp_core.c}) into a
     * shared library and packs it into the runtime blob shipped as
     * {@code META-INF/kbox/vmp.bin}. VM原生化 is a strictly optional hardening
     * layer: on any compile failure this returns null and the protected app
     * falls back to the byte-identical Java {@code VmpInterpreter}, so a broken
     * toolchain never breaks the output.
     *
     * @param workDir scratch directory for the generated C source and compiled lib.
     * @param userCc  configured C compiler path (may be {@code null} for PATH lookup).
     * @param shield  when {@code true}, the compiled shared library is passed through
     *                the kboXShield PE packer (function-level virtualization /
     *                mutation / CFG flattening) <b>before</b> KBNL packing — the
     *                {@code shieldNativeOutput} option. When {@code false} the library
     *                is only KBNL-packed. Shield failure always degrades to plain KBNL.
     * @return the packed native blob, or null when the source is absent or the
     *         compile failed.
     */
    public static byte[] compileVmp(Path workDir, String userCc, boolean shield) throws IOException {
        Path vmpDir = workDir.resolve("kbox-vmp-native");
        Path src = writeVmpSource(vmpDir);
        if (src == null) return null;
        NativeCompiler compiler = new NativeCompiler(userCc);
        NativeCompiler.Result cres = compiler.compileMulti(
                java.util.Collections.singletonList(src), vmpDir, "kbox_vmp");
        if (!cres.success) {
            KBoxLog.warn(TAG, "VMP native compile failed (falling back to Java interpreter): "
                    + cres.log);
            try {
                java.nio.file.Files.write(
                        java.nio.file.Paths.get(System.getProperty("user.dir"), "vmp-gcc.log"),
                        cres.log.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            } catch (Exception ignored) {}
            return null;
        }
        // shield 开启时先过 kboXShield（函数级虚拟化/变异/平坦化）再 KBNL：VM 内核不再以
        // 明文形式存在于 KBNL 载荷内。关闭时只做 KBNL。加壳失败自动降级为直接 KBNL。
        com.kbox.core.jnic.NativePacker.Packed packed = shield
                ? com.kbox.core.jnic.NativePacker.packShielded(cres.library, workDir, "vmp")
                : com.kbox.core.jnic.NativePacker.pack(cres.library);
        byte[] blob = packed.blob;
        KBoxLog.info(TAG, "VMP native lib packed: " + blob.length + " bytes (vmp.bin)"
                + (packed.shielded ? " [inner PE shell + VM]" : ""));
        return blob;
    }

    /**
     * Compiles multiple C source files into a single shared library.
     */
    public Result compileMulti(List<Path> sources, Path outputDir, String libName) {
        String cc = pickCompiler();
        if (cc == null) {
            return new Result(false, null, "No C compiler found.");
        }
        // NAT-16: stage into an ASCII-only temp dir when any input/output path
        // contains non-ASCII characters (GCC on Windows mangles CJK argv).
        Path libOut = outputDir.resolve(libFileName(libName));
        boolean stage = false;
        for (Path s : sources) { if (needsAsciiStage(s, outputDir)) { stage = true; break; } }
        Path stageDir = null;
        List<Path> stageSources = new ArrayList<>();
        Path stageLib = libOut;
        try {
            if (stage) {
                stageDir = createAsciiStageDir();
                for (int i = 0; i < sources.size(); i++) {
                    Path dst = stageDir.resolve("s" + i + ".c");
                    Files.copy(sources.get(i), dst, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    stageSources.add(dst);
                }
                stageLib = stageDir.resolve(libFileName(libName));
            } else {
                stageSources.addAll(sources);
            }
        } catch (IOException e) {
            return new Result(false, null, "Compile staging failed: " + e);
        }
        try {
            List<String> cmd = new ArrayList<>();
            cmd.add(cc);
            cmd.add("-shared");
            cmd.add("-fPIC");
            cmd.add("-fvisibility=hidden"); // hide non-JNIEXPORT symbols
            cmd.add("-s");                 // strip .symtab: no static identifier names
            cmd.add("-O1");                // -O1 vs -O2: ~2-3x faster gcc, ~same throughput
            for (String f : GCC_HARDEN_CFLAGS) cmd.add(f);   // NAT-11: keep parity with compileWith
            cmd.add("-I"); cmd.add(normalizeJdkInclude());
            String plat = platformInclude();
            if (plat != null) {
                Path p = Paths.get(normalizeJdkInclude()).resolve(plat);
                cmd.add("-I"); cmd.add(p.toString());
            }
            // MSVC path
            if (isMsvc(cc)) {
                cmd.clear();
                cmd.add(cc);
                cmd.add("/LD"); cmd.add("/O1");
                for (String f : MSVC_HARDEN_FLAGS) cmd.add(f);   // NAT-11: stack cookie + CFG
                cmd.add("/I"); cmd.add(normalizeJdkInclude());
                if (plat != null) { String p = normalizeJdkInclude() + "\\" + plat; cmd.add("/I"); cmd.add(p); }
                for (Path s : stageSources) cmd.add(s.toString());
                cmd.add("/Fe:" + stageLib.toString());
                // Strip symbols: /LINK /RELEASE removes debug info, /OPT:REF eliminates
                // unreferenced functions, /OPT:ICF folds identical functions.
                cmd.add("/link");
                cmd.add("/RELEASE");
                cmd.add("/OPT:REF");
                cmd.add("/OPT:ICF");
            } else {
                if (!isWindows()) {
                    for (String f : GCC_HARDEN_LDFLAGS) cmd.add(f);   // NAT-11: RELRO
                }
                cmd.add("-o"); cmd.add(stageLib.toString());
                for (Path s : stageSources) cmd.add(s.toString());
            }
            KBoxLog.info(TAG, "Compiling native lib (multi-file): " + String.join(" ", cmd));
            try {
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                enrichPath(pb, cc);
                Process p = pb.start();
                // Consume output in background thread to avoid pipe deadlock.
                java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
                Thread drainer = new Thread(() -> {
                    try {
                        drain(p.getInputStream(), outBuf);
                    } catch (IOException ignored) {}
                });
                drainer.start();
                int code = p.waitFor();
                drainer.join(5000);
                String out = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
                if (code == 0 && Files.exists(stageLib)) {
                    if (stage) {
                        Files.copy(stageLib, libOut, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    }
                    KBoxLog.info(TAG, "Native lib built: " + libOut);
                    return new Result(true, libOut, out);
                }
                return new Result(false, null, out);
            } catch (IOException | InterruptedException e) {
                return new Result(false, null, "Multi-compile failed: " + e);
            }
        } finally {
            if (stageDir != null) cleanupStageDir(stageDir);
        }
    }

    /**
     * Sharded compilation for JNIC: compiles every C file to an object file
     * in parallel (one gcc process per file, capped at the CPU count), then
     * links all objects into the shared library in a single gcc invocation.
     *
     * <p>This is the main JNIC speedup for large inputs: the previous path fed
     * one multi-megabyte stub file into a single gcc at -O2 (50min for
     * LiquidBounce-sized jars). Parallel -c at -O1 turns that into roughly one
     * max-file compile plus link, i.e. minutes. MSVC keeps the monolithic path
     * (the .obj link syntax differs and cl is rarely the configured compiler).
     */
    public Result compileSharded(List<Path> cFiles, Path outputDir, String libName) {
        String cc = pickCompiler();
        if (cc == null) {
            return new Result(false, null, "No C compiler found.");
        }
        if (isMsvc(cc)) {
            return compileMulti(cFiles, outputDir, libName);
        }
        // NAT-16: CJK / non-ASCII paths are mangled by GCC's ANSI argv on
        // Windows. Compile every shard inside an ASCII-only stage dir and copy
        // the linked library back to outputDir.
        Path libOut = outputDir.resolve(libFileName(libName));
        boolean stage = false;
        for (Path c : cFiles) { if (needsAsciiStage(c, outputDir)) { stage = true; break; } }
        Path stageDir = null;
        java.util.List<Path> stageFiles = new ArrayList<>();
        Path stageOut = outputDir;
        try {
            if (stage) {
                stageDir = createAsciiStageDir();
                stageOut = stageDir;
                for (int i = 0; i < cFiles.size(); i++) {
                    Path dst = stageDir.resolve("p" + i + ".c");
                    Files.copy(cFiles.get(i), dst, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                    stageFiles.add(dst);
                }
            } else {
                stageFiles.addAll(cFiles);
            }
        } catch (IOException e) {
            return new Result(false, null, "Compile staging failed: " + e);
        }
        try {
            return compileShardedIn(stageFiles, stageOut, libName, cc, libOut, stage, stageDir);
        } finally {
            if (stageDir != null) cleanupStageDir(stageDir);
        }
    }

    /** Inner sharded compile that actually runs gcc; paths are already ASCII-safe. */
    private Result compileShardedIn(List<Path> cFiles, Path workDir, String libName,
                                    String cc, Path finalLibOut, boolean stage, Path stageDir) {
        List<String> base = new ArrayList<>();
        base.add(cc);
        base.add("-O1");
        base.add("-fPIC");
        base.add("-fvisibility=hidden");
        for (String f : GCC_HARDEN_CFLAGS) base.add(f);   // NAT-11: keep parity with compileWith
        base.add("-I"); base.add(normalizeJdkInclude());
        String plat = platformInclude();
        if (plat != null) {
            Path p = Paths.get(normalizeJdkInclude()).resolve(plat);
            base.add("-I"); base.add(p.toString());
        }
        Path libOut = workDir.resolve(libFileName(libName));
        int cores = Runtime.getRuntime().availableProcessors();
        int workers = Math.max(1, Math.min(cores, cFiles.size()));
        java.util.concurrent.ExecutorService pool =
                java.util.concurrent.Executors.newFixedThreadPool(workers);
        List<Path> objs = java.util.Collections.synchronizedList(new ArrayList<>());
        java.util.List<java.util.concurrent.Future<?>> futures = new ArrayList<>();
        final java.util.concurrent.atomic.AtomicReference<String> firstErr =
                new java.util.concurrent.atomic.AtomicReference<>(null);
        try {
            for (final Path c : cFiles) {
                futures.add(pool.submit(() -> {
                    if (firstErr.get() != null) return;
                    Path obj = workDir.resolve(c.getFileName() + ".o");
                    List<String> cmd = new ArrayList<>(base);
                    cmd.add("-c");
                    cmd.add(c.toString());
                    cmd.add("-o"); cmd.add(obj.toString());
                    try {
                        ProcessBuilder pb = new ProcessBuilder(cmd);
                        pb.redirectErrorStream(true);
                        enrichPath(pb, cc);
                        Process p = pb.start();
                        java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
                        Thread drainer = new Thread(() -> {
                            try { drain(p.getInputStream(), outBuf); }
                            catch (IOException ignored) {}
                        });
                        drainer.start();
                        int code = p.waitFor();
                        drainer.join(5000);
                        if (code != 0) {
                            firstErr.compareAndSet(null, "shard compile failed for "
                                    + c.getFileName() + ":\n" + new String(outBuf.toByteArray(), StandardCharsets.UTF_8));
                            return;
                        }
                        objs.add(obj);
                    } catch (IOException | InterruptedException e) {
                        firstErr.compareAndSet(null, "shard compile error for "
                                + c.getFileName() + ": " + e);
                    }
                }));
            }
            for (java.util.concurrent.Future<?> f : futures) f.get();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            return new Result(false, null, "Sharded compile interrupted: " + ie);
        } catch (java.util.concurrent.ExecutionException ee) {
            firstErr.compareAndSet(null, "shard task failed: " + ee.getCause());
        } finally {
            pool.shutdownNow();
        }
        if (firstErr.get() != null) {
            return new Result(false, null, firstErr.get());
        }
        if (objs.isEmpty()) {
            return new Result(false, null, "No object files produced");
        }
        // Link all objects in one pass.
        List<String> link = new ArrayList<>();
        link.add(cc);
        link.add("-shared");
        link.add("-O1");
        link.add("-s");
        if (!isWindows()) {
            for (String f : GCC_HARDEN_LDFLAGS) link.add(f);   // NAT-11: RELRO
        }
        for (Path o : objs) link.add(o.toString());
        link.add("-o"); link.add(libOut.toString());
        KBoxLog.info(TAG, "Linking native lib from " + objs.size() + " objects: "
                + String.join(" ", link));
        try {
            ProcessBuilder pb = new ProcessBuilder(link);
            pb.redirectErrorStream(true);
            enrichPath(pb, cc);
            Process p = pb.start();
            java.io.ByteArrayOutputStream outBuf = new java.io.ByteArrayOutputStream();
            Thread drainer = new Thread(() -> {
                try { drain(p.getInputStream(), outBuf); }
                catch (IOException ignored) {}
            });
            drainer.start();
            int code = p.waitFor();
            drainer.join(5000);
            String out = new String(outBuf.toByteArray(), StandardCharsets.UTF_8);
            if (code == 0 && Files.exists(libOut)) {
                if (stage && !libOut.equals(finalLibOut)) {
                    Files.copy(libOut, finalLibOut, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
                }
                KBoxLog.info(TAG, "Native lib built (sharded): " + finalLibOut);
                return new Result(true, finalLibOut, out);
            }
            return new Result(false, null, out);
        } catch (IOException | InterruptedException e) {
            return new Result(false, null, "Sharded link failed: " + e);
        }
    }

    /**
     * Adds the compiler's bin directory to PATH so it can find its runtime DLLs
     * (e.g. libgcc_s_seh-1.dll, libwinpthread-1.dll for MinGW GCC).
     * For MSVC, also sets up INCLUDE and LIB from the VC Tools and Windows SDK
     * installations detected relative to the cl.exe path.
     */
    private static void enrichPath(ProcessBuilder pb, String cc) {
        try {
            Path ccParent = Paths.get(cc).getParent();
            if (ccParent != null) {
                String currentPath = pb.environment().getOrDefault("PATH", "");
                String binDir = ccParent.toAbsolutePath().toString();
                pb.environment().put("PATH", binDir + File.pathSeparator + currentPath);

                // MSVC-specific: detect VC Tools root and Windows SDK from the cl.exe path.
                String ccLower = cc.toLowerCase(Locale.ROOT);
                if (ccLower.endsWith("cl.exe") || ccLower.endsWith("cl")) {
                    setupMsvcEnvironment(pb, Paths.get(cc));
                }
            }
        } catch (Exception e) {
            KBoxLog.warn(TAG, "enrichPath failed: " + e.getMessage());
        }
    }

    /**
     * Configures INCLUDE and LIB for MSVC by walking up from cl.exe's bin
     * directory to find the VC Tools root and Windows Kits SDK.
     *
     * <p>Expected MSVC layout relative to cl.exe:
     * <pre>
     *   VC/Tools/MSVC/14.xx/bin/Hostx64/x64/cl.exe    &lt;-- cc path
     *   VC/Tools/MSVC/14.xx/include/                   &lt;-- VC includes
     *   VC/Tools/MSVC/14.xx/lib/x64/                   &lt;-- VC libs
     *   Windows Kits/10/Include/10.0.x/ucrt/           &lt;-- UCRT includes
     *   Windows Kits/10/Include/10.0.x/um/             &lt;-- Win SDK includes
     *   Windows Kits/10/Lib/10.0.x/um/x64/             &lt;-- Win SDK libs
     *   Windows Kits/10/Lib/10.0.x/ucrt/x64/           &lt;-- UCRT libs
     * </pre>
     */
    private static void setupMsvcEnvironment(ProcessBuilder pb, Path clExe) {
        try {
            // Walk up from bin/HostArch/TargetArch/cl.exe → bin → VC version → MSVC → Tools → VC
            // MSVC layout: .../MSVC/{ver}/bin/Hostx64/x64/cl.exe
            Path hostArch = clExe.getParent();           // bin/Hostx64/x64 (contains cl.exe)
            if (hostArch == null) return;
            Path binDir = hostArch.getParent().getParent(); // bin (skip Hostx64/)
            if (binDir == null) return;
            Path vcVersionDir = binDir.getParent();      // 14.xx.xxxxx
            if (vcVersionDir == null) return;
            Path msvcDir = vcVersionDir.getParent();     // MSVC
            if (msvcDir == null) return;
            Path toolsDir = msvcDir.getParent();         // Tools
            if (toolsDir == null) return;
            Path vcDir = toolsDir.getParent();           // VC

            String vcVersion = vcVersionDir.getFileName().toString();
            String vcInclude = vcVersionDir.resolve("include").toString();
            String vcLib = vcVersionDir.resolve("lib").resolve("x64").toString();

            // Find Windows Kits — look at the same level as VC
            Path windowsKits = vcDir.resolveSibling("Windows Kits").resolve("10");
            if (!Files.isDirectory(windowsKits)) {
                // Try drive-root fallback (D:\Windows Kits\10)
                Path driveRoot = vcDir.getRoot().resolve("Windows Kits").resolve("10");
                if (Files.isDirectory(driveRoot)) windowsKits = driveRoot;
                else {
                    KBoxLog.warn(TAG, "MSVC SDK not found: tried "
                            + vcDir.resolveSibling("Windows Kits").resolve("10")
                            + " and " + driveRoot);
                    return;
                }
            }

            // Find SDK version (e.g. 10.0.28000.0)
            Path sdkIncludeDir = windowsKits.resolve("Include");
            Path sdkLibDir = windowsKits.resolve("Lib");
            if (!Files.isDirectory(sdkIncludeDir) || !Files.isDirectory(sdkLibDir)) return;

            String sdkVersion = null;
            try (java.util.stream.Stream<Path> stream = Files.list(sdkIncludeDir)) {
                sdkVersion = stream
                        .filter(Files::isDirectory)
                        .map(p -> p.getFileName().toString())
                        .filter(n -> n.startsWith("10."))
                        .sorted((a, b) -> b.compareTo(a)) // latest first
                        .findFirst().orElse(null);
            }
            if (sdkVersion == null) return;

            String ucrtInclude = sdkIncludeDir.resolve(sdkVersion).resolve("ucrt").toString();
            String umInclude = sdkIncludeDir.resolve(sdkVersion).resolve("um").toString();
            String sharedInclude = sdkIncludeDir.resolve(sdkVersion).resolve("shared").toString();
            String winrtInclude = sdkIncludeDir.resolve(sdkVersion).resolve("winrt").toString();
            String cppwinrtInclude = sdkIncludeDir.resolve(sdkVersion).resolve("cppwinrt").toString();

            String ucrtLib = sdkLibDir.resolve(sdkVersion).resolve("ucrt").resolve("x64").toString();
            String umLib = sdkLibDir.resolve(sdkVersion).resolve("um").resolve("x64").toString();

            // Set INCLUDE
            String include = vcInclude + ";" + ucrtInclude + ";" + umInclude
                    + ";" + sharedInclude + ";" + winrtInclude + ";" + cppwinrtInclude;
            pb.environment().put("INCLUDE", include);

            // Set LIB
            String lib = vcLib + ";" + ucrtLib + ";" + umLib;
            pb.environment().put("LIB", lib);

            KBoxLog.info(TAG, "MSVC auto-detected: VC=" + vcVersion + " SDK=" + sdkVersion);
        } catch (Exception e) {
            KBoxLog.warn(TAG, "MSVC env detection failed: " + e.getMessage());
        }
    }
}
