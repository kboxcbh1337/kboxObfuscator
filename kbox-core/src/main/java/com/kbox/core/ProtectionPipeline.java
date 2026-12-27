package com.kbox.core;

import com.kbox.core.analysis.AutoKeepDeriver;
import com.kbox.core.analysis.ClassGraph;
import com.kbox.core.analysis.DependencyAnalyzer;
import com.kbox.core.analysis.ReflectionScanner;
import com.kbox.core.config.ProtectionConfig;
import com.kbox.core.controlflow.ControlFlowObfuscator;
import com.kbox.core.jnic.JnicOrchestrator;
import com.kbox.core.kotlin.KotlinMetadataFixer;
import com.kbox.core.log.KBoxLog;
import com.kbox.core.name.Mapping;
import com.kbox.core.name.NameObfuscator;
import com.kbox.core.packaging.Packager;
import com.kbox.core.resource.ResourceEncryptor;
import com.kbox.core.resource.ResourceMapping;
import com.kbox.core.resource.ResourceNameObfuscator;
import com.kbox.core.stringenc.StringEncryptor;
import com.kbox.core.vmp.VmpMethodInjector;
import com.kbox.core.vmp.VmpTranslator;
import com.kbox.core.vmp.VmpTranslatorV2;
import com.kbox.core.vmp.VmpTranslatorV3;
import com.kbox.core.vmp.VmpOpV3;
import com.kbox.kx.KxModule;
import com.kbox.kx.config.KxConfig;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;

/**
 * Top-level orchestrator. Runs the full pipeline against one input jar and
 * produces one protected output jar (+ optional native lib):
 *
 * <pre>
 *   analyze -> reflection scan -> JNIC (build lib) -> control flow ->
 *   string encrypt -> VMP -> rename -> anti-analysis -> resource obf -> package
 * </pre>
 *
 * <p>Each stage reports detailed progress via {@link KBoxLog#stage(int, int, String)}
 * and {@link KBoxLog#progress(int, String)}, so both CLI and GUI can show
 * real-time progress bars and detailed diagnostics.
 *
 * <p>Order rationale:
 * <ul>
 *   <li>JNIC before renaming so the generated JNI symbol names match the
 *       original class/method names (the JVM resolves
 *       {@code Java_pkg_Class_method} from the Java declaration).</li>
 *   <li>Control-flow before string encryption so opaque-predicate / flattened
 *       branches can't be trivially stripped by inspecting string callsites.</li>
 *   <li>VMP after control-flow so the dispatcher logic we run is already obfuscated.</li>
 *   <li>Rename last so all prior passes can resolve original names cheaply.</li>
 * </ul>
 *
 * Methods that fail VMP translation are silently skipped (they keep their
 * obfuscated Java body); methods that fail JNIC translation are silently
 * skipped (they keep their body and go through the obfuscation pipeline).
 */
public final class ProtectionPipeline {

    private static final String TAG = "pipeline";
    // PL-16: the stage total depends on which optional stages the config turns
    // on (fixed 25 while allMax actually runs 36 -> progress showed >100%).
    // Computed per-build in the constructor; see countStages().
    private final int totalStages;

    /** NextGen20261227: per-build report shared with helper stages (single build at a time). */
    private com.kbox.core.report.ProtectionReport report;

    private final Path inputJar;
    private final Path outputJar;
    private final ProtectionConfig cfg;
    private final Path workDir;

    public ProtectionPipeline(Path inputJar, Path outputJar, ProtectionConfig cfg, Path workDir) {
        this.inputJar = inputJar;
        this.outputJar = outputJar;
        this.cfg = cfg;
        this.workDir = workDir;
        this.totalStages = countStages(cfg);
    }

    /**
     * PL-16: mirror every conditional stage site in {@link #run()} so the
     * progress denominator equals the stages that will actually execute.
     * Unconditional sites (analysis, mixin analysis, reflection scan, ...,
     * complete) count 23; every conditional stage adds one when enabled.
     */
    private static int countStages(ProtectionConfig cfg) {
        int n = 24;
        if (cfg.isBrainfuckLoader()) n++;
        if (cfg.isAutoAdaptMinecraft()) n++;
        if (cfg.isSilentShield()) n++;
        if (cfg.isShrink()) n++;
        if (cfg.isStripLogs() || cfg.isStripKotlinIntrinsics()
                || !cfg.getStripCalls().isEmpty()) n++;
        if (cfg.isOptimize()) n++;
        // Byte[] literal encryption is gated on encryptStrings (a separate
        // stage site), so the denominator must count it too.
        if (cfg.isEncryptStrings()) n++;
        // (null-guard is unconditional and already in the base count.)
        if (cfg.getOpaqueStateMachine() > 0) n++;
        if (cfg.getMbaConstants() > 0) n++;
        if (cfg.getMbaRewrite() > 0) n++;
        if (cfg.getSedVx() > 0) n++;
        if (cfg.getHoneypotLevel() > 0) n++;
        if (cfg.isEnableVmp() && cfg.isEnableVmpNative()) n++;
        if (cfg.getSentinelInterleave() > 0 || cfg.getStackFrameRedirect() > 0
                || cfg.getEntropyTimeAnchor() > 0 || cfg.getSelfWipeSections() > 0
                || cfg.getProcessHeartbeat() > 0 || cfg.getHoneypotPe() > 0
                || cfg.getOneTimeSemantic() > 0 || cfg.getLineageChain() > 0
                || cfg.getSelfRefAuth() > 0 || cfg.getMultiRep() > 0
                || cfg.getPolyGold() > 0 || cfg.getSignalPoison() > 0
                || cfg.getBuildSigBind() > 0) n++;
        if (cfg.isEnableBfvm()) n++;
        if (cfg.isEnableOtp()) n++;
        if (cfg.isProtectNativeLibs()) n++;
        if (cfg.isKryptonXEnabled()) n++;
        if (cfg.isPumpEnabled()) n++;
        if (cfg.getMappingFile() != null && !cfg.getMappingFile().isEmpty()) n++;
        return n;
    }

    public void run() throws IOException {
        // PL-18 (pragmatic fix): the per-build seed / SROX hand-off to the
        // native packaging paths still travels through process-level statics
        // (the kbox.srox* system properties and HardwareKeyRing's build-seed
        // slot), so two concurrent run() calls in one JVM could pair class
        // bytes from build A with build B's seed -> permanently undecryptable
        // artifact. Serializing whole builds removes that hazard; replacing
        // the statics with an explicit per-instance BuildContext is the R5
        // architectural follow-up.
        synchronized (ProtectionPipeline.class) {
            try (BuildStateScope state = new BuildStateScope()) {
                runLocked();
            }
        }
    }

    /** Serialized build body — concurrent builds are excluded by run(). */
    private void runLocked() throws IOException {
        Files.createDirectories(workDir);

        // Native shell hardening (beyond kboxShield): arm the build-time native
        // guards (M1 string erasure, M2 control-flow mutation, vendor-scatter).
        // The static level is read by every native compile path below.
        com.kbox.core.nativeshell.NativeShellGuard.pump(cfg.getNativeShell());

        // SROX：把 PE 壳的构建期研究设置传给引擎内部的原生库加壳路径。
        // （JNIC/VMP/native-crypto 的 ShieldPacker 调用发生在更深层，无法直接拿到 cfg。）
        System.setProperty("kbox.srox", String.valueOf(cfg.isNativeSrox()));
        System.setProperty("kbox.sroxLevel", String.valueOf(cfg.getNativeSroxLevel()));
        if (cfg.getNativeSroxReport() != null && !cfg.getNativeSroxReport().isEmpty()) {
            System.setProperty("kbox.sroxReport", cfg.getNativeSroxReport());
        } else {
            System.clearProperty("kbox.sroxReport");
        }

        // ---- Brainfuck chaos mode (brainfuckLoader) ----
        // A standalone opt-in scheme (防内存Dump / 防静态分析): the whole output
        // jar is converted to classes.bf.rle (with an embedded name->(offset,len)
        // index header parsed only in native memory) and reassembled in native
        // memory at startup. The Java-level passes — control flow, strings,
        // renaming, anti-decompiler — stay fully active.
        //
        // P1-7: the blob is the ONLY carrier of class bytes / resource bodies,
        // so class-body encryption and resource renaming are SUBSUMED, not
        // "forced off": the user's encryptClasses / obfuscateResources values are
        // left untouched (they are reported as covered by the blob) and the
        // corresponding passes are skipped through isBfBlobActive().
        // VMP and JNIC are BF-coexistent:
        //  - VMP: its runtime (VmpInterpreter/VmpMethod/ChaCha20/HardwareKeyRing)
        //    is injected as PLAIN jar entries resolvable via BfSecureLoader's
        //    parent loader; VMP-translated blob classes call into them directly.
        //  - JNIC: its native lib ships as META-INF/kbox/jnic.bin (NOT native.bin,
        //    which holds the BF decoder); BfSecureLoader loads it and registers
        //    natives per class via NativeLoader.registerNatives0(Class).

        long startMs = System.currentTimeMillis();
        com.kbox.core.report.ProtectionReport report = new com.kbox.core.report.ProtectionReport();
        this.report = report;
        // NextGen1219: record EVERY announced stage (duration + status) without
        // hand-listing them; a pass added later is covered automatically.
        com.kbox.core.report.StageRecorder recorder =
                new com.kbox.core.report.StageRecorder(report).install();
        try {
        KBoxLog.info(TAG, "========================================================");
        KBoxLog.info(TAG, "KBox Obfuscator NextGen20261227 — JVM application protection");
        KBoxLog.info(TAG, "========================================================");
        KBoxLog.info(TAG, "Input jar:  " + inputJar);
        KBoxLog.info(TAG, "Output jar: " + outputJar);
        KBoxLog.info(TAG, "Work dir:   " + workDir);
        KBoxLog.info(TAG, "Config: " + cfg);
        KBoxLog.info(TAG, "--------------------------------------------------------");
        printFeatureSummary();
        cfg.warnStringModeOverlap();
        // PL-10: with the default ALL scope the include/exclude pattern lists
        // are dead configuration (FileSelector short-circuits on ALL). Warn
        // loudly instead of letting --exclude silently do nothing.
        if ((cfg.getObfuscationScope() == null
                    || cfg.getObfuscationScope() == ProtectionConfig.ObfuscationScope.ALL)
                && (!cfg.getIncludePatterns().isEmpty() || !cfg.getExcludePatterns().isEmpty())) {
            KBoxLog.warn(TAG, "obfuscationScope=ALL ignores includePatterns/excludePatterns ("
                    + (cfg.getIncludePatterns().size() + cfg.getExcludePatterns().size())
                    + " entries configured). Use scope=EXCLUDE to honour exclude "
                    + "patterns or scope=SELECTIVE for include patterns.");
        }

        int stage = 0;

        // ---- Stage 1: Analyze ----
        KBoxLog.stage(++stage, totalStages, "Class & resource analysis");
        long t0 = System.currentTimeMillis();
        DependencyAnalyzer analyzer = new DependencyAnalyzer();
        ClassGraph graph = analyzer.analyze(inputJar);
        long analyzeMs = System.currentTimeMillis() - t0;
        int totalClasses = graph.getClasses().size();
        int totalResources = graph.getResources().size();
        KBoxLog.progress(100, "Loaded " + totalClasses + " classes, "
                + totalResources + " resources (" + analyzeMs + "ms)");

        report.metric("classes", totalClasses)
                .metric("resources", totalResources);
        KBoxLog.info(TAG, "  Classes: " + totalClasses);

        // P2-9: explicit entry point (--main-class / mainClass=). It overrides the
        // manifest Main-Class / Start-Class so that (a) inputs without a
        // Main-Class, launched via `java -cp <jar> <class>`, get a real entry and
        // (b) the packer can emit an Original-Main-Class + `-cp` entry stub.
        if (cfg.getMainClass() != null) {
            if (graph.isSpringBootFatJar()) {
                graph.setManifestStartClass(cfg.getMainClass());
            } else {
                graph.setManifestMainClass(cfg.getMainClass());
            }
            KBoxLog.info(TAG, "  Entry point override: " + cfg.getMainClass());
        }

        // P2-11: multi-release jar support. Versioned copies under
        // META-INF/versions/N/ ship raw (the JVM resolves them by CLASS NAME, so
        // rewriting their path would hide them), which in turn requires the base
        // class to keep its original name.
        if (!graph.getMultiReleaseClasses().isEmpty()) {
            int mrCount = 0;
            for (String c : graph.getMultiReleaseClasses()) {
                cfg.getKeepPrefixes().add(c.replace('/', '.'));
                mrCount++;
            }
            KBoxLog.info(TAG, "  Multi-release jar: " + mrCount + " base class(es) kept "
                    + "un-renamed (META-INF/versions/N copies ship raw)");
        }

        // Self-obfuscation guard: when the input jar IS this obfuscator itself
        // (it carries kbox-core), class-body encryption and resource renaming
        // would install ResourceGuardClassLoader over the engine's own classes,
        // loading a second copy of ProtectionConfig etc. in the guard loader and
        // causing ClassCastException at startup. Detect and force them off so the
        // self-protected jar stays a RUNNABLE obfuscator (all other protections —
        // rename, strings, CF3, VMP full, JNIC, BFVM, BrainfuckShield, Shield —
        // remain at full strength).
        boolean selfObfuscation = graph.getClasses().containsKey(
                "com/kbox/core/ProtectionPipeline");
        if (selfObfuscation) {
            if (cfg.isEncryptClasses()) {
                cfg.setEncryptClasses(false);
                KBoxLog.info(TAG, "  [SELF] encryptClasses forced off (self-obfuscation: "
                        + "avoid double-loading engine classes via guard loader)");
            }
            if (cfg.isObfuscateResources()) {
                cfg.setObfuscateResources(false);
                KBoxLog.info(TAG, "  [SELF] obfuscateResources forced off (self-obfuscation: "
                        + "keep engine resource paths stable)");
            }
        }

        // Spring Boot executable jars: class-body encryption degrades to "off"
        // instead of shipping a jar that cannot start.
        //
        // The boot loader's component scan resolves "classpath*:com/example/**/*.class"
        // and reads each candidate as a RESOURCE, parsing it with Spring's own ASM
        // reader. It never calls loadClass, and PathMatchingResourcePatternResolver
        // reaches the raw nested-jar entry directly, so the guard loader never gets a
        // chance to decrypt. Ciphertext (masked-KBCE header) therefore reaches
        // Spring's ClassReader and the context aborts during scanning, losing every
        // @Component/@Service/@Repository bean — observed as
        // "ClassFormatException: ASM ClassReader failed to parse class file".
        // Everything else (renaming, string encryption, control flow, anti-decompiler,
        // anti-debug, resource obfuscation and the guard loader itself) stays on.
        if (graph.isSpringBootFatJar() && cfg.isEncryptClasses()) {
            cfg.setEncryptClasses(false);
            KBoxLog.warn(TAG, "  [SPRING-BOOT] encryptClasses forced off: the component scan "
                    + "parses class files as resources (never via loadClass), so encrypted "
                    + "bodies make the scan fail and the app loses all its beans. "
                    + "All other protections stay at full strength.");
        }

        // ---- Route① hardening: per-build random key seed ---------------------
        // Generate a 32-byte CSPRNG seed for THIS build and make it the factor
        // feed for every key derivation (HardwareKeyRing). The packager embeds
        // the same bytes as META-INF/kbox/seed.bin, so the run JVM re-derives the
        // identical keys while each build ships a DIFFERENT seed — a seed captured
        // from one jar does not unlock any other jar (defeats cross-build
        // re-derivation, the static-seed gap).
        {
            byte[] seed = new byte[32];
            new java.security.SecureRandom().nextBytes(seed);
            com.kbox.runtime.HardwareKeyRing.attachBuildSeed(seed);
            // KBX-CF-18: every obfuscation pass draws its transform-shape
            // randomness from a stream derived from THIS seed (DetRandom.of(
            // passId, classKey)), so builds are reproducible per seed and two
            // builds diverge exactly as much as their seeds do. Never used for
            // key material — key derivation keeps its own dedicated domain.
            com.kbox.core.util.DetRandom.installBuildSeed(seed);
            KBoxLog.debug(TAG, "  Per-build key seed installed (" + seed.length + "B, random per build)");
        }

        // Brainfuck chaos mode suitability guards (need the analyzed graph).
        //
        // P1-6: the old guard degraded the WHOLE BF loader for every
        // non-standalone input, even when a supported path existed. Now:
        //  - MC mods (fabric.mod.json / mods.toml / neoforge.mods.toml /
        //    TweakClass) AUTO-ENABLE hybrid mode (was opt-in, so the degrade
        //    branch was the only reachable one by default) and never degrade.
        //    Hybrid keeps the loader-critical surface plaintext while the rest
        //    lives in the blob, so it works with or without a Main-Class.
        //  - Spring Boot fat jars keep the boot layout: Main-Class stays the
        //    boot launcher, Start-Class becomes BfSecureLoader (injected under
        //    BOOT-INF/classes/) and nested BOOT-INF/lib/*.jar stay plaintext.
        //  - Inputs without a Main-Class use --main-class (cfg.mainClass) or a
        //    UNIQUE public static void main(String[]) as the entry point.
        //  - JNIC/VMP no longer degrade: the 0xC0000005 they used to trigger was
        //    the decoder's non-TLS scratch state (g_chunkOp), fixed in
        //    kbox_bf_loader.c; both are documented BF-coexistent (see above).
        // Only an input with no discoverable entry point degrades.
        if (cfg.isBrainfuckLoader()) {
            KBoxLog.stage(++stage, totalStages, "Brainfuck chaos (防内存Dump)");
            boolean mcMeta = graph.getResources().containsKey("fabric.mod.json")
                    || graph.getResources().containsKey("META-INF/mods.toml")
                    || graph.getResources().containsKey("META-INF/neoforge.mods.toml")
                    || graph.getResources().containsKey("mcmod.info");
            boolean tweak = graph.getManifest() != null && new String(
                    graph.getManifest(), StandardCharsets.UTF_8).contains("TweakClass:");
            String entry = resolveEntryPoint(cfg, graph);
            String reason = null;
            if (mcMeta) {
                // A mod jar: the host mod loader defines every mod class from the
                // jar itself. Hybrid mode would keep the mod classes plaintext but
                // hide the engine classes they now reference (VmpInterpreter,
                // JnicIndy, ...) in the blob, which the host loader cannot see ->
                // NoClassDefFoundError during mod construction.
                reason = "mod jar (the host mod loader owns class loading)";
            } else if (tweak) {
                if (!cfg.isBrainfuckMcHybrid()) {
                    cfg.setBrainfuckMcHybrid(true);
                    KBoxLog.info(TAG, "  [BF] MC " + (mcMeta ? "loader metadata" : "TweakClass")
                            + " detected — HYBRID mode auto-enabled: loader metadata / entry "
                            + "classes / mixin package stay plaintext, the rest hides in the blob");
                }
            } else if (entry == null) {
                reason = "no entry point (no Main-Class / Start-Class, no --main-class, "
                        + "and no unique public static void main(String[]))";
            }
            if (reason == null) {
                cfg.setBfBlobActive(true);
                if (entry != null && graph.getManifestMainClass() == null
                        && !graph.isSpringBootFatJar()) {
                    // No manifest entry: record the discovered/declared one so the
                    // packer can emit Original-Main-Class (and an entry stub).
                    graph.setManifestMainClass(entry);
                }
                KBoxLog.info(TAG, "  [BF] protecting " + totalClasses + " classes inside "
                        + "a Brainfuck-RLE payload (no plain class bytes on disk)"
                        + (graph.isSpringBootFatJar()
                            ? " [Spring Boot: BOOT-INF layout preserved]" : ""));
                if (cfg.isEncryptClasses() || cfg.isObfuscateResources()) {
                    KBoxLog.info(TAG, "  [BF] encryptClasses=" + cfg.isEncryptClasses()
                            + ", obfuscateResources=" + cfg.isObfuscateResources()
                            + " kept as configured — both are subsumed by the BF blob "
                            + "(a second layer would be unreadable at runtime)");
                }
            } else {
                KBoxLog.warn(TAG, "  [BF] Brainfuck mode incompatible: " + reason);
                KBoxLog.warn(TAG, "  [BF] Degrading to non-BF full protection "
                        + "(rename+strings+VMP+JNIC+BFVM+BrainfuckShield+Shield remain active). "
                        + "Set brainfuckLoader=false to silence this.");
                cfg.setBrainfuckLoader(false);
            }
        }

        // P3-15: per-build rename map for the BF runtime surface. Generated AFTER
        // the BF suitability decision (a degraded run no longer needs it, but VMP/
        // BFVM still inject BfInterpreter/bfvm, so they also opt in). Skipped for
        // self-obfuscation: the engine's own graph already contains these classes
        // and renaming only the injected copies would desync blob references.
        if (!selfObfuscation
                && (cfg.isBrainfuckLoader() || cfg.isEnableVmp() || cfg.isEnableBfvm())) {
            cfg.setRuntimeRenameMap(com.kbox.core.packaging.RuntimeRename.build(
                    new java.security.SecureRandom()));
            KBoxLog.debug(TAG, "  BF runtime rename map installed ("
                    + cfg.getRuntimeRenameMap().size() + " classes)");
        }

        // ---- Stage 1a: Auto Minecraft mod adaptation (explicit opt-in) ----
        // Detect the loader from the jar metadata (fabric.mod.json / mods.toml /
        // plugin.yml / TweakClass / mixins.json) and seed keep + resource rules
        // so the mod's entry points survive obfuscation without manual config.
        if (cfg.isAutoAdaptMinecraft()) {
            KBoxLog.stage(++stage, totalStages, "Auto Minecraft mod adaptation");
            try {
                com.kbox.core.minecraft.MinecraftModDetector detector =
                        new com.kbox.core.minecraft.MinecraftModDetector(graph, cfg);
                com.kbox.core.minecraft.MinecraftModDetector.Result mc = detector.detect();
                if (mc.isMod()) {
                    detector.apply(mc);
                    KBoxLog.info(TAG, "  Auto-adapting to " + mc.loader
                            + " (" + mc.entryClasses.size() + " entry classes kept)");
                } else {
                    KBoxLog.info(TAG, "  No Minecraft mod loader detected — skipping adaptation");
                }
            } catch (Exception e) {
                KBoxLog.warn(TAG, "Minecraft auto-adaptation failed: " + e.getMessage()
                        + " (continuing without)");
            }
        }

        // ---- Stage 1b: Mixin config analysis ----
        // Parse mixins.*.json and @Mixin annotations to protect the full
        // Mixin ecosystem BEFORE any transformation runs. Without this, the
        // obfuscator corrupts Mixin target classes (e.g. leader.event.rd),
        // causing VerifyError: "Bad type on operand stack" when Mixin's
        // runtime injector processes corrupted bytecode.
        KBoxLog.stage(++stage, totalStages, "Mixin config analysis");
        com.kbox.core.analysis.MixinConfigParser.Result mixinResult =
                com.kbox.core.analysis.MixinConfigParser.parse(graph);
        // Add mixin classes and their targets to keepPrefixes so isKept()
        // returns true for them, causing shouldTransform() to skip ALL
        // bytecode transformations (control flow, string encrypt, etc.).
        for (String c : mixinResult.mixinClasses) {
            cfg.getKeepPrefixes().add(c.replace('/', '.'));
        }
        for (String c : mixinResult.targetClasses) {
            cfg.getKeepPrefixes().add(c.replace('/', '.'));
        }
        // ...but keepPrefixes only blocks RENAMING. shouldProtectClass() ignores it,
        // so Mixin classes were still eligible for VMP/JNIC body sinking — and those
        // two passes change how fields/methods are RESOLVED. A Mixin's @Shadow
        // members do not exist in the Mixin class at all: Mixin rewrites those
        // references to the target class at load time. Sinking them into the VMP
        // interpreter bakes the *Mixin* class name into the metadata, so the very
        // first execution dies with
        //   RuntimeException: VMP: field resolve failed <Mixin>#<shadowField>
        //   Caused by: ClassNotFoundException: <Mixin>
        // (seen on LiquidBounce's MixinMixinItemStack#itemDelay inside
        // ItemStack.<init>). Exclude Mixin classes from both native paths.
        for (String c : mixinResult.mixinClasses) {
            String dotted = c.replace('/', '.');
            cfg.getVmpExcludePrefixes().add(dotted);
            cfg.getJnicExcludePrefixes().add(dotted);
            // Keep the bodies verbatim too: Mixin merges an @Inject handler into the
            // target class at load time, renumbering locals and wrapping it in its own
            // try/catch, so any pass that rewrites frames/locals/exception tables
            // corrupts the handler (see ProtectionConfig#bodyProtectExcludePrefixes).
            cfg.getBodyProtectExcludePrefixes().add(dotted);
        }
        for (String c : mixinResult.targetClasses) {
            String dotted = c.replace('/', '.');
            cfg.getVmpExcludePrefixes().add(dotted);
            cfg.getJnicExcludePrefixes().add(dotted);
            cfg.getBodyProtectExcludePrefixes().add(dotted);
        }
        // A Mixin @Inject handler is MERGED into the target class at load time but
        // keeps calling the types its original body references. Those calls must
        // resolve and behave exactly as in vanilla Java, so every type a mixin body
        // touches is excluded from VMP/JNIC native down-sinking too. Without this,
        // a handler that calls e.g. ClientUtils.getLOGGER() hits a NATIVE-translated
        // accessor and the interpreter misbehaves (returns null), NPEing inside the
        // merged handler:
        //   NullPointerException
        //     at net.minecraft.server.MinecraftServer.handler$onInit$zdd000(...)
        //     at net.minecraft.server.MinecraftServer.<init>
        // (seen on LiquidBounce's MixinMinecraftServer#onInit calling
        // net/ccbluex/liquidbounce/utils/client/ClientUtils.getLOGGER).
        for (String c : mixinResult.mixinClasses) {
            ClassNode mcn = graph.getClasses().get(c);
            if (mcn == null || mcn.methods == null) continue;
            for (Object mo : mcn.methods) {
                MethodNode mn = (MethodNode) mo;
                if (mn.instructions == null) continue;
                for (org.objectweb.asm.tree.AbstractInsnNode insn = mn.instructions.getFirst();
                     insn != null; insn = insn.getNext()) {
                    String owner = null;
                    if (insn instanceof org.objectweb.asm.tree.MethodInsnNode) {
                        owner = ((org.objectweb.asm.tree.MethodInsnNode) insn).owner;
                    } else if (insn instanceof org.objectweb.asm.tree.FieldInsnNode) {
                        owner = ((org.objectweb.asm.tree.FieldInsnNode) insn).owner;
                    } else if (insn instanceof org.objectweb.asm.tree.TypeInsnNode) {
                        int op = insn.getOpcode();
                        if (op == org.objectweb.asm.Opcodes.NEW
                                || op == org.objectweb.asm.Opcodes.ANEWARRAY
                                || op == org.objectweb.asm.Opcodes.CHECKCAST
                                || op == org.objectweb.asm.Opcodes.INSTANCEOF) {
                            owner = ((org.objectweb.asm.tree.TypeInsnNode) insn).desc;
                        }
                    }
                    if (owner == null || owner.startsWith("[")) continue;
                    if (cfg.isBodyProtectExcluded(owner)) continue; // already excluded
                    if (!cfg.getNativeEligiblePrefixes().isEmpty()
                            && !cfg.isJnicEligible(owner)) continue; // not in JNIC scope anyway
                    String od = owner.replace('/', '.');
                    cfg.getJnicExcludePrefixes().add(od);
                    cfg.getVmpExcludePrefixes().add(od);
                }
            }
        }
        // Seed keepMembers with the exact method signatures that Mixin
        // injects into. This ensures the NameObfuscator does not rename
        // these methods (which would break @Inject method target resolution).
        for (String sig : mixinResult.targetMethodSigs) {
            cfg.getKeepMembers().add(sig);
        }
        if (!mixinResult.mixinClasses.isEmpty()) {
            KBoxLog.info(TAG, "  Mixin protection: " + mixinResult.mixinClasses.size()
                    + " mixin classes, " + mixinResult.targetClasses.size()
                    + " target classes, " + mixinResult.targetMethodSigs.size()
                    + " method signatures locked");
        }
        KBoxLog.info(TAG, "  Resources: " + totalResources);
        if (graph.isSpringBootFatJar()) {
            KBoxLog.info(TAG, "  Spring Boot Fat Jar detected");
        }

        // ---- Stage 1d: SilentShield intelligent protection + adaptability audit ----
        // Runs before the reflection scan / keep derivation / any transform so the
        // automatically assigned keep/degrade/exclude actions are in place before
        // every downstream pass commits decisions. Only adds conservative keep rules
        // and GUI/JNIC-excludes; never breaks a jar. The audit report (weakness
        // catalog driven: other obfuscators' adaptability weaknesses -> hardening)
        // is the deep self-inspection deliverable.
        com.kbox.core.silentshield.AuditOrchestrator.Result ss = null;
        java.util.List<com.kbox.core.silentshield.AuditFinding> allFindings = new ArrayList<>();
        if (cfg.isSilentShield()) {
            KBoxLog.stage(++stage, totalStages, "SilentShield adaptability audit (intelligent)");
            try {
                Path ssReport = cfg.getSilentShieldReport() != null
                        ? Paths.get(cfg.getSilentShieldReport()) : workDir.resolve("silentshield-report.txt");
                ss = new com.kbox.core.silentshield.AuditOrchestrator().run(graph, cfg, ssReport);
                KBoxLog.info(TAG, "  SilentShield: " + ss.findings.size() + " findings, "
                        + ss.appliedActions + " actions applied, weakness catalog="
                        + com.kbox.core.silentshield.WeaknessCatalog.get().size() + " entries");
                KBoxLog.info(TAG, "  Report: " + ss.reportFile);
                allFindings.addAll(ss.findings);
            } catch (Exception e) {
                KBoxLog.warn(TAG, "SilentShield audit failed: " + e.getMessage()
                        + " (continuing without)");
            }
        }

        // ---- ModernStackAdapter: 现代技术栈主动适配 (JDK 8..25 / Kotlin 协程 /
        //      multi-release / JPMS / GraalVM)。把协程状态机等易碎点排除 JNIC/VMP+控制流。
        com.kbox.core.silentshield.ModernStackAdapter.Result stackResult = null;
        if (cfg.isModernStackAdapt()) {
            stackResult = new com.kbox.core.silentshield.ModernStackAdapter().run(graph, cfg);
            allFindings.addAll(stackResult.findings);
        }

        // ---- 适配性验收报告：四支柱 + 现代技术栈 + JDK 8..25 + 来源类别矩阵。----
        // 汇总 SilentShield 发现 + ModernStackAdapter 结果，输出供合规审查的验收报告。
        // PL-15: generate whenever the user configured a report — previously the
        // whole deliverable was silently skipped when modernStackAdapt=false;
        // now uncollected sections render as n/a instead of vanishing.
        if (cfg.getAdaptabilityReport() != null || cfg.getSilentShieldReport() != null) {
            try {
                Path reportPath = cfg.getAdaptabilityReport() != null
                        ? Paths.get(cfg.getAdaptabilityReport())
                        : workDir.resolve("adaptability-report.txt");
                int applied = ss != null ? ss.appliedActions : 0;
                com.kbox.core.silentshield.AdaptabilityReport.render(graph, cfg,
                        new com.kbox.core.silentshield.AdaptabilityReport.Data(
                                allFindings, applied, stackResult),
                        reportPath);
                KBoxLog.info(TAG, "  Adaptability report: " + reportPath);
            } catch (Exception e) {
                KBoxLog.warn(TAG, "Adaptability report failed: " + e.getMessage());
            }
        }

        // PL-17: the summary above shows the USER's requested config, but the
        // graph-driven degrade passes (self-obfuscation, BF degradation, MC
        // adaptation, Spring Boot compat, SilentShield actions) rewrite cfg in
        // place. Reprint the EFFECTIVE config after that section so the log
        // matches what the artifact actually does.
        KBoxLog.info(TAG, "Effective config after auto-degradation:");
        printFeatureSummary();

        // ---- Stage 2: Reflection scan ----
        KBoxLog.stage(++stage, totalStages, "Reflection scan (keep-set seeding)");
        new ReflectionScanner().scan(graph);

        // ---- Stage 3: Auto keep-rule derivation ----
        // Runs after the reflection scan so we can build on top of the seeded
        // keep-set. Derives keep rules for Serializable fields, framework
        // annotations, native methods, ServiceLoader entries, and class-name
        // shaped string constants — the equivalent of ProGuard's -keep inference
        // plus Spring/Hibernate/Jackson component-scan rules, but automatic.
        KBoxLog.stage(++stage, totalStages, "Auto keep-rule derivation (adaptive)");
        if (cfg.isAutoKeepRules()) {
            new AutoKeepDeriver(graph, cfg).derive();
        } else {
            KBoxLog.info(TAG, "  Auto keep-rule derivation disabled (autoKeepRules=false)");
        }

        // ---- Stage 5b: Native annotation scan ----
        // Runs after auto-keep so keep rules are already established for
        // annotated classes. Scans @Native/@NotNative annotations and seeds
        // the nativeMethods config.
        KBoxLog.stage(++stage, totalStages, "@Native/@NotNative annotation scan");
        new com.kbox.core.analysis.NativeAnnotationScanner(graph, cfg).scan();

        // ---- Stage 6: Auto JNIC/VMP method selection ----
        // Runs BEFORE control-flow obfuscation so instruction counts are
        // based on the original (small) methods.  Keys will be remapped
        // after identifier renaming so JNIC uses the final class names.
        KBoxLog.stage(++stage, totalStages, "Auto JNIC/VMP method selection");
        new com.kbox.core.analysis.AutoJnicVmpSelector(graph, cfg).select();

        // ---- Stage 5d: Reachability shrink (unused classes/members/resources) ----
        // Runs after ALL keep-set seeding (reflection scan, auto keep rules,
        // framework adaptation) so nothing reflection/framework-reachable gets
        // deleted, and BEFORE call stripping so a stripped call no longer keeps
        // its target alive.
        if (cfg.isShrink()) {
            KBoxLog.stage(++stage, totalStages, "Reachability shrink");
            new com.kbox.core.analysis.Shrinker(graph, cfg).apply();
        }

        // ---- Stage 5e: Side-effect-free call stripping (assumenosideeffects) ----
        // Removes log / assert-helper / user-specified calls before optimization
        // so the optimizer sees the reduced CFG.
        if (cfg.isStripLogs() || cfg.isStripKotlinIntrinsics()
                || !cfg.getStripCalls().isEmpty()) {
            KBoxLog.stage(++stage, totalStages, "Call stripping (logs/asserts)");
            new com.kbox.core.obfu.CallStripper(graph, cfg).apply();
        }

        // ---- Stage 5f: Bytecode optimizer (peephole / const-fold / DCE) ----
        if (cfg.isOptimize()) {
            KBoxLog.stage(++stage, totalStages, "Bytecode optimization");
            new com.kbox.core.obfu.BytecodeOptimizer(graph, cfg).apply();
        }

        // ---- Stage 5g: Constant byte[] literal encryption (条目 45) ----
        // Runs BEFORE control-flow: opaque predicates are inserted at random
        // stack-producer points and would split the canonical
        // NEWARRAY/DUP/index/value/BASTORE construction this pass matches.
        if (cfg.isEncryptStrings()) {
            KBoxLog.stage(++stage, totalStages, "Byte[] literal encryption");
            new com.kbox.core.stringenc.ByteArrayEncryptor(graph, cfg).apply();
        }

        // ---- Stage 6: Control-flow obfuscation ----
        // Must run BEFORE JNIC so the obfuscated Java is what gets translated
        // to C. Also runs before VMP so VMP-dispatched code is already obscured.
        KBoxLog.stage(++stage, totalStages, "Control-flow obfuscation");
        long tCf = System.currentTimeMillis();
        new ControlFlowObfuscator(graph, cfg).obfuscate();
        report.metric("controlFlow.strength", cfg.getControlFlowStrength())
                .metric("controlFlow.ms", System.currentTimeMillis() - tCf);

        // ---- Stage 6a: S2 opaque state-machine fake branches (kboxDedeobfShieldV1) ----
        // Inflates the CFG with constant-outcome chained-state guards + dead poison
        // blocks, run right after control-flow so JNIC/VMP later see the inflated graph.
        if (cfg.getOpaqueStateMachine() > 0) {
            KBoxLog.stage(++stage, totalStages, "S2 opaque state-machine");
            new com.kbox.core.obfu.OpaqueStateObfuscator(graph, cfg).apply();
        }

        // ---- Stage 6b: Method inlining/extraction ----
        // Breaks method boundaries to foil decompiler method-graph analysis.
        KBoxLog.stage(++stage, totalStages, "Method inlining / extraction");
        new com.kbox.core.obfu.MethodObfuscator(graph, cfg).apply();

        // ---- Stage 6c: Annotation erasure ----
        // Strips runtime annotations (except framework-critical ones) to remove
        // semantic metadata useful to reverse engineers.
        KBoxLog.stage(++stage, totalStages, "Annotation erasure");
        new com.kbox.core.obfu.AnnotationEraser(graph, cfg).apply();
        // 元数据擦除：SourceFile/LineNumberTable/LVT/MethodParameters（+可选 Signature/
        // InnerClasses/EnclosingMethod）。不擦 SourceFile 时"改名"可被 100% 反查原名。
        new com.kbox.core.obfu.DebugMetadataEraser(graph, cfg).apply();

        // ---- Stage 6d: Call-graph hiding ----
        // Injects dead-code decoy calls to obscure the true call graph.
        KBoxLog.stage(++stage, totalStages, "Call-graph hiding");
        new com.kbox.core.obfu.CallGraphHider(graph, cfg).apply();

        // ---- Stage 6e: Debug-info forging ----
        // Injects fake local-variable metadata to mislead decompilers.
        KBoxLog.stage(++stage, totalStages, "Debug-info forging");
        new com.kbox.core.obfu.DebugInfoForger(graph, cfg).apply();

        // ---- Stage 6f: L3 type confusion ----first
        // Opt-in high-risk transforms: locals cross-type reuse + exception arg
        // relay + reflection redirection. Runs BEFORE const-obf so it sees the
        // original (non-indirect) int literals and its verifier-safe relays can
        // be serialized cleanly. Safely no-ops unless typeConfusion>0.
        KBoxLog.stage(++stage, totalStages, "L3 type confusion");
        new com.kbox.core.obfu.TypeConfusionObfuscator(graph, cfg).apply();

        // ---- Stage 6f2: SED-VX semantic-evidence diffusion ----
        // Restricted implementation of the SED-VX design: build a semantic
        // atlas, rank critical slices (sensitive methods + 1-2 hop neighbours),
        // and rewrite their value evidence through the equivalent-realization
        // pool under the build seed. Runs BEFORE constant obfuscation so it
        // still sees the original literals, and before VMP/JNIC which replace
        // bodies wholesale. Every rewrite is verified or reverted.
        if (cfg.getSedVx() > 0) {
            KBoxLog.stage(++stage, totalStages, "SED-VX semantic diffusion");
            com.kbox.core.sedvx.SedVxReport sedvx =
                    com.kbox.core.sedvx.SedVxEngine.run(graph, cfg, true);
            com.kbox.core.sedvx.SedVxEngine.writeReports(sedvx, workDir);
        }

        // ---- Stage 6g: Constant obfuscation ----
        // Replaces magic-number int constants with an indirect runtime lookup,
        // raising the cost of static analysis (constants no longer appear inline).
        KBoxLog.stage(++stage, totalStages, "Constant obfuscation");
        new com.kbox.core.obfu.ConstantObfuscator(graph, cfg).apply();

        // ---- Stage 6h: Intertwined constant expressions (mbaConstants) ----
        // Opt-in alternative to the shared-decryptor constant pass: expands each
        // inline int constant into a fresh verified random expression tree, so there
        // is no single decryptor signature / table to grep or replay. Stage counter
        // is only bumped when active to keep progress labels truthful.
        if (cfg.getMbaConstants() > 0) {
            KBoxLog.stage(++stage, totalStages, "Intertwined constant expressions");
            new com.kbox.core.obfu.MbaConstantObfuscator(graph, cfg).apply();
        }

        // ---- Stage 6h2: Run-time MBA rewrite (mbaRewrite) ----
        // Complementary to the constant pass above: rewrites the LIVE int arithmetic
        // between two run-time values (IADD/ISUB/IAND/IOR/IXOR) into algebraically exact
        // bitwise-identity trees, recursively re-expanded per level. Stack-neutral; the
        // packager recomputes frames/sizes for classes marked CF-modified.
        if (cfg.getMbaRewrite() > 0) {
            KBoxLog.stage(++stage, totalStages, "Run-time MBA rewrite");
            new com.kbox.core.obfu.MbaRewriteObfuscator(graph, cfg).apply();
        }

        // ---- Stage 6h3: NextGen20261227 pump technology enhancement layer ----
        // Runs on the post-CFG/pre-rename graph so every real rewrite is visible
        // to VMP/JNIC selection and to final COMPUTE_FRAMES validation.
        if (cfg.isPumpEnabled()) {
            KBoxLog.stage(++stage, totalStages, "NextGen20261227 pump technology");
            com.kbox.core.pump.PumpTechnologyEngine.Result pump =
                    com.kbox.core.pump.PumpTechnologyEngine.run(graph, cfg, workDir);
            report.metric("pump.enabled", "true")
                    .metric("pump.entries", pump.entries.size())
                    .metric("pump.changes", pump.hasChanges() ? 1 : 0);
            // SPT/DFT rewrite body mutations above are frame-sensitive; mark all
            // touched classes so packaging recomputes StackMapTable.
            for (ClassNode cn : graph.getClasses().values()) {
                if (!cfg.isExcludedFromControlFlow(cn.name)) graph.markCfModified(cn.name);
            }
        }

        // ---- Stage 6i: S4 honeypot bait (kboxDedeobfShieldV1 static decoys) ----
        // Runs AFTER const-obfuscation so the injected fake tables/round-keys stay as
        // visible, tempting literals (the bait is meant to be found), and BEFORE
        // identifier renaming so the bait is woven into the final rename topology.
        if (cfg.getHoneypotLevel() > 0) {
            KBoxLog.stage(++stage, totalStages, "S4 honeypot bait");
            new com.kbox.core.obfu.HoneypotInjector(graph, cfg).apply();
        }

        // ---- Stage 7: Identifier renaming ----
        // MUST run BEFORE JNIC so the native DLL's JNI_OnLoad uses the
        // renamed class names in FindClass/RegisterNatives.
        KBoxLog.stage(++stage, totalStages, "Identifier renaming");
        NameObfuscator nameObfuscator = new NameObfuscator(graph, cfg);
        Mapping mapping = nameObfuscator.compute();
        Map<String, String> classMap = mapping.getClassMap();
        KBoxLog.info(TAG, "  Renamed " + classMap.size() + " classes");
        // 条目 24：通用资源适配（-adaptresourcefilenames / -adaptresourcefilecontents）。
        if (cfg.isAdaptResourceFileNames() || cfg.isAdaptResourceFileContents()) {
            new com.kbox.core.resource.ResourceClassAdapter(graph, cfg, mapping).apply();
        }

        // ---- Stage 8: Kotlin metadata fixup ----
        KBoxLog.stage(++stage, totalStages, "Kotlin @Metadata fixup");
        new KotlinMetadataFixer(graph, cfg).fix(mapping);

        // Apply renames to every class via ClassRemapper.
        KBoxLog.progress(33, "Applying renames via ClassRemapper");
        Map<String, ClassNode> remappedClasses = new java.util.concurrent.ConcurrentHashMap<>();
        java.util.List<java.util.Map.Entry<String, ClassNode>> allClasses =
                new ArrayList<>(graph.getClasses().entrySet());
        int renameTotal = allClasses.size();
        int renameThreads = cfg.getParallelThreads();
        // KBX-PL-02: a per-class rename failure canNOT be rolled back — every
        // other class already has its references remapped to the new name, so
        // keeping the original class yields a guaranteed NoClassDefFoundError.
        // Remember the first failure and abort the build after the loop.
        final java.util.concurrent.atomic.AtomicReference<Throwable> renameFailure =
                new java.util.concurrent.atomic.AtomicReference<>();
        final String[] failedClass = {null};
        if (renameThreads != 1 && renameTotal > 8) {
            // Parallel remap: ClassRemapper rewrites each class independently and
            // the Mapping is read-only once computed, so the apply loop fans out
            // across cores. (Previously serial — a ~20min stage on 8k-class jars.)
            int poolSize = renameThreads > 0 ? renameThreads
                    : Runtime.getRuntime().availableProcessors();
            java.util.concurrent.ExecutorService pool =
                    java.util.concurrent.Executors.newFixedThreadPool(poolSize);
            java.util.concurrent.atomic.AtomicInteger renameDone =
                    new java.util.concurrent.atomic.AtomicInteger();
            try {
                java.util.List<java.util.concurrent.Future<?>> renameFutures = new ArrayList<>();
                for (final java.util.Map.Entry<String, ClassNode> e : allClasses) {
                    renameFutures.add(pool.submit(() -> {
                        try {
                            ClassNode remapped = nameObfuscator.apply(e.getValue());
                            remappedClasses.put(mapping.mapClass(e.getKey()), remapped);
                        } catch (Throwable t) {
                            // NEVER drop a class silently: record the failure and
                            // abort after the loop — a partially renamed jar is
                            // unrecoverable (references to this class are already
                            // remapped to the new name in every other class).
                            renameFailure.compareAndSet(null, t);
                            failedClass[0] = e.getKey();
                            StringBuilder tb = new StringBuilder();
                            for (int fi = 0; fi < Math.min(6, t.getStackTrace().length); fi++) {
                                tb.append(" | ").append(t.getStackTrace()[fi]);
                            }
                            KBoxLog.error(TAG, "Rename failed for " + e.getKey() + " (" + t
                                    + tb + ") — build will abort (partial rename is unrecoverable)");
                        } finally {
                            int d = renameDone.incrementAndGet();
                            if (renameTotal > 100 && d % (renameTotal / 10 + 1) == 0) {
                                KBoxLog.progress(33 + (66 * d / renameTotal),
                                        "Remapped " + d + "/" + renameTotal + " classes");
                            }
                        }
                    }));
                }
                for (java.util.concurrent.Future<?> f : renameFutures) {
                    try {
                        f.get();
                    } catch (java.util.concurrent.ExecutionException ee) {
                        KBoxLog.warn(TAG, "Rename task failed: " + ee.getCause());
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            } finally {
                pool.shutdownNow();
            }
        } else {
            int renameIdx = 0;
            for (Map.Entry<String, ClassNode> e : allClasses) {
                try {
                    ClassNode remapped = nameObfuscator.apply(e.getValue());
                    remappedClasses.put(mapping.mapClass(e.getKey()), remapped);
                } catch (Throwable t) {
                    // KBX-PL-02: keep-original-name is unrecoverable (references
                    // in other classes already remapped) — record and abort.
                    renameFailure.compareAndSet(null, t);
                    failedClass[0] = e.getKey();
                    KBoxLog.error(TAG, "Rename failed for " + e.getKey() + " (" + t
                            + ") — build will abort (partial rename is unrecoverable)");
                }
                renameIdx++;
                if (renameTotal > 100 && renameIdx % (renameTotal / 10 + 1) == 0) {
                    KBoxLog.progress(33 + (66 * renameIdx / renameTotal),
                            "Remapped " + renameIdx + "/" + renameTotal + " classes");
                }
            }
        }
        graph.getClasses().clear();
        graph.getClasses().putAll(remappedClasses);
        if (graph.getClasses().size() < renameTotal) {
            KBoxLog.warn(TAG, "RENAME LOST CLASSES: " + (renameTotal - graph.getClasses().size())
                    + " of " + renameTotal + " disappeared during the remap stage — "
                    + "the output would fail with ClassNotFoundException");
        }
        // KBX-PL-02: any per-class rename failure means the output is guaranteed
        // broken (references already remapped to the new name). Abort the build.
        if (renameFailure.get() != null) {
            throw new RuntimeException("Rename failed for class " + failedClass[0]
                    + "; aborting because a partially-renamed output is unrecoverable",
                    renameFailure.get());
        }
        KBoxLog.progress(100, "All classes remapped (" + renameTotal + " total)");

        // 类名字符串常量同步改名：Class.forName("旧名") 这类反射入口在重命名后
        // 会指向不存在的类（反射门则直接判越权，抛 SecurityException("KBox")）。
        // 必须排在字符串加密之前，让加密后的密文解出的就是新名。
        com.kbox.core.reflection.ClassNameStringRemapper.apply(graph.getClasses(), classMap);

        // Remap JNIC/VMP method keys to use renamed class names so
        // JNI_OnLoad's FindClass uses the post-rename class name.
        remapNativeMethodKeys(cfg, mapping);

        // ---- Stage 10: JNIC (Java→Native translation) ----
        // Runs AFTER control-flow obfuscation AND identifier renaming (so
        // FindClass/RegisterNatives uses the renamed class name), and BEFORE VMP.
        KBoxLog.stage(++stage, totalStages, "JNIC (Java→Native translation)");
        JnicOrchestrator jnic = new JnicOrchestrator(graph, cfg);
        JnicOrchestrator.Result jnicResult = jnic.run(workDir);
        if (!cfg.isEnableJnic()) {
            KBoxLog.info(TAG, "  JNIC disabled, skipping");
        } else {
            KBoxLog.info(TAG, "  Native library: " + jnicResult.libraryPath);
            if (jnicResult.packedBlob != null) {
                KBoxLog.info(TAG, "  Native blob (packed): " + jnicResult.packedBlob.length + " bytes");
            }
            if (!jnicResult.failed.isEmpty()) {
                KBoxLog.warn(TAG, "  JNIC fall-backs (" + jnicResult.failed.size() + "):");
                for (Map.Entry<String, String> e : jnicResult.failed.entrySet()) {
                    KBoxLog.warn(TAG, "    " + e.getKey() + " -> " + e.getValue());
                }
            }
            // NextGen1219: per-run JNIC coverage report (configured/translated/failed
            // plus reasons), written next to the build like vmp-coverage.txt.
            writeJnicCoverageReport(workDir, jnicResult);
        }

        // ---- Stage 10b: Native crypto (master-key derivation layer) ----
        // Compiles + packs the optional native HKDF / decrypt-erase library so the
        // product master key is derived off the Java heap. This is not hardware binding.
        // Purely additive:
        // a null result simply means the runtime uses the byte-identical Java HKDF.
        KBoxLog.stage(++stage, totalStages, "Native crypto layer");
        byte[] nativeCryptoBlob = com.kbox.core.jnic.NativeCryptoBuilder.build(workDir, cfg);
        if (nativeCryptoBlob == null) {
            KBoxLog.info(TAG, "  Native crypto layer inactive (Java HKDF fallback)");
        } else {
            KBoxLog.info(TAG, "  Native crypto blob (packed): " + nativeCryptoBlob.length + " bytes");
        }

        // ---- Stage 8: String encryption ----
        KBoxLog.stage(++stage, totalStages, "String encryption");
        // 条目 58: class literals are hidden AFTER class/package renaming, so the
        // encrypted binary name is the final runtime name (ClassRemapper only
        // rewrites LDC Type constants, never our ciphertext byte array).
        if (cfg.isEncryptStrings() && cfg.getStringEncryptionStrength() >= 2) {
            new com.kbox.core.reflection.ClassLiteralHider(graph, cfg).apply();
            // 条目 59/61/62: static/virtual call sites and static field
            // accesses become invokedynamic through KboxIndy, so no Methodref/
            // Fieldref to the real target survives in the constant pool.
            new com.kbox.core.reflection.IndyCallSiteRewriter(graph, cfg).apply();
        }
        // NOTE: the AES branch MUST be gated on cfg.isEncryptStrings(). The strength
        // knob defaults to 3, so `strength >= 3` alone made the AES string encryption
        // run even when the user had turned string encryption OFF — which then
        // referenced runtime classes (AntiDebug / HardwareKeyRing / KbnlKey) that the
        // packager only injects for isEncryptStrings() builds, so packaging aborted
        // ("would reference N missing KBox runtime class(es)") or the protected jar
        // died at run time with NoClassDefFoundError. This is exactly how the HTML
        // UI's default job failed.
        if (cfg.isEncryptStrings() && cfg.getStringEncryptionStrength() >= 3) {
            KBoxLog.info(TAG, "  Mode: AES-256-CTR (per-string IV, centralized decryptor, lazy cache"
                    + (nativeCryptoBlob != null ? ", native-decrypt sink" : "") + ")");
            // Native string-decrypt sink: when the native crypto layer is present the
            // decryptor first asks NativeCrypto to decrypt in C (plaintext lives only
            // on the native heap, transiently, and is wiped before the jstring is
            // returned); on null/unavailable it falls back to the byte-identical
            // JCE path. When the blob is absent the decryptor stays pure Java and
            // never references the NativeCrypto class (which the packager injects
            // only alongside the blob), so a no-toolchain build is still safe.
            new com.kbox.core.stringenc.AesStringEncryptor(graph, cfg, nativeCryptoBlob != null).apply();
        } else if (cfg.isWhiteboxStrings()) {
            KBoxLog.info(TAG, "  Mode: white-box (lookup-table decryption)");
            new com.kbox.core.stringenc.WhiteboxStringEncryptor(graph, cfg).apply();
        } else if (cfg.isScatterStrings() && cfg.isEncryptStrings()) {
            KBoxLog.info(TAG, "  Mode: scattered (inline decryption, 8 holders x 256 fields)");
            new com.kbox.core.stringenc.StringScatterer(graph, cfg).apply();
        } else {
            KBoxLog.info(TAG, "  Mode: " + (cfg.isEncryptStrings() ? "centralized XOR/AES" : "disabled"));
            new StringEncryptor(graph, cfg).encrypt();
        }
        report.metric("strings.strength", cfg.getStringEncryptionStrength())
                .metric("strings.mode", cfg.isEncryptStrings() ? "on" : "off");

        // ---- Stage 8b: Reflection gate (Phase2-L6b) ----
        // Wraps every Class.forName(String) call site with an FNV-1a allowlist check
        // (seeded from graph classes + keep-set). Runs after string encryption so the
        // synthetic holder's "_allow" int[] and the injected checks are themselves
        // opaque; JDK/boot prefixes pass, everything unmapped throws SecurityException.
        new com.kbox.core.reflection.ReflectionGateInjector(graph, cfg).apply();

        // ---- Stage 9: VMP injection (Virtual Machine Protection) ----
        // Runs AFTER JNIC so VMP only processes methods that were NOT
        // sunk to native. This avoids unnecessary VMP on methods that
        // are already compiled to C.
        KBoxLog.stage(++stage, totalStages, "VMP (Virtual Machine Protection)");
        if (cfg.isEnableVmp()) {
            new com.kbox.core.vmp.VmpRuntimeProtector(graph, cfg).load();
            injectVmp(graph);
        } else {
            KBoxLog.info(TAG, "  VMP disabled, skipping");
        }

        // ---- Stage 9b: VM原生化 (compile kbox_vmp_core.c -> vmp.bin) ----
        // Layer-4 hardening: moves the VMP interpreter body out of Java bytecode
        // into a packed native library (META-INF/kbox/vmp.bin). The runtime seam
        // (VmpInterpreterNative) executes VMP methods natively when the blob is
        // present and falls back to the byte-identical Java interpreter otherwise,
        // so a failed/missing native build never changes a protected app's output.
        byte[] vmpBlob = null;
        if (cfg.isEnableVmp() && cfg.isEnableVmpNative()) {
            KBoxLog.stage(++stage, totalStages, "VM原生化 (native VMP interpreter)");
            try {
                vmpBlob = com.kbox.core.jnic.NativeCompiler.compileVmp(
                        workDir, cfg.getCc(), cfg.isShieldNativeOutput());
                if (vmpBlob == null) {
                    KBoxLog.info(TAG, "  VM原生化 inactive — using byte-identical Java interpreter");
                } else {
                    KBoxLog.info(TAG, "  VMP native blob (packed): " + vmpBlob.length + " bytes");
                }
            } catch (Throwable t) {
                KBoxLog.warn(TAG, "  VM原生化 compile failed: " + t.getMessage()
                        + " (Java interpreter fallback)");
            }
        }

        // ---- Stage 10: Anti-analysis passes ----
        KBoxLog.stage(++stage, totalStages, "Anti-analysis (anti-decompiler + watermark + exception-jump)");
        new com.kbox.core.controlflow.AntiDecompiler(graph, cfg).apply();
        new com.kbox.core.controlflow.Watermarker(graph, cfg).apply();
        new com.kbox.core.controlflow.ExceptionJumpObfuscator(graph, cfg).apply();

        // ---- Stage 12c: kboxDedeobfShieldV1 dynamic-guard injection (S3/D/C/X build side) ----
        // Arms KBoxDedeobfGuard (D1-D5/C1/C2 + sentinel + X2 build-signature binding) from
        // the kept entry classes. Runs after renaming/transforms so injected references use
        // the final names and are not shredded by earlier passes. Prologue-only, stack-neutral.
        {
            boolean anyDedeobf = cfg.getSentinelInterleave() > 0 || cfg.getStackFrameRedirect() > 0
                    || cfg.getEntropyTimeAnchor() > 0 || cfg.getSelfWipeSections() > 0
                    || cfg.getProcessHeartbeat() > 0 || cfg.getHoneypotPe() > 0
                    || cfg.getOneTimeSemantic() > 0 || cfg.getLineageChain() > 0
                    || cfg.getSelfRefAuth() > 0 || cfg.getMultiRep() > 0
                    || cfg.getPolyGold() > 0 || cfg.getSignalPoison() > 0
                    || cfg.getBuildSigBind() > 0;
            if (anyDedeobf) {
                KBoxLog.stage(++stage, totalStages, "kboxDedeobfShieldV1 dynamic-guard injection (S3/D/C/X)");
                new com.kbox.core.obfu.DedeobfShieldInjector(graph, cfg).apply();
            }
        }

        // ---- Stage 12b: Null-guard injection ----
        // Injects null checks after Class.getResourceAsStream() calls so that
        // obfuscated resource paths returning null don't cause downstream NPE.
        KBoxLog.stage(++stage, totalStages, "Null-guard injection (getResourceAsStream safety)");
        new com.kbox.core.controlflow.ResourceNullGuardTransformer(graph, cfg).apply();

        // ---- Stage 9c: BFVM full method virtualization ----
        // Opt-in per-method via bfvmMethod / enableBfvm. Each selected method body is
        // compiled to an executable Brainfuck program (pure data initialiser) and its
        // body replaced by a thin stub calling the Brainfuck VM at runtime
        // (com.kbox.runtime.bfvm). Runs AFTER every other body-mutating pass so the
        // virtualized form is final; methods claimed by VMP/JNIC, ctors and bodies BFVM
        // cannot translate are skipped and keep their current obfuscated body.
        com.kbox.core.bfvm.BfvmMethodInjector.Result bfvmResult = null;
        if (cfg.isEnableBfvm()) {
            // P1-4：未显式点名时自动选方法（enableBfvm 单独打开也有意义）。
            java.util.Set<String> bfvmTargets = cfg.getBfvmMethods();
            if (bfvmTargets == null || bfvmTargets.isEmpty()) {
                bfvmTargets = com.kbox.core.bfvm.BfvmMethodInjector.autoSelect(
                        graph, cfg, cfg.getVmpMethods(), cfg.getNativeMethods(), 1500);
                KBoxLog.info(TAG, "  BFVM auto-select: " + bfvmTargets.size() + " candidate method(s)");
            }
            KBoxLog.stage(++stage, totalStages, "BFVM full method virtualization");
            bfvmResult = new com.kbox.core.bfvm.BfvmMethodInjector(
                    bfvmTargets, cfg.getVmpMethods(), cfg.getNativeMethods())
                    .apply(graph);
        }

        // ---- Stage 9d: K-OTP one-time programs (native-seeded) ----
        // 自写方案：把尚未被 BFVM/VMP/JNIC 认领的方法体编译成 BFVM 指令流，用
        // JNIC 原生库内隐藏的构建种子加密成 share 写入类文件；运行期还原 → 执行 →
        // 用运行期熵就地重随机。静态产物中没有稳定可反编译的方法体。
        if (cfg.isEnableOtp()) {
            KBoxLog.stage(++stage, totalStages, "K-OTP one-time programs");
            // Engine classes (honeypots / shield / runtime) must never be OTP'd.
            // They may have been renamed into a random package (renamePackages),
            // so resolve their FINAL names from the original com/kbox/ keys.
            java.util.Set<String> engineFinal = new java.util.LinkedHashSet<>();
            for (Map.Entry<String, String> en : classMap.entrySet()) {
                if (en.getKey().startsWith("com/kbox/")) engineFinal.add(en.getValue());
            }
            new com.kbox.core.otp.OtpMethodInjector(
                    graph, cfg, cfg.getVmpMethods(), cfg.getNativeMethods(),
                    bfvmResult == null ? null : new java.util.LinkedHashSet<>(bfvmResult.transformed),
                    engineFinal, jnic.getOtpNativeSeed())
                    .apply();
        }

        // Mark CF-modified classes: any non-library class whose bytecode was
        // potentially altered by control-flow, string encryption, VMP,
        // anti-decompiler, or exception-jump transforms. Classes that only
        // went through ClassRemapper keep their existing StackMapTable frames.
        if (cfg.isObfuscateControlFlow() || cfg.isEncryptStrings()
                || cfg.isScatterStrings() || cfg.isEnableVmp()
                || cfg.getAntiDecompilerLevel() > 0
                || cfg.isExceptionJumpObf() || cfg.isObfuscateConstants()) {
            for (String name : graph.getClasses().keySet()) {
                if (cfg.shouldProtectClass(name)) {
                    graph.markCfModified(name);
                }
            }
        }

        // ---- Stage 13: Resource obfuscation ----
        KBoxLog.stage(++stage, totalStages, "Resource obfuscation (rename + encrypt)");
        ResourceMapping resMapping = null;
        byte[] resSeed = null;
        if (cfg.isObfuscateResources() && !cfg.isBfBlobActive()) {
            // Forge/FML uses its own LaunchWrapper ClassLoader chain which
            // bypasses KBox's ResourceGuardClassLoader. Obfuscated resource
            // paths cannot be resolved, leading to NPE at runtime when
            // Class.getResourceAsStream() returns null for renamed resources.
            if (graph.getManifest() != null
                    && new String(graph.getManifest(), StandardCharsets.UTF_8).contains("TweakClass:")) {
                KBoxLog.warn(TAG, "obfuscateResources disabled: Forge/FML uses its own "
                        + "ClassLoader chain which cannot resolve KBox-obfuscated "
                        + "resource paths. Use obfuscateResources only with standalone jars.");
            } else {
                KBoxLog.progress(25, "Computing resource name mapping");
                resMapping = new ResourceNameObfuscator(graph, cfg).compute();
                KBoxLog.progress(50, "Generating AES-256 seed");
                resSeed = ResourceEncryptor.newSeed();
                KBoxLog.progress(75, "Encrypting resource bodies");
                new ResourceEncryptor(graph, cfg, resSeed).apply(resMapping);
                KBoxLog.progress(100, "Resource obfuscation complete");
            }
        } else if (cfg.isObfuscateResources()) {
            KBoxLog.info(TAG, "  Resource obfuscation subsumed by the BF blob "
                    + "(resources are packed into the RLE payload, not left readable)");
        } else {
            KBoxLog.info(TAG, "  Resource obfuscation disabled, skipping");
        }

        // ---- Stage 13a: KRYPTON-X 7.0 integration (opt-in) ----
        // Runs after the final resource pass and before native-lib packing /
        // packaging, so KX sees the fully renamed, string-encrypted, VMP/BF-processed
        // class tree and its artifacts travel through the same ClassGraph resource
        // set (Packager copies them under META-INF/kbox/kx/).
        if (cfg.isKryptonXEnabled()) {
            KBoxLog.stage(++stage, totalStages, "KRYPTON-X integration (validate + semantic apply)");
            runKryptonX(graph);
        }

        // ---- Stage 13b: Native library packing (protectNativeLibs) ----
        // 自动扫描 jar 全部目录的 .dll/.so/.dylib：.dll 走 kboXShield PE 完整加壳
        // （含函数级虚拟化/变异/平坦化），so/dylib 加密降级；产物以 KBNL blob 形式
        // 交给打包器写入 META-INF/kbox/natlib/，明文原生库不进产物 jar。
        com.kbox.core.packaging.NativeLibPacker.Result natLibs = null;
        if (cfg.isProtectNativeLibs()) {
            KBoxLog.stage(++stage, totalStages, "Native library packing (protectNativeLibs)");
            natLibs = com.kbox.core.packaging.NativeLibPacker.pack(graph, workDir, cfg);
            if (natLibs == null || natLibs.entries.isEmpty()) {
                KBoxLog.info(TAG, "  No native libraries found in jar"
                        + " (扫描 .dll/.so/.dylib 及以 .bin/.dat 等命名的共享库内容魔数)");
            }
        }

        // ---- Stage 14: Packaging ----
        KBoxLog.stage(++stage, totalStages, "Packaging (write jar + inject runtime + integrity hash)");
        // Phase3-L2a: EPL binning manifest — build once from the FINAL (post-rename)
        // native/VMP method sets so the audit file cross-references the shipped jar.
        byte[] epdManifest = com.kbox.core.analysis.AutoJnicVmpSelector
                .buildEpdManifest(graph, cfg);
        if (cfg.isBrainfuckLoader()) {
            // Brainfuck chaos mode: build the native decoder and assemble the
            // BF-protected jar (classes + resources hidden inside the payload).
            // One random symbol set per build is shared by BOTH the packer and
            // the native decoder, so every build ships a distinct program /
            // decoder pair (build-to-build polymorphism on the BF side too).
            com.kbox.core.brainfuck.BfSymbolSet bfSym =
                    com.kbox.core.brainfuck.BfSymbolSet.random();
            byte[] bfNativeBlob = com.kbox.core.brainfuck.BfNativeBuilder
                    .build(workDir, cfg.getCc(), bfSym, cfg.getRuntimeRenameMap()).packedBlob;
            Packager packager = new Packager();
            packager.writeBrainfuck(inputJar, outputJar, graph, mapping,
                    bfNativeBlob, jnicResult.packedBlob, cfg, bfSym, vmpBlob,
                    nativeCryptoBlob, epdManifest);
        } else {
            Packager packager = new Packager();
            packager.write(inputJar, outputJar, graph, mapping, jnicResult.libraryPath,
                    jnicResult.packedBlob, nativeCryptoBlob, cfg, resMapping, resSeed,
                    vmpBlob, epdManifest, natLibs);
        }

        // ---- Stage 14b: Deobfuscation mapping output ----
        // When mappingFile is configured, emit a ProGuard-compatible mapping so
        // stack traces can be de-obfuscated. Runs after packaging so the final
        // class/resource names are captured.
        if (cfg.getMappingFile() != null && !cfg.getMappingFile().isEmpty()) {
            KBoxLog.stage(++stage, totalStages, "Deobfuscation mapping output");
            com.kbox.core.name.MappingWriter.write(mapping, cfg, resMapping);
        }

        report.metric("output", outputJar.toString());


        // Announce the terminal stage BEFORE the report: the declared
        // denominator includes it, so comparing earlier always looks like drift.
        // ---- Done ----
        KBoxLog.stage(++stage, totalStages, "Complete");
        recorder.close();
        com.kbox.core.report.StagePlanCheck.record(report, totalStages, recorder.announcedCount());
        writeProtectionReport(workDir, report);
        long totalMs = System.currentTimeMillis() - startMs;
        KBoxLog.info(TAG, "========================================================");
        KBoxLog.info(TAG, "Protection complete in " + (totalMs / 1000.0) + "s");
        KBoxLog.info(TAG, "Output: " + outputJar);
        KBoxLog.info(TAG, "========================================================");
        KBoxLog.complete("Done in " + (totalMs / 1000.0) + "s — " + totalClasses + " classes protected");
        } catch (Throwable buildFailure) {
            // NextGen1219: an aborted build still reports the stage that died.
            recorder.stageFailed(buildFailure);
            recorder.close();
            writeProtectionReport(workDir, report);
            throw buildFailure;
        } finally {
            recorder.close();
        }
    }

    /**
     * KRYPTON-X 接入层：只做配置转换、validate/apply 调用与产物注入，
     * 不改动 {@link KxModule} 的任何语义。strict 拒绝直接抛错（不产出 jar）。
     */
    private void runKryptonX(ClassGraph graph) throws IOException {
        KxConfig kxCfg = KxConfig.fromProperties(kryptonXProperties());
        KxModule module = new KxModule();
        KxModule.ValidationResult vr = module.validate(kxCfg);
        for (String note : vr.getNotes()) {
            KBoxLog.info(TAG, "  KX: " + note);
        }
        for (String warning : vr.getWarnings()) {
            KBoxLog.warn(TAG, "  KX: " + warning);
        }
        if (!vr.isAccepted()) {
            throw new IOException("KRYPTON-X rejected (strict="
                    + kxCfg.isCompatibilityStrict() + "): " + vr.getErrors());
        }
        KBoxLog.info(TAG, "  KX config: " + kxCfg);

        KxModule.KxPipelineInput input =
                new KxModule.KxPipelineInput(graph.getClasses(), kxCfg, workDir);
        KxModule.KxResult res = module.apply(input);
        for (Map.Entry<String, String> e : res.getStats().entrySet()) {
            KBoxLog.info(TAG, "  KX stat " + e.getKey() + "=" + e.getValue());
        }
        if (res.isRejected()) {
            throw new IOException("KRYPTON-X rejected: " + res.getRejectionReason());
        }
        for (String failed : res.getFailedClasses()) {
            KBoxLog.warn(TAG, "  KX class rolled back: " + failed);
        }

        Path kxDir = res.getOutputDir();
        if (kxDir != null && Files.isDirectory(kxDir)) {
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(kxDir)) {
                for (Path f : ds) {
                    if (!Files.isRegularFile(f)) continue;
                    byte[] bytes = Files.readAllBytes(f);
                    String path = "META-INF/kbox/kx/" + f.getFileName().toString();
                    graph.getResources().put(path, bytes);
                    KBoxLog.info(TAG, "  KX artifact packaged: " + path
                            + " (" + bytes.length + " bytes)");
                }
            }
            KBoxLog.info(TAG, "  KX report: " + kxDir.resolve("report.txt"));
        } else if (res.isDisabled()) {
            KBoxLog.info(TAG, "  KX disabled by config (mode=traditional)");
        }
        KBoxLog.info(TAG, "  KX status: " + res.getStatus()
                + ", success=" + res.isSuccess()
                + ", failedClasses=" + res.getFailedClasses().size()
                + ", skippedClasses=" + res.getSkippedClasses().size());
    }

    /** ProtectionConfig → kryptonX.* properties（取值已由 ConfigLoader 校验）。 */
    private Properties kryptonXProperties() {
        Properties p = new Properties();
        p.setProperty("kryptonX.enabled", Boolean.toString(cfg.isKryptonXEnabled()));
        p.setProperty("kryptonX.mode", cfg.getKryptonXMode());
        p.setProperty("kryptonX.grain.enabled", Boolean.toString(cfg.isKryptonXGrain()));
        p.setProperty("kryptonX.language.enabled", Boolean.toString(cfg.isKryptonXLanguage()));
        p.setProperty("kryptonX.runtime.backend", cfg.getKryptonXRuntimeBackend());
        p.setProperty("kryptonX.cryptography.enabled", Boolean.toString(cfg.isKryptonXCryptography()));
        p.setProperty("kryptonX.cryptography.algorithmProfile", cfg.getKryptonXAlgorithmProfile());
        p.setProperty("kryptonX.distributedKey.enabled", Boolean.toString(cfg.isKryptonXDistributedKey()));
        p.setProperty("kryptonX.distributedKey.mode", cfg.getKryptonXDistributedKeyMode());
        p.setProperty("kryptonX.authorization.enabled", Boolean.toString(cfg.isKryptonXAuthorization()));
        p.setProperty("kryptonX.leakage.enabled", Boolean.toString(cfg.isKryptonXLeakage()));
        p.setProperty("kryptonX.formalVerification.enabled",
                Boolean.toString(cfg.isKryptonXFormalVerification()));
        p.setProperty("kryptonX.hardwareValidation.enabled",
                Boolean.toString(cfg.isKryptonXHardwareValidation()));
        p.setProperty("kryptonX.compatibility.strict",
                Boolean.toString(cfg.isKryptonXCompatibilityStrict()));
        return p;
    }

    /** Resolves the application entry point: explicit override → manifest
     *  Main-Class → Spring Boot Start-Class → the single
     *  {@code public static void main(String[])} in the graph. Returns
     *  {@code null} when there is none or the scan is ambiguous (the caller then
     *  needs {@code --main-class}). */
    private static String resolveEntryPoint(ProtectionConfig cfg, ClassGraph graph) {
        if (cfg.getMainClass() != null) return cfg.getMainClass();
        String m = graph.getManifestMainClass();
        if (m == null) m = graph.getManifestStartClass();
        if (m != null) return m;
        String found = null;
        for (java.util.Map.Entry<String, org.objectweb.asm.tree.ClassNode> e
                : graph.getClasses().entrySet()) {
            org.objectweb.asm.tree.ClassNode cn = e.getValue();
            if ((cn.access & org.objectweb.asm.Opcodes.ACC_PUBLIC) == 0) continue;
            for (org.objectweb.asm.tree.MethodNode mn : cn.methods) {
                if (!"main".equals(mn.name) || !"([Ljava/lang/String;)V".equals(mn.desc)) continue;
                int need = org.objectweb.asm.Opcodes.ACC_STATIC | org.objectweb.asm.Opcodes.ACC_PUBLIC;
                if ((mn.access & need) != need) continue;
                if (found != null) return null;   // ambiguous → require --main-class
                found = cn.name.replace('/', '.');
            }
        }
        return found;
    }

    /** Prints a summary of which features are enabled/disabled. */
    private void printFeatureSummary() {
        KBoxLog.info(TAG, "Feature summary:");
        KBoxLog.info(TAG, "  [x] Rename identifiers:     " + cfg.isRenameIdentifiers());
        KBoxLog.info(TAG, "  [x] Whitebox/strings:     " + (cfg.isWhiteboxStrings() ? "whitebox"
                + (cfg.isObfuscateConstants() ? "+const-obf" : "") : cfg.isEncryptStrings() ? "on" : "off"));
        KBoxLog.info(TAG, "  [x] Control-flow obf:       " + cfg.isObfuscateControlFlow()
                + " (strength=" + cfg.getControlFlowStrength() + ")");
        KBoxLog.info(TAG, "  [x] Class encryption:       " + cfg.isEncryptClasses()
                + (cfg.isEncryptClasses()
                    ? (cfg.isBrainfuckLoader() ? " (subsumed by BF blob)"
                                               : " (AES-256-GCM, anti-dump)")
                    : ""));
        KBoxLog.info(TAG, "  [x] VMP:                    " + cfg.isEnableVmp());
        KBoxLog.info(TAG, "  [x] BFVM (full BF VM):     " + cfg.isEnableBfvm()
                + (cfg.isEnableBfvm() ? " (" + cfg.getBfvmMethods().size() + " methods)" : ""));
        KBoxLog.info(TAG, "  [x] BrainfuckShield(2nd VM):" + cfg.isBrainfuckShield()
                + (cfg.isBrainfuckShield() ? " (tape-dialect L3, level=" + cfg.getBrainfuckShieldLevel() + ")" : ""));
        KBoxLog.info(TAG, "  [x] JNIC:                   " + cfg.isEnableJnic());
        KBoxLog.info(TAG, "  [x] Resource obfuscation:   " + cfg.isObfuscateResources()
                + (cfg.isObfuscateResources() && cfg.isBrainfuckLoader()
                    ? " (subsumed by BF blob)" : ""));
        KBoxLog.info(TAG, "  [x] Kotlin metadata fix:   " + cfg.isFixKotlinMetadata());
        KBoxLog.info(TAG, "  [x] Anti-decompiler level: " + cfg.getAntiDecompilerLevel()
                + (cfg.getAntiDecompilerLevel() >= 3 ? " (max: goto-chain+ex-bomb+inner-cycle+cp-bomb)"
                    : cfg.getAntiDecompilerLevel() >= 2 ? " (medium: goto-chain+ex-bomb+inner-cycle)"
                    : cfg.getAntiDecompilerLevel() >= 1 ? " (light: goto-chain)"
                    : " (disabled)"));
        KBoxLog.info(TAG, "  [x] Anti-debug:            " + cfg.isAntiDebug()
                + (cfg.isAntiDebug() ? " (JDWP/JVMTI/timing/attach detection)" : ""));
        KBoxLog.info(TAG, "  [x] VMP self-check:        " + cfg.isVmpSelfCheck());
        KBoxLog.info(TAG, "  [x] Watermark:             " + (cfg.getWatermark() != null ? "'" + cfg.getWatermark() + "'" : "(none)"));
        KBoxLog.info(TAG, "  [x] Integrity check:      " + cfg.isIntegrityCheck()
                + (cfg.isIntegrityCheck() ? " (SHA-256, anti-repackage)" : ""));
        KBoxLog.info(TAG, "  [x] Exception-jump obf:    " + cfg.isExceptionJumpObf());
        KBoxLog.info(TAG, "  [x] Native anti-hook:      " + cfg.isNativeAntiHook()
                + (cfg.isNativeAntiHook() ? " (entry integrity + env scrub)" : ""));
        KBoxLog.info(TAG, "  [x] Null-guard:            " + cfg.isNullGuard()
                + (cfg.isNullGuard() ? " (getResourceAsStream NPE prevention)" : ""));
        KBoxLog.info(TAG, "  [x] Keep prefixes:         " + cfg.getKeepPrefixes());
        KBoxLog.info(TAG, "--------------------------------------------------------");
    }

    /** Translates & injects VMP code for every configured vmpMethod that is supported. */
    @SuppressWarnings("unchecked")
    private void injectVmp(ClassGraph graph) {
        // BrainfuckShield（二次虚拟化）: 每构建随机 buildSalt + 强度。buildSalt 内嵌于
        // 磁带 header，运行期从 header 读回，无需任何跨进程共享的稳定键；方言由
        // 每方法 K + buildSalt 派生，故方法间/构建间全异。BrainfuckShield 只适配 ISA v1。
        int bfLevel = cfg.isBrainfuckShield() ? Math.max(1, cfg.getBrainfuckShieldLevel()) : 0;
        int bfBuildSalt = bfLevel > 0
                ? com.kbox.core.brainfuckshield.BfMethodInjector.newBuildSalt() : 0;
        VmpMethodInjector injector = new VmpMethodInjector(bfLevel, bfBuildSalt);
        com.kbox.core.vmp.VmpCoverageReport coverage =
                new com.kbox.core.vmp.VmpCoverageReport();
        Map<String, VmpTranslator.Result> perMethod = new HashMap<>();
        int vmpIsa = cfg.getVmpIsa();
        boolean heteroEnabled = cfg.isVmpHetero();
        long heteroBuildSeed = com.kbox.core.util.DetRandom.derive("vmp-hetero", "build");
        List<com.kbox.core.vmp.HeteroVmp.Arch> heteroArchs = heteroEnabled
                ? com.kbox.core.vmp.HeteroVmp.enabled(cfg.getVmpArchitectures(), heteroBuildSeed)
                : new ArrayList<com.kbox.core.vmp.HeteroVmp.Arch>();
        if (heteroEnabled && bfLevel > 0) {
            throw new KBoxException("BrainfuckShield cannot be combined with heterogeneous VMP");
        }
        if (heteroEnabled && heteroArchs.isEmpty()) {
            throw new KBoxException("heterogeneous VMP requested but no architecture is enabled");
        }
        int total = 0;
        for (String key : cfg.getVmpMethods()) {
            int hash = key.indexOf('#');
            String owner = hash > 0 ? key.substring(0, hash) : key;
            if (cfg.isExcludedFromVmp(owner)) { coverage.addExcluded(); continue; }
            ClassNode ownerNode = graph.getClasses().get(owner);
            if (ownerNode != null
                    && (ownerNode.access & (0x0200 /* INTERFACE */ | 0x2000 /* ANNOTATION */)) != 0) {
                coverage.addExcluded();
                continue;
            }
            total++;
        }
        coverage.setConfigured(total);
        int idx = 0;
        KBoxLog.info(TAG, "  VMP methods to find: " + total
                + (heteroEnabled ? " (hetero " + cfg.getVmpArchitectures() + ")"
                        : " (ISA v" + vmpIsa + ")")
                + " keys: " + new ArrayList<>(cfg.getVmpMethods()));
        if (heteroEnabled) {
            StringBuilder an = new StringBuilder();
            for (com.kbox.core.vmp.HeteroVmp.Arch a : heteroArchs) {
                if (an.length() > 0) an.append(',');
                an.append(a.key).append('/').append(a.cliName);
            }
            KBoxLog.info(TAG, "  VMP hetero: arch=" + an
                    + " camouflage=" + cfg.getVmpCamouflage()
                    + " coupling=" + cfg.getVmpStateCoupling()
                    + " mutation=" + cfg.isVmpDynamicMutation());
        }
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            ClassNode cn = e.getValue();
            if (cfg.isExcludedFromVmp(cn.name)) continue;
            if ((cn.access & (0x0200 /* INTERFACE */ | 0x2000 /* ANNOTATION */)) != 0) continue;
            for (MethodNode mn : (List<MethodNode>) cn.methods) {
                String key = ProtectionConfig.memberKey(cn.name, mn.name, mn.desc);
                boolean isVmp = cfg.getVmpMethods().contains(key);
                if (isVmp) {
                    KBoxLog.debug(TAG, "  VMP MATCH: " + key + " -> " + cn.name + "." + mn.name + mn.desc);
                }
                if (!isVmp) continue;

                if (heteroEnabled) {
                    try {
                        VmpTranslator.Result hr = translateHetero(cn, mn, key,
                                heteroArchs, heteroBuildSeed, cfg, bfLevel, coverage);
                        perMethod.put(cn.name + "#" + mn.name + "#" + mn.desc, hr);
                        idx++;
                        KBoxLog.info(TAG, "  VMP hetero " + key + " -> "
                                + hr.heteroPlan.desc + " backend=v" + hr.isaVersion);
                        KBoxLog.progress(100 * idx / Math.max(total, 1),
                                "Translated hetero " + idx + "/" + total + ": " + key);
                    } catch (Exception ex) {
                        String reason = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                        KBoxLog.warn("vmp", "VMP hetero failed for " + key + ": " + reason);
                        coverage.addFailed(key, reason);
                    }
                    continue;
                }

                if (vmpIsa == 2) {
                    // V2 has an independent fixed-record container and interpreter;
                    // legacy V1 post-passes must never run on V2 code.
                    if (bfLevel > 0) {
                        coverage.addUnsupported(key, "BrainfuckShield is only compatible with VMP ISA 1");
                        KBoxLog.warn("vmp", "V2 VMP rejected for " + key + ": BrainfuckShield requires ISA 1");
                        continue;
                    }
                    String ineligible = v2Ineligible(mn);
                    if (ineligible != null) {
                        coverage.addUnsupported(key, ineligible);
                        KBoxLog.warn("vmp", "Method not V2 VMP-supported: " + key + " (" + ineligible + ")");
                        continue;
                    }
                    try {
                        VmpTranslator.Result r = VmpTranslatorV2.translate(mn, cfg.getVmpInterleave());
                        if (r.isaVersion != 2) {
                            throw new IllegalStateException("VmpTranslatorV2 returned ISA " + r.isaVersion);
                        }
                        perMethod.put(cn.name + "#" + mn.name + "#" + mn.desc, r);
                        idx++;
                        KBoxLog.progress(100 * idx / Math.max(total, 1),
                                "Translated V2 " + idx + "/" + total + ": " + key);
                    } catch (Exception ex) {
                        String reason = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                        KBoxLog.warn("vmp", "VMP V2 translate failed for " + key + ": " + reason);
                        coverage.addFailed(key, reason);
                    }
                    continue;
                }

                if (vmpIsa == 3) {
                    // V3 is an independent register-machine ISA. Legacy V1 post-passes
                    // and BrainfuckShield are intentionally not applied to its container.
                    if (bfLevel > 0) {
                        coverage.addUnsupported(key, "BrainfuckShield is only compatible with VMP ISA 1");
                        KBoxLog.warn("vmp", "V3 VMP rejected for " + key + ": BrainfuckShield requires ISA 1");
                        continue;
                    }
                    String ineligible = v3Ineligible(cn, mn);
                    if (ineligible != null) {
                        coverage.addUnsupported(key, ineligible);
                        KBoxLog.warn("vmp", "Method not V3 VMP-supported: " + key + " (" + ineligible + ")");
                        continue;
                    }
                    try {
                        VmpTranslator.Result r = (mn.name.equals("<init>") || mn.name.equals("<clinit>"))
                                ? VmpTranslatorV3.translateShell(cn.name, cn.superName, mn, cfg.getVmpInterleave())
                                : VmpTranslatorV3.translate(cn.name, mn, cfg.getVmpInterleave());
                        if (r.isaVersion != VmpOpV3.VERSION) {
                            throw new IllegalStateException("VmpTranslatorV3 returned ISA " + r.isaVersion);
                        }
                        int expectedRegisters = r.maxLocals + r.maxStack + VmpTranslatorV3.SCRATCH_REGISTERS;
                        if (r.registerCount != expectedRegisters) {
                            throw new IllegalStateException("V3 register frame mismatch: " + r.registerCount
                                    + " != " + expectedRegisters);
                        }
                        perMethod.put(cn.name + "#" + mn.name + "#" + mn.desc, r);
                        idx++;
                        KBoxLog.progress(100 * idx / Math.max(total, 1),
                                "Translated V3 " + idx + "/" + total + ": " + key);
                    } catch (Exception ex) {
                        if (System.getProperty("kbox.debug.v3") != null) ex.printStackTrace();
                        String reason = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                        KBoxLog.warn("vmp", "VMP V3 translate failed for " + key + ": " + reason);
                        coverage.addFailed(key, reason);
                    }
                    continue;
                }

                if (vmpIsa != 1) {
                    coverage.addUnsupported(key, "unsupported vmpIsa " + vmpIsa);
                    continue;
                }

                if (!VmpTranslator.isSupported(mn)) {
                    KBoxLog.warn("vmp", "Method not VMP-supported: " + key + " (falling back)");
                    coverage.addUnsupported(key, "instruction outside V1 ISA support matrix");
                    continue;
                }
                try {
                    VmpTranslator.Result r = VmpTranslator.translate(mn, cfg.getVmpInterleave());

                    try {
                        com.kbox.core.vmp.VmpPassPipeline.Result passes =
                                com.kbox.core.vmp.VmpPassPipeline.apply(
                                        r.code, r.exceptions, cfg.isObfuscateControlFlow());

                        passes = com.kbox.core.vmp.VmpPassPipeline.verifyOrOriginal(
                                r.code, r.exceptions, passes);
                        if (passes.rolledBack) {
                            coverage.addPassRollback(key, passes.verification.status.toString());
                            KBoxLog.warn("vmp", "Post-pass rolled back for " + key + ": "
                                    + passes.verification.status + " - " + passes.verification.detail);
                        }

                        int newMaxLocals = com.kbox.core.vmp.VmpPassPipeline
                                .computeMaxLocals(passes.code);
                        r = new VmpTranslator.Result(passes.code, r.cpRaw,
                                Math.max(r.maxLocals, newMaxLocals),
                                r.maxStack + (passes.code == r.code ? 0 : 1), r.argCount,
                                passes.exceptions, r.retSort, 1);
                    } catch (Exception passEx) {
                        KBoxLog.warn("vmp", "VMP passes failed for " + key
                                + ": " + passEx.getMessage() + " (using original code)");
                    }

                    perMethod.put(cn.name + "#" + mn.name + "#" + mn.desc, r);
                    idx++;
                    KBoxLog.progress(100 * idx / Math.max(total, 1),
                            "Translated " + idx + "/" + total + ": " + key);
                } catch (Exception ex) {
                    String reason = ex.getClass().getSimpleName() + ": " + ex.getMessage();
                    KBoxLog.warn("vmp", "VMP translate failed for " + key + ": " + reason);
                    coverage.addFailed(key, reason);
                }
            }
        }
        Map<String, VmpTranslator.Result> translatedMethods = new HashMap<>(perMethod);
        java.util.Set<String> injectedMethods = new java.util.HashSet<>();
        for (Map.Entry<String, ClassNode> e : graph.getClasses().entrySet()) {
            injectedMethods.addAll(injector.rewrite(e.getValue(), perMethod));
        }
        for (Map.Entry<String, VmpTranslator.Result> e : translatedMethods.entrySet()) {
            if (injectedMethods.contains(e.getKey())) {
                coverage.addInjected(e.getKey(), e.getValue().code.length, e.getValue().isaVersion);
            } else {
                coverage.addInjectionFailed(e.getKey(), "class-level injection failed or rolled back");
            }
        }
        KBoxLog.info(TAG, "  VMP: " + injectedMethods.size() + " methods injected ("
                + (heteroEnabled ? "hetero" : "ISA v" + vmpIsa) + ")");
        coverage.write(workDir.resolve("vmp-coverage.txt").toString());
        if (heteroEnabled) writeHeteroReport(workDir, translatedMethods, injectedMethods);
        if (this.report != null) {
            this.report.metric("vmp.injected", injectedMethods.size());
            this.report.metric("vmp.configured", total);
            if (heteroEnabled) this.report.metric("vmp.hetero.methods", injectedMethods.size());
        }
    }

    private static VmpTranslator.Result translateHetero(ClassNode cn, MethodNode mn,
                                                       String key,
                                                       List<com.kbox.core.vmp.HeteroVmp.Arch> enabled,
                                                       long buildSeed,
                                                       ProtectionConfig cfg,
                                                       int bfLevel,
                                                       com.kbox.core.vmp.VmpCoverageReport coverage) {
        if (bfLevel > 0) {
            throw new KBoxException("BrainfuckShield is incompatible with heterogeneous VMP");
        }
        com.kbox.core.vmp.HeteroVmp.Arch primary =
                com.kbox.core.vmp.HeteroVmp.pick(enabled, key, buildSeed, 0);
        List<com.kbox.core.vmp.HeteroVmp.Arch> candidates = new ArrayList<>();
        candidates.add(primary);
        for (com.kbox.core.vmp.HeteroVmp.Arch a : enabled) {
            if (a != primary) candidates.add(a);
        }
        StringBuilder why = new StringBuilder();
        for (com.kbox.core.vmp.HeteroVmp.Arch arch : candidates) {
            String inelig = v3Ineligible(cn, mn);
            if (inelig != null) {
                why.append(arch.key).append("/v3:").append(inelig).append("; ");
                continue;
            }
            try {
                VmpTranslator.Result r = (mn.name.equals("<init>") || mn.name.equals("<clinit>"))
                        ? VmpTranslatorV3.translateShell(cn.name, cn.superName, mn,
                                cfg.getVmpInterleave())
                        : VmpTranslatorV3.translate(cn.name, mn, cfg.getVmpInterleave());
                if (r.isaVersion != VmpOpV3.VERSION) {
                    throw new IllegalStateException("VmpTranslatorV3 returned ISA " + r.isaVersion);
                }
                int expectedRegisters = r.maxLocals + r.maxStack + VmpTranslatorV3.SCRATCH_REGISTERS;
                if (r.registerCount != expectedRegisters) {
                    throw new IllegalStateException("V3 register frame mismatch: "
                            + r.registerCount + " != " + expectedRegisters);
                }
                r.heteroPlan = com.kbox.core.vmp.HeteroVmp.plan(
                        arch, key, buildSeed, cfg.isVmpDynamicMutation(),
                        cfg.getVmpCamouflage(), cfg.getVmpStateCoupling(), enabled);
                // KH2 independent bundle: no legacy V1/V2/V3 backend selection.
                r.heteroPlan.backendKind = 0;
                return r;
            } catch (Throwable t) {
                if (System.getProperty("kbox.debug.v3") != null) t.printStackTrace();
                why.append(arch.key).append("/v3:")
                        .append(t.getClass().getSimpleName()).append(':')
                        .append(t.getMessage()).append("; ");
            }
        }
        throw new KBoxException("no compatible heterogeneous V3 architecture (" + why + ")");
    }

    private static VmpTranslator.Result applyV1PostPasses(VmpTranslator.Result r, String key,
                                                          com.kbox.core.vmp.VmpCoverageReport coverage,
                                                          boolean controlFlow) {
        try {
            com.kbox.core.vmp.VmpPassPipeline.Result passes =
                    com.kbox.core.vmp.VmpPassPipeline.apply(
                            r.code, r.exceptions, controlFlow);
            passes = com.kbox.core.vmp.VmpPassPipeline.verifyOrOriginal(r.code, r.exceptions, passes);
            if (passes.rolledBack) {
                coverage.addPassRollback(key, passes.verification.status.toString());
                KBoxLog.warn("vmp", "Post-pass rolled back for " + key + ": "
                        + passes.verification.status + " - " + passes.verification.detail);
            }
            int newMaxLocals = com.kbox.core.vmp.VmpPassPipeline.computeMaxLocals(passes.code);
            return new VmpTranslator.Result(passes.code, r.cpRaw,
                    Math.max(r.maxLocals, newMaxLocals),
                    r.maxStack + (passes.code == r.code ? 0 : 1), r.argCount,
                    passes.exceptions, r.retSort, 1);
        } catch (Exception passEx) {
            KBoxLog.warn("vmp", "VMP passes failed for " + key
                    + ": " + passEx.getMessage() + " (using original code)");
            return r;
        }
    }

    private static void writeHeteroReport(Path workDir,
                                          Map<String, VmpTranslator.Result> translated,
                                          java.util.Set<String> injected) {
        try {
            StringBuilder sb = new StringBuilder();
            sb.append("KBOX VMP HETERO REPORT\n");
            int[] counts = new int[8];
            int ok = 0;
            for (Map.Entry<String, VmpTranslator.Result> e : translated.entrySet()) {
                com.kbox.core.vmp.HeteroVmp.Plan p = e.getValue().heteroPlan;
                if (p == null) continue;
                boolean done = injected.contains(e.getKey());
                if (done) { ++ok; counts[p.arch.id]++; }
                sb.append(done ? "INJECTED " : "FAILED   ").append(e.getKey())
                  .append(" arch=").append(p.arch.key).append('/').append(p.arch.model)
                  .append(" role=").append(p.roleName)
                  .append(" backend=v").append(p.backendKind)
                  .append(" engine=KH2/independent handlers=7 integrity=aead+crc")
                  .append(" layers=").append(p.desc)
                  .append(" schedule=");
                for (int i = 0; i < p.schedule.length; ++i) {
                    if (i > 0) sb.append(',');
                    sb.append(p.schedule[i]);
                }
                sb.append(" coupling=").append(p.couplingDepth).append('\n');
            }
            sb.append("summary: injected=").append(ok).append('/').append(translated.size()).append('\n');
            sb.append("arch_histogram:");
            for (int i = 1; i <= 7; ++i) sb.append(' ').append(com.kbox.core.vmp.HeteroVmp.byId(i).key)
                    .append('=').append(counts[i]);
            sb.append('\n');
            Files.createDirectories(workDir);
            Files.write(workDir.resolve("vmp-hetero-report.txt"),
                    sb.toString().getBytes(StandardCharsets.UTF_8));
            KBoxLog.info(TAG, "  VMP hetero report: " + workDir.resolve("vmp-hetero-report.txt"));
        } catch (IOException e) {
            KBoxLog.warn(TAG, "  Could not write VMP hetero report: " + e.getMessage());
        }
    }

    private static String v3Ineligible(ClassNode cn, MethodNode mn) {
        if ((mn.access & (org.objectweb.asm.Opcodes.ACC_NATIVE | org.objectweb.asm.Opcodes.ACC_ABSTRACT)) != 0) {
            return "native/abstract method has no Code attribute";
        }
        try {
            if ("<init>".equals(mn.name) || "<clinit>".equals(mn.name)) {
                if ("<clinit>".equals(mn.name) && VmpTranslatorV3.hasStaticFinalWrite(cn, mn)) {
                    return "V3 class-initializer static-final writes remain unsupported";
                }
                return VmpTranslatorV3.shellIneligibilityReason(cn.name, cn.superName, mn);
            }
            return VmpTranslatorV3.ineligibilityReason(mn);
        } catch (Throwable t) {
            return "V3 support analysis failed: " + t.getClass().getSimpleName() + ": " + t.getMessage();
        }
    }


    private static String v2Ineligible(MethodNode mn) {
        if (mn.name.equals("<init>") || mn.name.equals("<clinit>")) {
            return "constructors and class initializers are not virtualized by V2";
        }
        if ((mn.access & (org.objectweb.asm.Opcodes.ACC_NATIVE | org.objectweb.asm.Opcodes.ACC_ABSTRACT)) != 0) {
            return "native/abstract method has no Code attribute";
        }
        try {
            if (!VmpTranslatorV2.isSupported(mn)) {
                return "instruction outside V2 ISA support matrix";
            }
        } catch (Throwable t) {
            return "V2 support analysis failed: " + t.getMessage();
        }
        return null;
    }

    /**
     * NextGen1219: JNIC coverage report. Unlike the VMP report this lists every
     * configured method with its outcome and, when translation failed, the exact
     * reason string produced by the orchestrator. Never throws: a report failure
     * must not abort an otherwise valid build.
     */
    /**
     * NextGen1219: writes protection-report.txt / .json next to the build.
     * I/O failure is logged but never aborts a valid build.
     */
    private static void writeProtectionReport(Path workDir,
                                              com.kbox.core.report.ProtectionReport report) {
        try {
            Files.createDirectories(workDir);
            Files.write(workDir.resolve("protection-report.txt"),
                    report.renderText().getBytes(StandardCharsets.UTF_8));
            Files.write(workDir.resolve("protection-report.json"),
                    report.renderJson().getBytes(StandardCharsets.UTF_8));
            KBoxLog.info(TAG, "  Protection report: " + workDir.resolve("protection-report.txt"));
        } catch (IOException e) {
            KBoxLog.warn(TAG, "  Could not write protection report: " + e.getMessage());
        }
    }

    private static void writeJnicCoverageReport(Path workDir,
                                                JnicOrchestrator.Result result) {
        try {
            Path p = workDir.resolve("jnic-coverage.txt");
            Files.write(p, JnicOrchestrator.coverageReport(result)
                    .getBytes(StandardCharsets.UTF_8));
            int pct = result.configuredCount == 0 ? 0
                    : (100 * result.translatedCount / result.configuredCount);
            KBoxLog.info(TAG, "  JNIC coverage: " + result.translatedCount + "/"
                    + result.configuredCount + " (" + pct + "%), report: " + p);
        } catch (IOException e) {
            KBoxLog.warn(TAG, "  Could not write JNIC coverage report: " + e.getMessage());
        }
    }

    /**
     * Remaps native/VMP method keys after identifier renaming.  Keys are stored
     * in {@code owner#name#desc} format (see {@code ProtectionConfig.memberKey}).
     * This rewrites both owner and method name using the mapping so that
     * JNI_OnLoad's FindClass finds the renamed class and method.
     */
    /** Rewrites every internal class name embedded in a JVM method descriptor. */
    private static String remapDescriptor(String desc, Map<String, String> classMap) {
        if (desc == null || desc.isEmpty() || classMap == null || classMap.isEmpty()) return desc;
        StringBuilder out = new StringBuilder(desc.length() + 16);
        int i = 0;
        while (i < desc.length()) {
            char c = desc.charAt(i);
            if (c == 'L') {
                int semi = desc.indexOf(';', i + 1);
                if (semi < 0) { out.append(desc.substring(i)); break; }
                String old = desc.substring(i + 1, semi);
                out.append('L').append(classMap.getOrDefault(old, old)).append(';');
                i = semi + 1;
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    /** Remaps a configured owner#name#desc key after class/member renaming. */
    private static String remapMemberKey(String key, Map<String, String> classMap, Mapping mapping) {
        int hash1 = key.indexOf('#');
        if (hash1 <= 0) return key;
        String oldOwner = key.substring(0, hash1);
        String rest = key.substring(hash1 + 1);
        int hash2 = rest.indexOf('#');
        if (hash2 <= 0) return key;
        String oldName = rest.substring(0, hash2);
        String desc = rest.substring(hash2 + 1);
        String oldInternal = oldOwner.replace('.', '/');
        String newOwner = classMap.getOrDefault(oldInternal, oldOwner).replace('/', '.');
        String newName = mapping.mapMethod(oldInternal, oldName, desc);
        String newDesc = remapDescriptor(desc, classMap);
        return newOwner + "#" + newName + "#" + newDesc;
    }
    private static void remapNativeMethodKeys(com.kbox.core.config.ProtectionConfig cfg,
                                              Mapping mapping) {
        Map<String, String> classMap = mapping.getClassMap();
        if (classMap.isEmpty()) return;

        KBoxLog.debug(TAG, "  remapNativeMethodKeys: classMap has " + classMap.size() + " entries");

        List<String> oldNative = new ArrayList<>(cfg.getNativeMethods());
        cfg.getNativeMethods().clear();
        for (String key : oldNative) {
            String newKey = remapMemberKey(key, classMap, mapping);
            if (!key.equals(newKey)) KBoxLog.debug(TAG, "  remap native: " + key + " -> " + newKey);
            cfg.getNativeMethods().add(newKey);
        }

        List<String> oldVmp = new ArrayList<>(cfg.getVmpMethods());
        cfg.getVmpMethods().clear();
        for (String key : oldVmp) {
            String newKey = remapMemberKey(key, classMap, mapping);
            if (!key.equals(newKey)) KBoxLog.debug(TAG, "  remap vmp: " + key + " -> " + newKey);
            cfg.getVmpMethods().add(newKey);
        }

        // BFVM method keys are remapped exactly like VMP keys: the BFVM stage runs
        // after renaming, so the configured owner/method must match the renamed class.
        List<String> oldBfvm = new ArrayList<>(cfg.getBfvmMethods());
        cfg.getBfvmMethods().clear();
        for (String key : oldBfvm) {
            String newKey = remapMemberKey(key, classMap, mapping);
            if (!key.equals(newKey)) KBoxLog.debug(TAG, "  remap bfvm: " + key + " -> " + newKey);
            cfg.getBfvmMethods().add(newKey);
        }
    }
}
