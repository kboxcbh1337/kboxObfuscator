package com.kbox.core.config;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import com.kbox.core.KBoxException;
import com.kbox.core.log.KBoxLog;

/**
 * Immutable protection configuration. Built either from the YAML-ish config
 * file (see {@link ConfigLoader}) or programmatically by the CLI/Maven plugin.
 *
 * <p>Every toggle has a safe default so an empty config still produces a
 * working, obfuscated output.
 */
public final class ProtectionConfig {

    /**
     * Obfuscation scope controlling which classes/resources are processed.
     * <ul>
     *   <li>{@link #ALL} - obfuscate all classes and resources</li>
     *   <li>{@link #SELECTIVE} - only obfuscate classes/resources matching the
     *       include patterns</li>
     *   <li>{@link #EXCLUDE} - obfuscate all except those matching the exclude
     *       patterns</li>
     * </ul>
     */
    public enum ObfuscationScope {
        /** Obfuscate all classes and resources. */
        ALL,
        /** Only obfuscate classes/resources matching include patterns. */
        SELECTIVE,
        /** Obfuscate all except those matching exclude patterns. */
        EXCLUDE
    }

    // --- Toggle flags ---
    private boolean renameIdentifiers = true;
    private boolean encryptStrings = true;
    private boolean obfuscateControlFlow = true;
    /** Obfuscate the launcher's entry point: the real Main-Class name stored in
     *  {@code Original-Main-Class} is XOR-masked with a per-build random seed so a
     *  casual manifest/dump inspection can't trivially identify the application's
     *  {@code main()} class. The launcher transparently un-masks it at boot. */
    private boolean obfuscateEntryPoint = true;
    private boolean encryptClasses = false;       // off by default: harder to debug
    private boolean enableVmp = false;            // opt-in: per-method via marker
    private boolean vmpProtectRuntime = false;    // opt-in: VMP-protect runtime decryption methods (experimental)
    /** BFVM（完整方法虚拟化）: opt-in per-method via {@code bfvmMethod}. 把每个选中的
     *  方法体编译成可执行的 Brainfuck 程序（纯数据初始化器），运行期经
     *  {@code com.kbox.runtime.bfvm} 的 Brainfuck VM 解释执行。是 BrainfuckShield
     *  （VMP 磁带化）之外的独立虚拟化路线：把真实 JVM 字节码整体变成 BF 程序。 */
    private boolean enableBfvm = false;
    /**
     * K-OTP：自写「一次性程序」保护（Native-Seeded One-Time Program）。
     *
     * <p>每个被选中的方法体先编译成 BFVM 指令流 {@code P}，再用**原生库内隐藏的
     * 构建种子**派生的 keystream 加密成 share {@code A = P ⊕ ks(seed, site, epoch, chain)}；
     * 类文件里只保留 A 与运行期状态 {@code (epoch, chain)}。首次调用前 native 种子不可得，
     * 静态读到的 A 与明文无关；每次调用结束后用 {@code nanoTime/线程/参数指纹} 重定密钥并
     * 就地重写 A（self-re-keying），因此磁盘/内存里都不存在稳定的可反编译程序。</p>
     *
     * <p>依赖 {@link #enableJnic}（种子由 JNIC 原生库导出）；JNIC 关闭时该开关自动失效。</p>
     */
    private boolean enableOtp = false;
    /** VortexVM/L2 VM interleave strength (0 = disabled). Inserts irregular {@code NOP}
     *  micro-ops between translated VMP instructions so the interpreter stream is never a
     *  linear, analysable opcode sequence. Max useful strength: 4. */
    private int vmpInterleave = 0;
    /** NextGen1219: VMP instruction-set architecture (1 = legacy, 2 = fixed-record KBX2). */
    private int vmpIsa = 1;
    /** Enable Java-side heterogeneous VMP frontends A..G (per-method backend mix). */
    private boolean vmpHetero = false;
    /** Hetero architecture selection: auto/all/a,b,... (stack,register,dataflow,controlflow,token,hybrid,meta). */
    private String vmpArchitectures = "auto";
    /** Hetero camouflage level 0..2. */
    private int vmpCamouflage = 1;
    /** Hetero cross-layer state coupling level 0..2. */
    private int vmpStateCoupling = 1;
    /** Runtime representation/architecture mutation between equivalent encodings. */
    private boolean vmpDynamicMutation = true;
    /** NextGen1219: JNIC native interpreter ISA (3 = legacy, 4 = next-gen). */
    private int jnicIsa = 3;
    /** BrainfuckShield（二次虚拟化，仅对 VMP 方法生效）: 把每个 VMP 方法的 ChaCha20
     *  密文流按 per-build/per-method 随机<em>私有方言</em>重编码成「磁带程序」（KBFT）
     *  存入 {@code $vmp_<n>} 字段。运行期 {@code BfInterpreter} 先逐格回放解码才能交给
     *  {@code VmpInterpreter} 执行。对抗「AI 写通用转译器」：每构建/每方法方言全异。
     *  依赖 {@link #enableVmp}。强度 1..3（诱饵密度/膨胀率），0=关闭。 */
    private boolean brainfuckShield = false;
    /** BrainfuckShield 强度 0..3（0=关闭，随 {@link #brainfuckShield} 联动）。 */
    private int brainfuckShieldLevel = 3;
    private boolean enableVmpNative = false;      // opt-in: compile kbox_vmp_core.c -> vmp.bin (VM原生化)
    /** Phase2-L6b: runtime reflection gate. Wrap every {@code Class.forName(String)}
     *  call site with a FNV-1a allowlist check (seeded from graph classes + keep-set);
     *  JDK/boot prefixes pass, everything unmapped throws SecurityException("KBox"). */
    private boolean reflectionGate = false;
    private boolean enableJnic = false;           // opt-in: per-method via marker
    private boolean obfuscateResources = false;   // opt-in: rename + encrypt non-class files
    /** Ultimate chaos mode: pack every class + resource into a Brainfuck-RLE blob
     *  that is only decodable through the packed native decoder
     *  ({@code META-INF/kbox/bf-native.bin}). The jar ships no readable .class /
     *  resource bytes — plaintext exists only in native memory, never in the Java
     *  heap, so a heap dump yields nothing but RLE noise. Conflicts with JNIC,
     *  class encryption and resource obfuscation (auto-disabled at run time). */
    private boolean brainfuckLoader = false;
    /** BF-MC hybrid mode (opt-in, default off). When the input is a Minecraft
     *  mod and BOTH {@code brainfuckLoader} and this flag are set, the BF-RLE
     *  blob is kept for the bulk of the classes while the loader-critical
     *  surface stays plaintext: loader metadata (fabric.mod.json / mods.toml /
     *  mixins.json ...), the loader entry classes and the mixin package are
     *  written as readable jar entries, and {@code BfSecureLoader.attach()} is
     *  injected into each entry class' {@code <clinit>} so the blob is decoded
     *  when the mod is first touched by the loader. Limitation: only classes
     *  reachable through the plaintext entry surface can resolve blob classes;
     *  keep the entry surface small. Off = the pipeline degrades BF to non-RLE
     *  full protection (BFVM/Shield/strings/VMP/JNIC still apply). */
    private boolean brainfuckMcHybrid = false;
    private boolean fixKotlinMetadata = true;     // rewrite Kotlin @Metadata after rename
    /** Auto-detect the Minecraft mod loader (fabric.mod.json / mods.toml / plugin.yml
     *  / TweakClass / mixins.json) and keep its entry points + loader metadata out of
     *  the obfuscation scope. On by default: for a genuine MC-mod input this is what
     *  keeps the output actually loadable by the real loader instead of silently
     *  renaming entry classes and producing a jar that can never start. No-op for
     *  ordinary jars (the detector returns "not a mod"). */
    private boolean autoAdaptMinecraft = true;
    /** Keep VMP enabled even when the input is detected as a Minecraft mod.
     *  Default false: the mod layer's class-identity semantics break some
     *  interpreter-side lookups. Set true for maximum strength on a jar whose
     *  runtime you control/verify. */
    private boolean mcForceVmp = false;

    // --- Anti-analysis toggles ---
    /** 0=off, 1=light, 2=medium, 3=aggressive. Injects goto chains, exception-table
     *  bombs, InnerClasses cycles and a constant-pool bomb that crash/hamper
     *  Recaf, JD-GUI and Bytecode Viewer while staying JVM-legal. */
    private int antiDecompilerLevel = 0;
    /** Insert runtime JDWP/JVMTI/agent + timing checks that silently corrupt state. */
    private boolean antiDebug = false;
    /** Verify the VmpInterpreter class hash at <clinit>; corrupt dispatch on tamper. */
    private boolean vmpSelfCheck = false;
    /** Split each encrypted string across N static fields + inline decrypt. */
    private boolean scatterStrings = false;
    /** Embed a watermark bit string into flattener dispatch IDs + opaque-predicate consts. */
    private String watermark = null;
    /** At boot, hash all .class entries and compare to stored integrity.hash. */
    private boolean integrityCheck = false;
    /** Rewrite simple branches as athrow + catch (degrades decompiler readability). */
    private boolean exceptionJumpObf = false;
    /** Insert a native anti-hook preamble (entry-integrity + LD_PRELOAD check) in JNIC C. */
    private boolean nativeAntiHook = false;
    /** Inject null-guards after Class.getResourceAsStream() calls, replacing null
     *  with an empty ByteArrayInputStream to prevent NPE when resources are renamed. */
    private boolean nullGuard = false;

    // === Advanced transforms (new) ===
    /** Inline small hot methods and split large methods (method inlining/extraction). */
    private boolean methodInlineExtract = false;
    /** Erase runtime-visible annotations except those needed by the framework. */
    private boolean eraseAnnotations = false;
    /**
     * 擦除调试/结构元数据（{@code SourceFile}、{@code LineNumberTable}、
     * {@code LocalVariableTable}、{@code MethodParameters}、{@code Exceptions}）。
     * 默认 <b>开</b>：这些属性不会影响运行，却是"改名可反查原名"的直接原因。
     */
    private boolean eraseDebugInfo = true;
    /**
     * 额外擦除 {@code Signature} / {@code InnerClasses} / {@code EnclosingMethod}。
     * 默认关（会牺牲泛型反射与部分框架能力），{@code allMax} 会打开。
     */
    private boolean eraseSignatures = false;
    /** 保留 SourceFile（调试属性粒度控制；默认擦除）。 */
    private boolean keepSourceFile = false;
    /** 保留 LineNumberTable（可配合 mapping 还原堆栈）。 */
    private boolean keepLineNumbers = false;
    /** 保留 LocalVariableTable。 */
    private boolean keepLocalVariables = false;
    /** 保留 MethodParameters。 */
    private boolean keepMethodParameters = false;
    /**
     * 可达性收缩（unused class/member/resource）。默认关：删除反射加载的类会改变
     * 运行期行为；开启后按入口点 + keep 规则从根遍历。
     */
    private boolean shrink = false;
    /** shrink 时同时删除未被引用的成员（仅 private/synthetic，保守）。 */
    private boolean shrinkMembers = true;
    /** shrink 时删除未被任何字符串常量引用的资源（高风险，默认关）。 */
    private boolean shrinkResources = false;
    /** 混淆前跑 peephole / 代数恒等式 / 死代码消除。 */
    private boolean optimize = false;
    /** {@code -assumenosideeffects}：删除匹配 owner#name 或 owner#name#desc 的 void 调用。 */
    private final Set<String> stripCalls = new HashSet<>();
    /** 删除常见日志调用（System.out/err、PrintStream、android.util.Log）。 */
    private boolean stripLogs = false;
    /** 删除 Kotlin Intrinsics 空值检查助手调用。 */
    private boolean stripKotlinIntrinsics = false;
    /** 确定性 hash 命名（同一输入 + salt → 稳定短名，便于 CI 差分）。 */
    private boolean nameHash = false;
    /** hash 命名的盐（为空时使用固定内置盐）。 */
    private String nameSalt = "";
    /** 客户词典重命名（逗号分隔；按序用于类/成员名）。 */
    private final Set<String> nameDictionary = new java.util.LinkedHashSet<>();
    /** 重载诱导：不同 (name,desc) 的方法组共享同一新名池，强制同名不同描述符。 */
    private boolean overloadInduction = false;
    /** 名字风格：ascii（默认 a,b,..z,aa..）| keywords（Java 关键字，砸反编译器）。 */
    private String nameMode = "ascii";
    /** 包扁平化：0=不处理；1=全部类压进单一包；N=固定 N 层深度的随机包树。 */
    private int flattenPackages = 0;
    /** 只混淆 private/package-private 成员名（public/protected 保留 —— SDK 模式）。 */
    private boolean onlyRenamePrivate = false;
    /** 字段与方法使用独立命名空间（字段单独一套字母表计数器）。 */
    private boolean separateFieldNamespace = false;
    /** 资源文件名跟随类重命名（ProGuard -adaptresourcefilenames）。 */
    private boolean adaptResourceFileNames = false;
    /** 资源文本内容中的类名常量跟随重命名（ProGuard -adaptresourcefilecontents）。 */
    private boolean adaptResourceFileContents = false;
    /** ProGuard 风格 class specification（-keep/-keepclassmembers/-keepnames）逐行。 */
    private final java.util.List<String> keepClassSpecifications = new java.util.ArrayList<>();
    /** Hide the call graph by rerouting direct calls through synthetic indirection. */
    private boolean hideCallGraph = false;
    /** Inject fake (bogus) local-variable / line-number debug info to mislead decompilers. */
    private boolean fakeDebugInfo = false;
    /** White-box string encryption (single lookup-based decryptor, no key in bytecode). */
    private boolean whiteboxStrings = false;
    /** Indirect-encrypt magic-number int constants via a runtime lookup (const-obfuscation). */
    private boolean obfuscateConstants = false;
    /**
     * Intertwined-expression constant obfuscation level.
     * {@code 0}=off (default), {@code 1}=basic, {@code 2}=deep. When >0 this is an
     * <em>alternative</em> to {@link #obfuscateConstants}: each inline int constant is
     * expanded into a fresh, verified random expression tree (no shared decryptor, no
     * single table to leak). Requires {@code mbaConstants} in the config; the shared
     * table pass is skipped while it is active.
     */
    private int mbaConstants = 0;

    /**
     * Run-time Mixed Boolean-Arithmetic rewrite level, 0..3 (0=off).
     *
     * <p>Complementary to {@link #mbaConstants}: while that pass rewrites compile-time
     * constants, this one rewrites the <b>live arithmetic between two run-time values</b>
     * — every {@code IADD/ISUB/IAND/IOR/IXOR} becomes an algebraically exact tree of
     * bitwise primitives (e.g. {@code a + b} -> {@code (a^b) + ((a&b)<<1)}), recursively
     * re-expanded per level so each site's shape differs. This is the classic
     * arithmetic obfuscation KBox previously relied on only for constants. Higher =
     * deeper trees = larger methods.</p>
     */
    private int mbaRewrite = 0;
    /**
     * SED-VX semantic-evidence diffusion level, 0..2 (0 = off).
     *
     * <p>Restricted first implementation of the SED-VX architecture: builds a
     * semantic atlas, selects critical slices (sensitive methods and their
     * 1-2-hop neighbours), and rewrites their value evidence through the
     * equivalent-realization pool, seeded per build. Only verified rewrites are
     * committed; anything that fails analysis is reverted. Reports are written
     * as {@code sedvx-report.json/.md} into the build work directory.
     */
    private int sedVx = 0;
    /** Maximum number of critical slices the SED-VX pass will consider (default 200). */
    private int sedVxMaxSlices = 200;
    /** Maximum rewritten evidence sites per method (default 6). */
    private int sedVxBudget = 6;
    /**
     * S4 honeypot bait level, 0..3 (0=off).
     * {@code kboxDedeobfShieldV1} static bait: inject synthetic classes packed
     * with fake key material, fake "license"/AES-modelling tables and dead
     * crypto-shaped methods. The bait is never reachable from real logic, so a
     * reverse-engineer who pivots into it spends hours mining a decoy goldmine
     * while the actual secrets live elsewhere. {@code 1}=per build a few classes,
     * {@code 2}=more, larger tables, {@code 3}=aggressive multi-bait + fake holder
     * that mimics the const-obfuscation holder signature.
     */
    private int honeypotLevel = 0;
    /**
     * S2 opaque state-machine fake-branch level, 0..3 (0=off).
     * {@code kboxDedeobfShieldV1} CFG inflation: before a selected subset of real
     * conditional/unconditional branches, inject a chained runtime state-machine
     * opaque predicate whose outcome is provably constant (never alters real flow),
     * plus a dead "poison" block. Static data-flow analysis that models a single
     * pass must now simulate a stateful churn function to decide reachability,
     * while the actual control flow is unchanged (stack-neutral, COMPUTE_FRAMES-safe).
     */
    private int opaqueStateMachine = 0;
    /**
     * S5 blob two-layer mock fill level, 0..3 (0=off).
     * {@code kboxDedeobfShieldV1} packaging decoys: in addition to the normal anti-
     * unpack decoys, inject a second tier of <em>valid-looking</em> pseudo-classes
     * (real CAFEBABE, never in the real payload index so never executed) plus a fake
     * second-level mock index / native blob. A tool that dumps or recompiles
     * "<code>**&#47;*.class</code>" or enumerates the blob by name now chokes on a
     * decoy goldmine and cannot distinguish real entries from mock ones from the
     * container alone. Higher levels => more mock classes + a fake native blob.
     */
    private int blobMockFill = 0;
    /**
     * S1 method-body splitting level, 0..3 (0=off).
     * {@code kboxDedeobfShieldV1} body splitting: split eligible straight-line static
     * methods at a stack-empty seam into two synthetic segment methods threaded through
     * a shared {@code int[]} cache, so the body is recombined across method boundaries.
     * Eligibility is strict and semantics-preserving; irregular bodies are untouched.
     */
    private int methodSplit = 0;

    // === kboxDedeobfShieldV1 — S3/D/C/X 门控（0..3，0=off） ===
    /** S3 sentinel dual-interpreter interleave level (0=off). Arms a Java+native
     *  dual-microcode cross-validation sentinel inside the VMP seam so a single
     *  interpreter hammer cannot replay/fake its execution. */
    private int sentinelInterleave = 0;
    /** D1 stack-frame redirection level (0=off). Hides the true call-stack depth
     *  from Agent stack-walk / JVMTI by anchoring a native TLS "frame spine". */
    private int stackFrameRedirect = 0;
    /** D2 execution-entropy/time-anchor level (0=off). Throttle/poison based on
     *  runtime time + entropy anchors, with a threshold guard so benign jitter on
     *  real hardware never trips a false positive. */
    private int entropyTimeAnchor = 0;
    /** D3 hot/cold section self-wipe level (0=off). Cold decode/decrypt sections
     *  are self-wiped (overwritten + FlushInstructionCache) after use so used
     *  plaintext never persists in the section. */
    private int selfWipeSections = 0;
    /** D4 multi-process chained heartbeat level (0=off). Parent/child heartbeat
     *  chain; a dropped beat poisons the lineage. */
    private int processHeartbeat = 0;
    /** D5 implicit honeypot PE level (0=off). Ships/looks for a decoy MZ image to
     *  mislead unpackers/hook scanners. */
    private int honeypotPe = 0;
    /** C1 one-time semantic instance level (0=off). The semantic table is
     *  regenerated in-place once and never persisted in plaintext. */
    private int oneTimeSemantic = 0;
    /** C2 lineage session chain level (0=off). KbnlKey upgraded to a serial
     *  one-way ancestor chain (each session key is a PRF of the previous). */
    private int lineageChain = 0;
    /** C3 self-referential auth sandbox level (0=off). Extends verifySelf to a
     *  native-anchored fixed point so the verifier itself is verified. */
    private int selfRefAuth = 0;
    /** C4 formalized multi-representation level (0=off, most-expensive regression).
     *  Data-driven double-indexed handler dispatch across multiple representations
     *  with a conversion gate between them. */
    private int multiRep = 0;
    /** C5 computational gilding level (0=off). Polynomial normalization rewrite of
     *  selected constants to camouflage semantic anchors. */
    private int polyGold = 0;
    /** X1 signal-linked poison level (0=off). A watchdog links entry signals to a
     *  poison latch consumed by nuke rules on the native side. */
    private int signalPoison = 0;
    /** X2 build-time version signature binding level (0=off). Binds a build signature
     *  (over the output jar) into the manifest and verifies at runtime. */
    private int buildSigBind = 0;

    // === KRYPTON-X 7.0 (KX) — opt-in, default-off; keys are kryptonX.* ===
    private boolean kryptonXEnabled = false;
    private String kryptonXMode = "semantic-protection";
    private boolean kryptonXGrain = true;
    private boolean kryptonXLanguage = true;
    private String kryptonXRuntimeBackend = "auto";
    private boolean kryptonXCryptography = true;
    private String kryptonXAlgorithmProfile = "approved";
    private boolean kryptonXDistributedKey = false;
    private String kryptonXDistributedKeyMode = "continuous";
    private boolean kryptonXAuthorization = true;
    private boolean kryptonXLeakage = true;
    private boolean kryptonXFormalVerification = false;
    private boolean kryptonXHardwareValidation = false;
    private boolean kryptonXCompatibilityStrict = true;

    /** Parallel pipeline threads (0 = auto = CPU cores). */
    private int parallelThreads = 0;
    /** Use GPU (Aparapi/OpenCL) for bulk string-encryption when available. */
    private boolean gpuAccel = false;

    /**
     * When {@code true} (default), the {@code silentShield} intelligent protection
     * system runs an in-depth adaptability audit before any transformation pass:
     * it detects 25 families of "other obfuscators' adaptability weaknesses"
     * (reflection, serialization, SPI, lambda/MethodHandle, generics, resources,
     * callback interfaces, Swing EDT callbacks, native methods, entry points, …),
     * looks each up in the built-in weakness catalog ({@code WeaknessCatalog}),
     * and automatically lands conservative keep / degrade / exclude actions into
     * this config — so problems are prevented rather than discovered at runtime.
     * Only adds keep rules; never breaks a jar.
     */
    private boolean silentShield = true;
    /** Path for the SilentShield audit report. {@code null} = write to the work dir. */
    private String silentShieldReport = null;
    /** 现代技术栈自动适配（现代JDK特性/Kotlin协程/multi-release/JPMS/GraalVM，JDK 8..25 感知）。
     *  默认随 {@link #silentShield} 联动：在深度自检之后运行，做主动的保守排除。 */
    private boolean modernStackAdapt = true;
    /** 适配性验收报告输出路径（来源类别矩阵+四支柱+JDK 8..25）。{@code null} = 写入 work dir。 */
    private String adaptabilityReport = null;

    /**
     * Optional path to a deobfuscation mapping file (ProGuard-style). When set,
     * the obfuscator writes class/method/field rename mappings plus the resource
     * name mapping to this file after all transforms complete. This lets a
     * release/build pipeline (or an IDE debugger with a mapping-aware stack
     * trace tool) reverse the obfuscation for stack traces and diagnostics.
     * <p>{@code null} (default) means no mapping file is written.
     */
    private String mappingFile = null;
    /** Z9 incremental obfuscation: path to a previous MappingWriter output. When
     *  set, the renamer reuses the old class/member names for entries present in
     *  both builds, so class names stay stable across versions (debuggable,
     *  reproducible protections). {@code null} (default) = fresh random names. */
    private String useMapping = null;
    // --- Strength knobs ---
    /** 1=light, 2=medium, 3=aggressive. Higher means more opaque predicates / bogus branches. */
    private int controlFlowStrength = 2;
    /** CFG structure dispatcher toggle. When enabled it participates in the
     *  existing control-flow stage; when disabled the original obfuscator still
     *  runs with its legacy behavior. */
    private boolean cfgGraphDispatcher = true;
    /** NextGen20261220 pump-technology enhancement layer (real transform
     *  implementations; default-off for backwards compatibility). */
    private boolean pumpEnabled = false;
    private boolean pumpStrictMode = true;
    private boolean pumpSpt = false;
    private boolean pumpDft = false;
    private boolean pumpTsc = false;
    private boolean pumpOsc = false;
    private boolean pumpCrc = false;
    private boolean pumpEoc = false;
    private boolean pumpMsc = false;
    private boolean pumpMse = false;
    private boolean pumpCgo = false;
    private boolean pumpSce = false;
    private boolean pumpPgm = false;
    private boolean pumpSra = false;
    private boolean pumpAcf = false;
    private boolean pumpBdi = false;
    /** NextGen20261220 self-developed semantic anti-reverse equivalence transform. */
    private boolean pumpSare = false;
    /** Whole-method CFG graph optimization inside Pump CGO. */
    private boolean pumpGraphOptimize = false;
    /** Optional output directory for pump reports; null = work directory. */
    private String pumpReportDir = null;
    /** S6 flattener EPL sweet-spot: only flatten methods whose real (non-label)
     *  instruction count is within [flattenerMinInsns, flattenerMaxInsns]. A huge
     *  flattened switch risks StackMapTable precision blow-up (the primary static
     *  weakness we avoid by selecting); a tiny method gains nothing from a
     *  dispatcher. Default window [16, 256] selects genuine business methods. */
    private int flattenerMinInsns = 16;
    private int flattenerMaxInsns = 256;
    private int stringEncryptionStrength = 1;     // 1=XOR, 2=AES-derive

    // --- Retention / native method selection ---
    /** Class name prefixes that must never be renamed (e.g. application entry points). */
    private final Set<String> keepPrefixes = new HashSet<>();
    /**
     * Class-name prefixes that must be skipped by control-flow obfuscation only.
     * Names/members are STILL renamed and every other body transform still runs;
     * only the flattening/opaque-predicate pass is skipped for these classes.
     * Used for self-hosting, where flattening the engine's own CFG classes
     * corrupts them and breaks COMPUTE_FRAMES at runtime.
     */
    private final Set<String> excludeControlFlowPrefixes = new HashSet<>();
    /** Fully-qualified member specs "owner.name desc" that must be kept. */
    private final Set<String> keepMembers = new HashSet<>();
    /** Methods marked for JNIC native conversion: "owner.name desc". */
    private final Set<String> nativeMethods = new HashSet<>();
    /** JVM platform target for JNI code generation. */
    private com.kbox.core.jnic.JniPlatform jniPlatform = com.kbox.core.jnic.JniPlatform.HOTSPOT;
    /** Methods marked for VMP: "owner.name desc". */
    private final Set<String> vmpMethods = new HashSet<>();
    /** Methods marked for BFVM full virtualization: "owner.name desc". When non-empty
     *  and {@link #enableBfvm} is on, each listed method body is compiled to an
     *  executable Brainfuck program and executed through the Brainfuck VM at runtime. */
    private final Set<String> bfvmMethods = new HashSet<>();
    /** Class name prefixes that are eligible for native conversion (whitelist).
     *  When non-empty, only classes whose name starts with one of these prefixes
     *  are eligible for JNIC auto-selection or VMP auto-selection. */
    private final Set<String> nativeEligiblePrefixes = new HashSet<>();
    /**
     * Class name prefixes that must be excluded from JNIC/VMP native/virtual
     * conversion (blacklist). Unlike {@link #keepPrefixes}, these classes are
     * STILL renamed and every other body transform (control flow, typeConfusion,
     * MBA, strings) still runs; only the native-conversion / virtualization pass
     * is skipped. Used for self-hosting, where sinking the engine's own analysis /
     * string-encryption / obfuscator brain methods to native causes
     * {@code UnsatisfiedLinkError} when the self-obfuscated engine later runs
     * real obfuscation.
     */
    private final Set<String> nativeExcludePrefixes = new HashSet<>();
    /**
     * Class name prefixes that must be excluded from VMP virtualization only.
     * Unlike {@link #nativeExcludePrefixes} (which blacklists BOTH VMP and JNIC),
     * this lets the user keep a class virtualized-by-JNIC but skipped by VMP (or
     * vice versa). JNIC conversion, control-flow, strings etc. still run; only the
     * VMP body-virtualization pass is skipped for these classes.
     */
    private final Set<String> vmpExcludePrefixes = new HashSet<>();

    /**
     * VMP-only inclusion whitelist (config key {@code vmpIncludePrefix}).
     * Empty = honour the shared {@link #nativeEligiblePrefixes} whitelist;
     * non-empty = only these prefixes are auto-selected for VMP. Lets a caller
     * virtualize just the client package while JNIC still covers everything.
     */
    private final Set<String> vmpIncludePrefixes = new HashSet<>();

    /**
     * Classes whose method BODIES must stay verbatim — not just their names.
     *
     * <p>Populated with Mixin classes and their targets. {@code keepPrefixes}
     * already stops renaming for them, and VMP/JNIC exclusion stops body sinking,
     * but every other body pass (opaque predicates, stack-frame redirect,
     * control-flow flattening, constant/MBA rewriting) still ran because they gate
     * on {@link #shouldProtectClass(String)}, which by design ignores keeps.
     *
     * <p>That is fatal for Mixin: an {@code @Inject} handler is MERGED into the
     * target class at load time, with Mixin renumbering the local slots and
     * wrapping the handler in its own try/catch (for cancellation and error
     * reporting). Passes that rewrite frames, locals or exception tables therefore
     * corrupt the handler. Observed: LiquidBounce's
     * {@code MixinMinecraftServer#onInit} was rewritten into an
     * "athrow a carrier exception, catch it, re-materialise the parameter"
     * prologue; after Mixin's own catch wrapped the handler, the payload slot read
     * back null and the game died with
     * <pre>
     *   NullPointerException
     *     at net.minecraft.server.MinecraftServer.handler$onInit$zdd000(...)
     *     at net.minecraft.server.MinecraftServer.&lt;init&gt;
     * </pre>
     */
    private final Set<String> bodyProtectExcludePrefixes = new HashSet<>();

    /** @return true if this class must keep its original method bodies verbatim. */
    public boolean isBodyProtectExcluded(String internalName) {
        if (internalName == null || bodyProtectExcludePrefixes.isEmpty()) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : bodyProtectExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }

    public Set<String> getBodyProtectExcludePrefixes() { return bodyProtectExcludePrefixes; }
    /**
     * Class name prefixes that must be excluded from JNIC native conversion only.
     * Unlike {@link #nativeExcludePrefixes} (which blacklists BOTH VMP and JNIC),
     * this lets the user keep a class virtualized-by-VMP but skipped by JNIC (or
     * vice versa). VMP virtualization, control-flow, strings etc. still run; only
     * the JNIC Java→C sinking pass is skipped for these classes.
     */
    private final Set<String> jnicExcludePrefixes = new HashSet<>();

    /**
     * JNIC-only inclusion whitelist (config key {@code jnicIncludePrefix}).
     * Empty = honour the shared {@link #nativeEligiblePrefixes} whitelist;
     * non-empty = only these prefixes are auto-selected for JNIC.
     */
    private final Set<String> jnicIncludePrefixes = new HashSet<>();

    // --- S8 JNIC EPL-driven layering ---
    // Default false: when nativeMethod/nativeMethods are configured explicitly, the
    // JNIC auto-selector is skipped (configured set wins). True: even with explicit
    // methods set, the EPL-driven auto-selector ALSO runs, augmenting the set with
    // the eligible medium/large methods (stub + native-bearer "全量铺开"). It still
    // honours the existing coverage cap (JNIC_MAX=50 unless nativeCoverage=full)
    // and drops any method already claimed by VMP.
    private boolean jnicEplDriven = false;

    // --- Native toolchain ---
    private String cc;            // path to C compiler; null = autodetect

    /** Native shell hardening level, 0..3 (0=off). Gates the compile-time
     *  NativeShellGuard pass applied to every generated native source:
     *  <ul>
     *   <li>1 = M1 全量字符串加密（函数体内字符串字面量→逐构建 XOR 静态数组）</li>
     *   <li>2 = +M2 关键函数控制流变异 + hypervisor 厂商 FNV/关键常量打散</li>
     *   <li>3 = +M3 IAT/导入隐藏（kernel32/ntdll 按哈希名解析）+ M4 壳函数运行期自校验 + 多态 NOP 插润</li>
     *  </ul>
     */
    private int nativeShell = 3;

    /** Jar 内自带原生库（.dll/.so/.dylib）加壳保护（默认关）。
     *  <p>开启后混淆阶段自动扫描输入 jar 的<b>全部目录</b>，对每个非 kbox 自产
     *  blob 的原生库条目：</p>
     *  <ul>
     *    <li>{@code .dll}（PE）→ 走 {@code ShieldPacker} <b>完整加壳</b>：全节
     *        ChaCha20 加密 + 合成导入表 + 函数级虚拟化（.pdata 逐函数，入口 E9 改写）
     *        + 指令变异 + 控制流平坦化（双族 VM）。</li>
     *    <li>{@code .so/.dylib}（ELF/Mach-O）→ 暂不支持 PE 壳，降级为
     *        <b>压缩 + ChaCha20 加密存储</b>（运行时解密落盘加载）。</li>
     *  </ul>
     *  <p>产物 jar 中不再存在明文原生库：每个库被 KBNL 打包成
     *  {@code META-INF/kbox/natlib/N.bin}，清单写入 {@code META-INF/kbox/natlibs.list}；
     *  运行时 {@code NativeLoader.loadNativeLibs()} 按当前 OS 匹配扩展名解密落盘
     *  {@code System.load} 后立即擦除临时文件。引导类（ResourceGuardLauncher）会在
     *  应用 main 之前自动预加载，应用亦可显式调用
     *  {@code NativeLoader.loadNativeLib(String)} 按逻辑路径加载。</p>
     */
    private boolean protectNativeLibs = false;

    /**
     * kboXShield 加壳 JNIC / VMP / native-crypto 原生产物（本选项）。
     *
     * <p>开启后，混淆阶段生成的三个原生库在进入 KBNL 容器<b>之前</b>，先经
     * {@code ShieldPacker} 做一层 kboXShield PE 壳：全节 ChaCha20 加密 + 合成导入表 +
     * 函数级虚拟化（x64 按 .pdata 逐函数，入口 {@code E9 rel32} 改写）+ 指令变异 +
     * 控制流平坦化（双族 VM）。产物因此是<b>两层</b>——<i>外层</i> KBNL（压缩 +
     * ChaCha20 + 遮蔽魔数）+ <i>内层</i> PE 壳/VM，落盘加载前 JNIC/VMP 的内核不再以
     * 可反汇编的明文 PE 形式存在，攻击者拿到 {@code native.bin/vmp.bin} 也无法直接
     * 静态分析其中的 VM 解释器与 JNI stub。</p>
     *
     * <p>作用对象：</p>
     * <ul>
     *   <li>{@code META-INF/kbox/native.bin} —— JNIC 原生库（JniCTranslator 产物）</li>
     *   <li>{@code META-INF/kbox/vmp.bin} —— VMP 原生解释器（编译 {@code kbox_vmp_core.c}）</li>
     *   <li>{@code META-INF/kbox/native-crypto.bin} —— native crypto 库（{@code kbox_vmp_crypto.c}）</li>
     * </ul>
     *
     * <p>与 {@link #protectNativeLibs} 的区别：后者针对<b>用户 jar 内自带</b>的
     * .dll/.so/.dylib（业务原生库）；本选项针对<b>混淆器自身生成</b>的 JNIC/VMP 原生产物。
     * 两者互不影响，可各自独立开关。</p>
     *
     * <p>默认 {@code true}（保持既有行为）。仅在非 Windows / 目标壳不支持的场景（如 CI 上
     * 只想看 JNIC/VMP 的 Java 侧降级路径）才建议关闭。加壳本身失败时<b>自动降级</b>为
     * 直接 KBNL，绝不使构建失败。</p>
     */
    private boolean shieldNativeOutput = true;

    /**
     * kboXShield 的 SROX 构建期自研究闭环：对每个被虚拟化函数生成多个语义保持
     * 候选表示，经有界差分语义验证与可恢复性代理指标选择；全部失败时回滚到原有
     * 固定变换路径。仅影响构建期，不引入运行期自修改。
     */
    private boolean nativeSrox = true;

    /** SROX 研究等级：0=关闭；1=轻度；2=+平坦化；3=+不可达区域/双族。 */
    private int nativeSroxLevel = 3;

    /** SROX 报告输出路径；空 = 写到产物同目录 {@code <name>.srox.txt}。 */
    private String nativeSroxReport = "";

    /** Publisher Ed25519 public key (SPKI hex). When set, the packager embeds it
     *  (masked) into the jar and gates class/VM decryption on a valid license. */
    private String licPublicKey = null;
    /** Hex app-secret from LicGen (matches the signed license). Class/VM keys mix
     *  {@code SHA-256(appSecret)} so a valid license is required to decrypt. */
    private String licAppSecret = null;
    private boolean failOnNativeError = false;  // false => fall back to obfuscation

    /**
     * JNIC auto-coverage mode.
     * <ul>
     *   <li>{@code full}   — select EVERY eligible method (no 50-cap). Maximizes how
     *       much logic is sunk to native; keeps only methods that are genuinely
     *       untranslatable (constructors, keep members, unsupported bytecode).</li>
     *   <li>{@code default} — legacy behavior: cap at the largest 50 methods.</li>
     * </ul>
     * Default is {@code "default"} for backwards compatibility; set to
     * {@code "full"} for maximum JNIC coverage (larger native blob).
     */
    private boolean jnicFullCoverage = false;

    /** VMP auto-coverage mode. {@code full} selects EVERY eligible method (no
     *  30-cap, size window 1..∞) so the entire engine is virtualized; the legacy
     *  default caps at 30 medium-sized (5..50 insn) methods. Set {@code full}
     *  for maximum obfuscation breadth (larger, slower startup). */
    private boolean vmpFullCoverage = false;

    // --- Resource obfuscation ---
    /** Glob patterns (ant-style) of resource paths to encrypt (default: sensitive files only). */
    private final Set<String> encryptResourcePatterns = new HashSet<>();
    /** Glob patterns of resource paths to exclude from renaming entirely. */
    private final Set<String> excludeResourcePatterns = new HashSet<>();

    // --- Anti-Dump (class body encryption) ---
    /** Class-name prefixes eligible for whole-class-file AES-GCM encryption.
     *  Empty = encrypt ALL non-runtime, non-entry classes. */
    private final Set<String> encryptClassPrefixes = new HashSet<>();

    // === Fine-grained file selection ===
    /** Obfuscation scope: ALL = obfuscate everything, SELECTIVE = only obfuscate
     *  listed files, EXCLUDE = obfuscate all except listed files. */
    private ObfuscationScope obfuscationScope = ObfuscationScope.ALL;

    /** Class name patterns to include in selective obfuscation (internal names,
     *  e.g. "com/example/**"). */
    private Set<String> includePatterns = new HashSet<>();

    /** Class name patterns to exclude from obfuscation (internal names,
     *  e.g. "com/example/api/**"). */
    private Set<String> excludePatterns = new HashSet<>();

    /** Resource patterns to include in selective obfuscation. */
    private final Set<String> includeResourcePatterns = new HashSet<>();

    /** Resource patterns to exclude from obfuscation (in addition to
     *  {@link #excludeResourcePatterns}). */
    private final Set<String> excludeResourcePatterns2 = new HashSet<>();

    // === Adaptive library handling (ProGuard-style) ===
    /**
     * Library classifier — distinguishes user code from third-party library
     * code (JDK + common shaded libs). Library classes are never transformed.
     * Never null. The classifier is consulted by every transformation stage
     * via {@link LibraryClassifier#shouldTransform(String, ProtectionConfig)}.
     */
    private final LibraryClassifier libraryClassifier = new LibraryClassifier();

    /**
     * When {@code true} (default), the obfuscator never fails the build:
     * per-class transformation errors are logged and the class is rolled back
     * to its original bytes. Set to {@code false} to abort the build on the
     * first per-class error (advanced debugging only).
     * <p>Equivalent to ProGuard's implicit graceful-degradation behaviour.
     */
    private boolean neverFail = true;
    /** 条目 90: X.509 certificate path the artifact must be signed with. */
    private String signatureBindPath = "";

    /**
     * When {@code true} (default), keep the original bytes of any class that
     * fails serialization in the packager. When {@code false}, a class that
     * cannot be serialized is dropped from the output jar (risky).
     */
    private boolean rollbackToOriginalBytes = true;

    /**
     * When {@code true}, the packager writes the failing class bytes to a temp
     * file for post-mortem analysis. Off by default: dumping every verify
     * failure is pure I/O overhead and does not change the output jar. Also
     * enabled by {@code -Dkbox.diag.dump=true}.
     */
    private boolean verifyDump = false;

    /**
     * Packaging worker threads. {@code 0} = automatic ({@code min(8, cores)}).
     * Also settable via {@code -Dkbox.pack.threads=N} (system property wins).
     * Lower values reduce peak heap when packaging runs under a tight -Xmx.
     */
    private int packThreads = 0;

    /**
     * When {@code true}, the entire package path (directory structure) of
     * each non-kept class is replaced with a random obfuscated package of the
     * same depth. This makes the decompiled directory layout meaningless
     * (e.g. {@code com.example.service.User} -> {@code a.b.c.X}).
     * <p>Default is {@code false} for backwards compatibility (preserves
     * Spring component-scan, resource paths, and SPI lookups that depend on
     * package structure). Enable for maximum-strength, non-Spring apps.
     */
    private boolean renamePackages = false;

    /**
     * When {@code true}, string encryption uses a single fixed XOR key
     * (deterministic) instead of per-string random keys. This trades a bit
     * of cryptographic strength for repeatability, faster startup, and
     * simpler runtime decryption — useful for constrained environments or
     * when deterministic output is desired (e.g. reproducible builds).
     * The key is derived from the watermark + a fixed seed, so the same
     * input + watermark always produces the same encrypted strings.
     * <p>Default is {@code false} (per-string random keys for max strength).
     */
    private boolean fixedXorKey = false;

    /**
     * Attributes to preserve (ProGuard {@code -keepattributes} equivalent).
     * Defaults keep the runtime-relevant attributes. Add to this set via the
     * config file or {@code -keepattributes} CLI flag.
     * <p>Recognized attribute names: {@code Signature}, {@code InnerClasses},
     * {@code EnclosingMethod}, {@code RuntimeVisibleAnnotations},
     * {@code RuntimeInvisibleAnnotations}, {@code RuntimeVisibleParameterAnnotations},
     * {@code AnnotationDefault}, {@code Exceptions}, {@code Deprecated},
     * {@code Synthetic}, {@code ConstantValue}, {@code LocalVariableTable},
     * {@code LineNumberTable}, {@code MethodParameters}, {@code PermittedSubclasses},
     * {@code Record}, {@code Module}.
     */
    private final Set<String> keepAttributes = new HashSet<>();

    /**
     * When {@code true} (default), the auto keep-rule deriver runs after the
     * reflection scan and seeds the keep set with framework annotations,
     * Serializable fields, native methods, ServiceLoader entries, etc. Set to
     * {@code false} to disable auto-derivation (advanced users only).
     */
    private boolean autoKeepRules = true;

    /** Suppress non-error log output (ProGuard {@code -dontnote}). */
    private boolean quiet = false;

    /** Suppress warning log output (ProGuard {@code -dontwarn}). Use with care. */
    private boolean suppressWarnings = false;

    private final List<String> entryPoints = new ArrayList<>(); // main classes / SPI impls

    /** Explicit application entry point (dotted FQN). Overrides the manifest
     *  {@code Main-Class} / {@code Start-Class} and enables inputs that ship no
     *  Main-Class at all (libraries launched via {@code java -cp ... <class>}).
     *  When unset, a unique {@code public static void main(String[])} is used as
     *  a last resort. */
    private String mainClass;

    /** Internal marker, never parsed from a config file: true while the BF blob
     *  carries every class + resource of this build. The user's
     *  {@code encryptClasses} / {@code obfuscateResources} values are left
     *  untouched — the BF packer subsumes both passes (the blob is the only
     *  carrier, so a second layer would be unreadable at runtime). */
    private boolean bfBlobActive;

    /** Report-driven self-scan: after packaging, re-read the input jar, extract
     *  class / member / string-literal tokens and grep the produced jar for them.
     *  A hit means original plaintext survived in the artifact (loud warning).
     *  On by default; harmless for builds with nothing to hide. */
    private boolean plaintextAudit = true;

    /** P3-15: per-build rename map for the BF runtime surface (old internal name
     *  → new internal name). Generated once by the pipeline and shared with
     *  {@code BfNativeBuilder} + the packager. Never parsed from a config file;
     *  null/empty means "keep the original names". */
    private java.util.Map<String, String> runtimeRenameMap;

    public java.util.Map<String, String> getRuntimeRenameMap() { return runtimeRenameMap; }
    public void setRuntimeRenameMap(java.util.Map<String, String> m) { runtimeRenameMap = m; }

    public String getMainClass() { return mainClass; }
    public void setMainClass(String v) { mainClass = (v == null || v.isEmpty()) ? null : v; }
    public boolean isBfBlobActive() { return bfBlobActive; }
    public void setBfBlobActive(boolean v) { bfBlobActive = v; }
    public boolean isPlaintextAudit() { return plaintextAudit; }
    public void setPlaintextAudit(boolean v) { plaintextAudit = v; }

    public boolean isRenameIdentifiers() { return renameIdentifiers; }
    public void setRenameIdentifiers(boolean v) { renameIdentifiers = v; }
    public boolean isEncryptStrings() { return encryptStrings; }
    public void setEncryptStrings(boolean v) { encryptStrings = v; }

    /**
     * PL-07: the three string-protection modes are dispatched by a fixed
     * priority chain — AES (encryptStrings && strength>=3) &gt; whitebox &gt;
     * scatter &gt; XOR — so enabling several at once silently drops the losers
     * (allMax used to turn on all three and only AES ever ran). Warn exactly
     * which requested mode(s) will not execute instead of staying silent.
     * Call once after config load / applyMaxStrength, before the pipeline runs.
     */
    public void warnStringModeOverlap() {
        boolean aes = encryptStrings && stringEncryptionStrength >= 3;
        if (aes && whiteboxStrings) {
            KBoxLog.warn("config", "whiteboxStrings=true will NOT run: AES string encryption "
                    + "takes priority (encryptStrings=true, strength=" + stringEncryptionStrength
                    + "). Disable one of the two to pick a mode explicitly.");
        }
        if (aes && scatterStrings) {
            KBoxLog.warn("config", "scatterStrings=true will NOT run: AES string encryption "
                    + "takes priority. Disable encryptStrings (or lower strength below 3) to use it.");
        }
        if (!aes && whiteboxStrings && scatterStrings) {
            KBoxLog.warn("config", "scatterStrings=true will NOT run: whiteboxStrings "
                    + "takes priority. Disable one of the two to pick a mode explicitly.");
        }
    }

    public boolean isObfuscateControlFlow() { return obfuscateControlFlow; }
    public void setObfuscateControlFlow(boolean v) { obfuscateControlFlow = v; }
    public boolean isObfuscateEntryPoint() { return obfuscateEntryPoint; }
    public void setObfuscateEntryPoint(boolean v) { obfuscateEntryPoint = v; }
    public boolean isEncryptClasses() { return encryptClasses; }
    public void setEncryptClasses(boolean v) { encryptClasses = v; }
    public boolean isEnableVmp() { return enableVmp; }
    public void setEnableVmp(boolean v) { enableVmp = v; }
    public boolean isEnableBfvm() { return enableBfvm; }
    public void setEnableBfvm(boolean v) { enableBfvm = v; }
    public boolean isEnableOtp() { return enableOtp && enableJnic; }
    public void setEnableOtp(boolean v) { enableOtp = v; }
    public int getVmpInterleave() { return vmpInterleave; }
    public void setVmpInterleave(int v) { vmpInterleave = Math.max(0, v); }
    public int getVmpIsa() { return vmpIsa; }
    public void setVmpIsa(int v) {
        if (v != 1 && v != 2 && v != 3) throw new KBoxException("vmpIsa must be 1, 2 or 3, got " + v);
        vmpIsa = v;
    }
    public boolean isVmpHetero() { return vmpHetero; }
    public void setVmpHetero(boolean v) { vmpHetero = v; }
    public String getVmpArchitectures() { return vmpArchitectures; }
    public void setVmpArchitectures(String v) {
        String s = v == null || v.trim().isEmpty() ? "auto" : v.trim();
        com.kbox.core.vmp.HeteroVmp.validateSpec(s);
        vmpArchitectures = s;
    }
    public int getVmpCamouflage() { return vmpCamouflage; }
    public void setVmpCamouflage(int v) { vmpCamouflage = Math.max(0, Math.min(2, v)); }
    public int getVmpStateCoupling() { return vmpStateCoupling; }
    public void setVmpStateCoupling(int v) { vmpStateCoupling = Math.max(0, Math.min(2, v)); }
    public boolean isVmpDynamicMutation() { return vmpDynamicMutation; }
    public void setVmpDynamicMutation(boolean v) { vmpDynamicMutation = v; }
    public int getJnicIsa() { return jnicIsa; }
    public void setJnicIsa(int v) {
        if (v != 3 && v != 4) throw new KBoxException("jnicIsa must be 3 or 4, got " + v);
        jnicIsa = v;
    }
    public boolean isBrainfuckShield() { return brainfuckShield; }
    public void setBrainfuckShield(boolean v) { brainfuckShield = v; }
    public int getBrainfuckShieldLevel() { return brainfuckShieldLevel; }
    public void setBrainfuckShieldLevel(int v) { brainfuckShieldLevel = Math.max(0, Math.min(3, v)); }
    public boolean isReflectionGate() { return reflectionGate; }
    public void setReflectionGate(boolean v) { reflectionGate = v; }
    public boolean isEnableVmpNative() { return enableVmpNative; }
    public void setEnableVmpNative(boolean v) { enableVmpNative = v; }
    public boolean isVmpProtectRuntime() { return vmpProtectRuntime; }
    public void setVmpProtectRuntime(boolean v) { vmpProtectRuntime = v; }
    public boolean isEnableJnic() { return enableJnic; }
    public void setEnableJnic(boolean v) { enableJnic = v; }
    public boolean isObfuscateResources() { return obfuscateResources; }
    public void setObfuscateResources(boolean v) { obfuscateResources = v; }
    public boolean isBrainfuckLoader() { return brainfuckLoader; }
    public void setBrainfuckLoader(boolean v) { brainfuckLoader = v; }
    public boolean isBrainfuckMcHybrid() { return brainfuckMcHybrid; }
    public void setBrainfuckMcHybrid(boolean v) { brainfuckMcHybrid = v; }
    public boolean isFixKotlinMetadata() { return fixKotlinMetadata; }
    public void setFixKotlinMetadata(boolean v) { fixKotlinMetadata = v; }
    public boolean isAutoAdaptMinecraft() { return autoAdaptMinecraft; }
    public void setAutoAdaptMinecraft(boolean v) { autoAdaptMinecraft = v; }
    public boolean isMcForceVmp() { return mcForceVmp; }
    public void setMcForceVmp(boolean v) { mcForceVmp = v; }

    public int getAntiDecompilerLevel() { return antiDecompilerLevel; }
    public void setAntiDecompilerLevel(int v) { antiDecompilerLevel = Math.max(0, Math.min(3, v)); }
    public boolean isAntiDebug() { return antiDebug; }
    public void setAntiDebug(boolean v) { antiDebug = v; }
    public boolean isVmpSelfCheck() { return vmpSelfCheck; }
    public void setVmpSelfCheck(boolean v) { vmpSelfCheck = v; }
    public boolean isScatterStrings() { return scatterStrings; }
    public void setScatterStrings(boolean v) { scatterStrings = v; }
    public String getWatermark() { return watermark; }
    public void setWatermark(String v) { watermark = (v == null || v.isEmpty()) ? null : v; }
    public boolean isIntegrityCheck() { return integrityCheck; }
    public void setIntegrityCheck(boolean v) { integrityCheck = v; }
    public boolean isExceptionJumpObf() { return exceptionJumpObf; }
    public void setExceptionJumpObf(boolean v) { exceptionJumpObf = v; }
    public boolean isNativeAntiHook() { return nativeAntiHook; }
    public void setNativeAntiHook(boolean v) { nativeAntiHook = v; }
    public boolean isNullGuard() { return nullGuard; }
    public void setNullGuard(boolean v) { nullGuard = v; }

    public boolean isMethodInlineExtract() { return methodInlineExtract; }
    public void setMethodInlineExtract(boolean v) { methodInlineExtract = v; }
    public boolean isEraseAnnotations() { return eraseAnnotations; }
    public void setEraseAnnotations(boolean v) { eraseAnnotations = v; }
    public boolean isEraseDebugInfo() { return eraseDebugInfo; }
    public void setEraseDebugInfo(boolean v) { eraseDebugInfo = v; }
    public boolean isEraseSignatures() { return eraseSignatures; }
    public void setEraseSignatures(boolean v) { eraseSignatures = v; }
    public boolean isKeepSourceFile() { return keepSourceFile; }
    public void setKeepSourceFile(boolean v) { keepSourceFile = v; }
    public boolean isKeepLineNumbers() { return keepLineNumbers; }
    public void setKeepLineNumbers(boolean v) { keepLineNumbers = v; }
    public boolean isKeepLocalVariables() { return keepLocalVariables; }
    public void setKeepLocalVariables(boolean v) { keepLocalVariables = v; }
    public boolean isKeepMethodParameters() { return keepMethodParameters; }
    public void setKeepMethodParameters(boolean v) { keepMethodParameters = v; }
    public boolean isShrink() { return shrink; }
    public void setShrink(boolean v) { shrink = v; }
    public boolean isShrinkMembers() { return shrinkMembers; }
    public void setShrinkMembers(boolean v) { shrinkMembers = v; }
    public boolean isShrinkResources() { return shrinkResources; }
    public void setShrinkResources(boolean v) { shrinkResources = v; }
    public boolean isOptimize() { return optimize; }
    public void setOptimize(boolean v) { optimize = v; }
    public Set<String> getStripCalls() { return stripCalls; }
    public boolean isStripLogs() { return stripLogs; }
    public void setStripLogs(boolean v) { stripLogs = v; }
    public boolean isStripKotlinIntrinsics() { return stripKotlinIntrinsics; }
    public void setStripKotlinIntrinsics(boolean v) { stripKotlinIntrinsics = v; }
    public boolean isNameHash() { return nameHash; }
    public void setNameHash(boolean v) { nameHash = v; }
    public String getNameSalt() { return nameSalt; }
    public void setNameSalt(String v) { nameSalt = v == null ? "" : v; }
    public Set<String> getNameDictionary() { return nameDictionary; }
    public boolean isOverloadInduction() { return overloadInduction; }
    public void setOverloadInduction(boolean v) { overloadInduction = v; }
    public String getNameMode() { return nameMode; }
    public void setNameMode(String v) { nameMode = (v == null || v.isEmpty()) ? "ascii" : v; }
    public int getFlattenPackages() { return flattenPackages; }
    public void setFlattenPackages(int v) { flattenPackages = Math.max(0, v); }
    public boolean isOnlyRenamePrivate() { return onlyRenamePrivate; }
    public void setOnlyRenamePrivate(boolean v) { onlyRenamePrivate = v; }
    public boolean isSeparateFieldNamespace() { return separateFieldNamespace; }
    public void setSeparateFieldNamespace(boolean v) { separateFieldNamespace = v; }
    public boolean isAdaptResourceFileNames() { return adaptResourceFileNames; }
    public void setAdaptResourceFileNames(boolean v) { adaptResourceFileNames = v; }
    public boolean isAdaptResourceFileContents() { return adaptResourceFileContents; }
    public void setAdaptResourceFileContents(boolean v) { adaptResourceFileContents = v; }
    public java.util.List<String> getKeepClassSpecifications() { return keepClassSpecifications; }
    public boolean isHideCallGraph() { return hideCallGraph; }
    public void setHideCallGraph(boolean v) { hideCallGraph = v; }
    public boolean isFakeDebugInfo() { return fakeDebugInfo; }
    public void setFakeDebugInfo(boolean v) { fakeDebugInfo = v; }
    public boolean isWhiteboxStrings() { return whiteboxStrings; }
    public void setWhiteboxStrings(boolean v) { whiteboxStrings = v; }
    public boolean isObfuscateConstants() { return obfuscateConstants; }
    public void setObfuscateConstants(boolean v) { obfuscateConstants = v; }
    public int getMbaConstants() { return mbaConstants; }
    public void setMbaConstants(int v) { mbaConstants = Math.max(0, Math.min(2, v)); }
    /** @see #mbaRewrite */
    public int getMbaRewrite() { return mbaRewrite; }
    public void setMbaRewrite(int v) { mbaRewrite = Math.max(0, Math.min(5, v)); }
    public int getSedVx() { return sedVx; }
    public void setSedVx(int v) { sedVx = Math.max(0, Math.min(2, v)); }
    public int getSedVxMaxSlices() { return sedVxMaxSlices; }
    public void setSedVxMaxSlices(int v) { sedVxMaxSlices = Math.max(1, Math.min(100000, v)); }
    public int getSedVxBudget() { return sedVxBudget; }
    public void setSedVxBudget(int v) { sedVxBudget = Math.max(1, Math.min(64, v)); }
    public int getHoneypotLevel() { return honeypotLevel; }
    public void setHoneypotLevel(int v) { honeypotLevel = Math.max(0, Math.min(3, v)); }
    public int getOpaqueStateMachine() { return opaqueStateMachine; }
    public void setOpaqueStateMachine(int v) { opaqueStateMachine = Math.max(0, Math.min(3, v)); }
    public int getBlobMockFill() { return blobMockFill; }
    public void setBlobMockFill(int v) { blobMockFill = Math.max(0, Math.min(3, v)); }
    public int getMethodSplit() { return methodSplit; }
    public void setMethodSplit(int v) { methodSplit = Math.max(0, Math.min(3, v)); }

    // === kboxDedeobfShieldV1 — S3/D/C/X 门控 getters/setters ===
    public int getSentinelInterleave() { return sentinelInterleave; }
    public void setSentinelInterleave(int v) { sentinelInterleave = Math.max(0, Math.min(3, v)); }
    public int getStackFrameRedirect() { return stackFrameRedirect; }
    public void setStackFrameRedirect(int v) { stackFrameRedirect = Math.max(0, Math.min(3, v)); }
    public int getEntropyTimeAnchor() { return entropyTimeAnchor; }
    public void setEntropyTimeAnchor(int v) { entropyTimeAnchor = Math.max(0, Math.min(3, v)); }
    public int getSelfWipeSections() { return selfWipeSections; }
    public void setSelfWipeSections(int v) { selfWipeSections = Math.max(0, Math.min(3, v)); }
    public int getProcessHeartbeat() { return processHeartbeat; }
    public void setProcessHeartbeat(int v) { processHeartbeat = Math.max(0, Math.min(3, v)); }
    public int getHoneypotPe() { return honeypotPe; }
    public void setHoneypotPe(int v) { honeypotPe = Math.max(0, Math.min(3, v)); }
    public int getOneTimeSemantic() { return oneTimeSemantic; }
    public void setOneTimeSemantic(int v) { oneTimeSemantic = Math.max(0, Math.min(3, v)); }
    public int getLineageChain() { return lineageChain; }
    public void setLineageChain(int v) { lineageChain = Math.max(0, Math.min(3, v)); }
    public int getSelfRefAuth() { return selfRefAuth; }
    public void setSelfRefAuth(int v) { selfRefAuth = Math.max(0, Math.min(3, v)); }
    public int getMultiRep() { return multiRep; }
    public void setMultiRep(int v) { multiRep = Math.max(0, Math.min(3, v)); }
    public int getPolyGold() { return polyGold; }
    public void setPolyGold(int v) { polyGold = Math.max(0, Math.min(3, v)); }
    public int getSignalPoison() { return signalPoison; }
    public void setSignalPoison(int v) { signalPoison = Math.max(0, Math.min(3, v)); }
    public int getBuildSigBind() { return buildSigBind; }
    public void setBuildSigBind(int v) { buildSigBind = Math.max(0, Math.min(3, v)); }

    // === L3 type-confusion ===
    /** 0=off, 1=locals only, 2=+exception arg relay, 3=+reflection redirection.
     *  Opt-in (default off) because these are high-risk bytecode rewrites. */
    private int typeConfusionStrength = 1;
    public int getTypeConfusionStrength() { return typeConfusionStrength; }
    public void setTypeConfusionStrength(int v) { typeConfusionStrength = Math.max(0, Math.min(3, v)); }
    // === KRYPTON-X 7.0 (KX) ===
    public boolean isKryptonXEnabled() { return kryptonXEnabled; }
    public void setKryptonXEnabled(boolean v) { kryptonXEnabled = v; }
    public String getKryptonXMode() { return kryptonXMode; }
    public void setKryptonXMode(String v) { kryptonXMode = v; }
    public boolean isKryptonXGrain() { return kryptonXGrain; }
    public void setKryptonXGrain(boolean v) { kryptonXGrain = v; }
    public boolean isKryptonXLanguage() { return kryptonXLanguage; }
    public void setKryptonXLanguage(boolean v) { kryptonXLanguage = v; }
    public String getKryptonXRuntimeBackend() { return kryptonXRuntimeBackend; }
    public void setKryptonXRuntimeBackend(String v) { kryptonXRuntimeBackend = v; }
    public boolean isKryptonXCryptography() { return kryptonXCryptography; }
    public void setKryptonXCryptography(boolean v) { kryptonXCryptography = v; }
    public String getKryptonXAlgorithmProfile() { return kryptonXAlgorithmProfile; }
    public void setKryptonXAlgorithmProfile(String v) { kryptonXAlgorithmProfile = v; }
    public boolean isKryptonXDistributedKey() { return kryptonXDistributedKey; }
    public void setKryptonXDistributedKey(boolean v) { kryptonXDistributedKey = v; }
    public String getKryptonXDistributedKeyMode() { return kryptonXDistributedKeyMode; }
    public void setKryptonXDistributedKeyMode(String v) { kryptonXDistributedKeyMode = v; }
    public boolean isKryptonXAuthorization() { return kryptonXAuthorization; }
    public void setKryptonXAuthorization(boolean v) { kryptonXAuthorization = v; }
    public boolean isKryptonXLeakage() { return kryptonXLeakage; }
    public void setKryptonXLeakage(boolean v) { kryptonXLeakage = v; }
    public boolean isKryptonXFormalVerification() { return kryptonXFormalVerification; }
    public void setKryptonXFormalVerification(boolean v) { kryptonXFormalVerification = v; }
    public boolean isKryptonXHardwareValidation() { return kryptonXHardwareValidation; }
    public void setKryptonXHardwareValidation(boolean v) { kryptonXHardwareValidation = v; }
    public boolean isKryptonXCompatibilityStrict() { return kryptonXCompatibilityStrict; }
    public void setKryptonXCompatibilityStrict(boolean v) { kryptonXCompatibilityStrict = v; }
    public boolean isTypeConfusion() { return typeConfusionStrength > 0; }
    public int getParallelThreads() { return parallelThreads; }
    public void setParallelThreads(int v) { parallelThreads = Math.max(0, v); }
    public boolean isGpuAccel() { return gpuAccel; }
    public void setGpuAccel(boolean v) { gpuAccel = v; }
    public String getMappingFile() { return mappingFile; }
    public void setMappingFile(String v) { mappingFile = (v == null || v.isEmpty()) ? null : v; }
    public String getUseMapping() { return useMapping; }
    public void setUseMapping(String v) { useMapping = (v == null || v.isEmpty()) ? null : v; }

    public boolean isSilentShield() { return silentShield; }
    public void setSilentShield(boolean v) { silentShield = v; }
    public int getFlattenerMinInsns() { return flattenerMinInsns; }
    public void setFlattenerMinInsns(int v) { if (v > 0) flattenerMinInsns = v; }
    public int getFlattenerMaxInsns() { return flattenerMaxInsns; }
    public void setFlattenerMaxInsns(int v) { if (v > 0) flattenerMaxInsns = v; }
    public boolean isJnicEplDriven() { return jnicEplDriven; }
    public void setJnicEplDriven(boolean v) { jnicEplDriven = v; }
    public String getSilentShieldReport() { return silentShieldReport; }
    public void setSilentShieldReport(String v) { silentShieldReport = (v == null || v.isEmpty()) ? null : v; }
    public boolean isModernStackAdapt() { return modernStackAdapt; }
    public void setModernStackAdapt(boolean v) { modernStackAdapt = v; }
    public String getAdaptabilityReport() { return adaptabilityReport; }
    public void setAdaptabilityReport(String v) { adaptabilityReport = (v == null || v.isEmpty()) ? null : v; }

    public int getControlFlowStrength() { return controlFlowStrength; }
    public void setControlFlowStrength(int v) { controlFlowStrength = Math.max(1, Math.min(3, v)); }
    public int getStringEncryptionStrength() { return stringEncryptionStrength; }
    public void setStringEncryptionStrength(int v) { stringEncryptionStrength = Math.max(1, Math.min(3, v)); }

    public boolean isCfgGraphDispatcher() { return cfgGraphDispatcher; }
    public void setCfgGraphDispatcher(boolean v) { cfgGraphDispatcher = v; }
    public boolean isPumpEnabled() { return pumpEnabled; }
    public void setPumpEnabled(boolean v) { pumpEnabled = v; }
    public boolean isPumpStrictMode() { return pumpStrictMode; }
    public void setPumpStrictMode(boolean v) { pumpStrictMode = v; }
    public boolean isPumpSpt() { return pumpSpt; }
    public void setPumpSpt(boolean v) { pumpSpt = v; }
    public boolean isPumpDft() { return pumpDft; }
    public void setPumpDft(boolean v) { pumpDft = v; }
    public boolean isPumpTsc() { return pumpTsc; }
    public void setPumpTsc(boolean v) { pumpTsc = v; }
    public boolean isPumpOsc() { return pumpOsc; }
    public void setPumpOsc(boolean v) { pumpOsc = v; }
    public boolean isPumpCrc() { return pumpCrc; }
    public void setPumpCrc(boolean v) { pumpCrc = v; }
    public boolean isPumpEoc() { return pumpEoc; }
    public void setPumpEoc(boolean v) { pumpEoc = v; }
    public boolean isPumpMsc() { return pumpMsc; }
    public void setPumpMsc(boolean v) { pumpMsc = v; }
    public boolean isPumpMse() { return pumpMse; }
    public void setPumpMse(boolean v) { pumpMse = v; }
    public boolean isPumpCgo() { return pumpCgo; }
    public void setPumpCgo(boolean v) { pumpCgo = v; }
    public boolean isPumpSce() { return pumpSce; }
    public void setPumpSce(boolean v) { pumpSce = v; }
    public boolean isPumpPgm() { return pumpPgm; }
    public void setPumpPgm(boolean v) { pumpPgm = v; }
    public boolean isPumpSra() { return pumpSra; }
    public void setPumpSra(boolean v) { pumpSra = v; }
    public boolean isPumpAcf() { return pumpAcf; }
    public void setPumpAcf(boolean v) { pumpAcf = v; }
    public boolean isPumpBdi() { return pumpBdi; }
    public void setPumpBdi(boolean v) { pumpBdi = v; }
    public boolean isPumpSare() { return pumpSare; }
    public void setPumpSare(boolean v) { pumpSare = v; }
    public boolean isPumpGraphOptimize() { return pumpGraphOptimize; }
    public void setPumpGraphOptimize(boolean v) { pumpGraphOptimize = v; }
    public String getPumpReportDir() { return pumpReportDir; }
    public void setPumpReportDir(String v) { pumpReportDir = v; }
    /** All fifteen pump technologies enabled in the advanced preset. */
    public boolean isPumpAdvanced() {
        return pumpEnabled && pumpSpt && pumpDft && pumpTsc && pumpOsc && pumpCrc
                && pumpEoc && pumpMsc && pumpMse && pumpCgo && pumpSce && pumpPgm
                && pumpSra && pumpAcf && pumpBdi && pumpSare;
    }

    public Set<String> getKeepPrefixes() { return keepPrefixes; }
    public Set<String> getExcludeControlFlowPrefixes() { return excludeControlFlowPrefixes; }
    /** Returns {@code true} if the given internal class name is excluded from control-flow obfuscation. */
    public boolean isExcludedFromControlFlow(String internalName) {
        if (internalName == null) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : excludeControlFlowPrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    public Set<String> getKeepMembers() { return keepMembers; }
    public Set<String> getNativeMethods() { return nativeMethods; }
    public com.kbox.core.jnic.JniPlatform getJniPlatform() { return jniPlatform; }
    public void setJniPlatform(com.kbox.core.jnic.JniPlatform v) { jniPlatform = (v == null) ? com.kbox.core.jnic.JniPlatform.HOTSPOT : v; }
    public Set<String> getVmpMethods() { return vmpMethods; }
    public Set<String> getBfvmMethods() { return bfvmMethods; }
    public Set<String> getNativeEligiblePrefixes() { return nativeEligiblePrefixes; }
    public Set<String> getNativeExcludePrefixes() { return nativeExcludePrefixes; }
    public Set<String> getVmpExcludePrefixes() { return vmpExcludePrefixes; }
    public Set<String> getVmpIncludePrefixes() { return vmpIncludePrefixes; }
    public Set<String> getJnicExcludePrefixes() { return jnicExcludePrefixes; }
    public Set<String> getJnicIncludePrefixes() { return jnicIncludePrefixes; }
    /** Returns {@code true} if JNIC/VMP must not convert the given class. */
    public boolean isExcludedFromNative(String internalName) {
        if (internalName == null || nativeExcludePrefixes.isEmpty()) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : nativeExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    /** Returns {@code true} if the class is excluded from VMP virtualization
     *  (either the shared native blacklist or the VMP-only list). */
    public boolean isExcludedFromVmp(String internalName) {
        if (internalName == null) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : nativeExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        for (String p : vmpExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    /** Returns {@code true} if the class is excluded from JNIC native conversion
     *  (either the shared native blacklist or the JNIC-only list). */
    public boolean isExcludedFromJnic(String internalName) {
        if (internalName == null) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : nativeExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        for (String p : jnicExcludePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    /** Returns {@code true} if the class may be considered for JNIC/VMP
     *  auto-selection, honouring the whitelist {@link #nativeEligiblePrefixes}
     *  (empty whitelist = every non-excluded class is eligible). */
    public boolean isNativeEligible(String internalName) {
        if (isExcludedFromNative(internalName)) return false;
        if (nativeEligiblePrefixes.isEmpty()) return true;
        String dotted = internalName.replace('/', '.');
        for (String p : nativeEligiblePrefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    /** Returns {@code true} if the class may be considered for VMP auto-selection
     *  (honours the shared whitelist and the VMP-only exclusion list). */
    public boolean isVmpEligible(String internalName) {
        if (isExcludedFromVmp(internalName)) return false;
        if (!vmpIncludePrefixes.isEmpty()) {
            return matchesPrefix(vmpIncludePrefixes, internalName);
        }
        if (nativeEligiblePrefixes.isEmpty()) return true;
        return matchesPrefix(nativeEligiblePrefixes, internalName);
    }
    /** Returns {@code true} if the class may be considered for JNIC auto-selection
     *  (honours the shared whitelist and the JNIC-only exclusion list). */
    public boolean isJnicEligible(String internalName) {
        if (isExcludedFromJnic(internalName)) return false;
        if (!jnicIncludePrefixes.isEmpty()) {
            return matchesPrefix(jnicIncludePrefixes, internalName);
        }
        if (nativeEligiblePrefixes.isEmpty()) return true;
        return matchesPrefix(nativeEligiblePrefixes, internalName);
    }

    /** Dotted-or-internal prefix match against a configured prefix set. */
    private static boolean matchesPrefix(Set<String> prefixes, String internalName) {
        if (internalName == null) return false;
        String dotted = internalName.replace('/', '.');
        for (String p : prefixes) {
            if (p == null || p.isEmpty()) continue;
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }
    public List<String> getEntryPoints() { return entryPoints; }
    public Set<String> getEncryptResourcePatterns() { return encryptResourcePatterns; }
    public Set<String> getExcludeResourcePatterns() { return excludeResourcePatterns; }
    public Set<String> getEncryptClassPrefixes() { return encryptClassPrefixes; }

    // --- Fine-grained file selection getters/setters ---
    public ObfuscationScope getObfuscationScope() { return obfuscationScope; }
    public void setObfuscationScope(ObfuscationScope v) {
        this.obfuscationScope = (v == null) ? ObfuscationScope.ALL : v;
    }
    /** Returns the include-pattern set directly so callers may add/remove entries. */
    public Set<String> getIncludePatterns() { return includePatterns; }
    public void setIncludePatterns(Set<String> v) {
        this.includePatterns = (v == null) ? new HashSet<>() : v;
    }
    /** Returns the exclude-pattern set directly so callers may add/remove entries. */
    public Set<String> getExcludePatterns() { return excludePatterns; }
    public void setExcludePatterns(Set<String> v) {
        this.excludePatterns = (v == null) ? new HashSet<>() : v;
    }
    /** Returns the resource include-pattern set directly so callers may add/remove entries. */
    public Set<String> getIncludeResourcePatterns() { return includeResourcePatterns; }
    /** Returns the secondary resource exclude-pattern set directly so callers may add/remove entries. */
    public Set<String> getExcludeResourcePatterns2() { return excludeResourcePatterns2; }

    public String getCc() { return cc; }
    public void setCc(String cc) { this.cc = cc; }
    public int getNativeShell() { return nativeShell; }
    public void setNativeShell(int v) { nativeShell = v; }
    public boolean isProtectNativeLibs() { return protectNativeLibs; }
    public void setProtectNativeLibs(boolean v) { protectNativeLibs = v; }
    /** @see #shieldNativeOutput */
    public boolean isShieldNativeOutput() { return shieldNativeOutput; }
    public void setShieldNativeOutput(boolean v) { shieldNativeOutput = v; }
    public boolean isNativeSrox() { return nativeSrox; }
    public void setNativeSrox(boolean v) { nativeSrox = v; }
    public int getNativeSroxLevel() { return nativeSroxLevel; }
    public void setNativeSroxLevel(int v) { nativeSroxLevel = v; }
    public String getNativeSroxReport() { return nativeSroxReport; }
    public void setNativeSroxReport(String v) { nativeSroxReport = v == null ? "" : v; }

    public String getLicPublicKey() { return licPublicKey; }
    public void setLicPublicKey(String v) { licPublicKey = (v == null || v.isEmpty()) ? null : v; }
    public boolean isLicensed() { return licPublicKey != null; }

    public String getLicAppSecret() { return licAppSecret; }
    public void setLicAppSecret(String v) { licAppSecret = (v == null || v.isEmpty()) ? null : v; }
    public boolean isFailOnNativeError() { return failOnNativeError; }
    public void setFailOnNativeError(boolean v) { failOnNativeError = v; }
    public boolean isJnicFullCoverage() { return jnicFullCoverage; }
    public void setJnicFullCoverage(boolean v) { jnicFullCoverage = v; }
    public boolean isVmpFullCoverage() { return vmpFullCoverage; }
    public void setVmpFullCoverage(boolean v) { vmpFullCoverage = v; }

    // --- Adaptive library handling getters/setters ---
    /** Returns the library classifier (never null). Mutate it to add/override prefixes. */
    public LibraryClassifier getLibraryClassifier() { return libraryClassifier; }
    /** Convenience: true if the class is library code (must not be transformed). */
    public boolean isLibraryClass(String internalName) {
        return libraryClassifier.isLibraryClass(internalName);
    }
    /** Convenience: should the obfuscator transform this class?
     *  Single canonical decision — consults library classifier, keep prefixes,
     *  KBox runtime prefix and the FileSelector. */
    public boolean shouldTransformClass(String internalName) {
        return libraryClassifier.shouldTransform(internalName, this);
    }

    /**
     * Body-protection decision (string encryption / control flow). Kept
     * classes are still protected — only their names are preserved. See
     * {@link com.kbox.core.config.LibraryClassifier#shouldProtect}.
     */
    public boolean shouldProtectClass(String internalName) {
        // Framework-managed classes (Mixin handlers above all) keep their bodies
        // verbatim — see bodyProtectExcludePrefixes.
        if (isBodyProtectExcluded(internalName)) return false;
        return libraryClassifier.shouldProtect(internalName, this);
    }

    public boolean isNeverFail() { return neverFail; }
    public void setNeverFail(boolean v) { neverFail = v; }

    /** 条目 90: path to the X.509 certificate the shipped jar must be signed
     *  with (PEM or DER). When set, the packager embeds its SHA-256 in
     *  {@code META-INF/kbox/sig.bind} and the runtime refuses to run unless the
     *  jar's signers contain that certificate. Empty = signature linkage off. */
    public String getSignatureBindPath() { return signatureBindPath; }
    public void setSignatureBindPath(String v) { signatureBindPath = v; }

    public boolean isRenamePackages() { return renamePackages; }
    public void setRenamePackages(boolean v) { renamePackages = v; }

    public boolean isFixedXorKey() { return fixedXorKey; }
    public void setFixedXorKey(boolean v) { fixedXorKey = v; }
    public boolean isRollbackToOriginalBytes() { return rollbackToOriginalBytes; }
    public void setRollbackToOriginalBytes(boolean v) { rollbackToOriginalBytes = v; }
    public boolean isVerifyDump() { return verifyDump; }
    public void setVerifyDump(boolean v) { verifyDump = v; }
    public int getPackThreads() { return packThreads; }
    public void setPackThreads(int v) { packThreads = v; }
    public Set<String> getKeepAttributes() { return keepAttributes; }
    public boolean isAutoKeepRules() { return autoKeepRules; }
    public void setAutoKeepRules(boolean v) { autoKeepRules = v; }
    public boolean isQuiet() { return quiet; }
    public void setQuiet(boolean v) { quiet = v; }
    public boolean isSuppressWarnings() { return suppressWarnings; }
    public void setSuppressWarnings(boolean v) { suppressWarnings = v; }

    /** Convenience: should a class with this internal name be kept entirely? */
    public boolean isKept(String internalName) {
        String dotted = internalName.replace('/', '.');
        for (String p : keepPrefixes) {
            if (dotted.startsWith(p) || internalName.startsWith(p)) return true;
        }
        return false;
    }

    /** Convenience: is this exact member (method/field) pinned by keep rules? */
    public boolean isKeptMember(String owner, String name, String desc) {
        return keepMembers.contains(memberKey(owner, name, desc));
    }

    public ProtectionConfig copy() {
        ProtectionConfig c = new ProtectionConfig();
        c.renameIdentifiers = renameIdentifiers;
        c.encryptStrings = encryptStrings;
        c.obfuscateControlFlow = obfuscateControlFlow;
        c.obfuscateEntryPoint = obfuscateEntryPoint;
        c.encryptClasses = encryptClasses;
        c.enableVmp = enableVmp;
        c.vmpProtectRuntime = vmpProtectRuntime;
        c.enableBfvm = enableBfvm;
        c.enableOtp = enableOtp;
        c.vmpInterleave = vmpInterleave;
        c.vmpIsa = vmpIsa;
        c.vmpHetero = vmpHetero;
        c.vmpArchitectures = vmpArchitectures;
        c.vmpCamouflage = vmpCamouflage;
        c.vmpStateCoupling = vmpStateCoupling;
        c.vmpDynamicMutation = vmpDynamicMutation;
        c.jnicIsa = jnicIsa;
        c.brainfuckShield = brainfuckShield;
        c.brainfuckShieldLevel = brainfuckShieldLevel;
        c.enableVmpNative = enableVmpNative;
        c.reflectionGate = reflectionGate;
        c.enableJnic = enableJnic;
        c.obfuscateResources = obfuscateResources;
        c.brainfuckLoader = brainfuckLoader;
        c.brainfuckMcHybrid = brainfuckMcHybrid;
        c.fixKotlinMetadata = fixKotlinMetadata;
        c.autoAdaptMinecraft = autoAdaptMinecraft;
        c.mcForceVmp = mcForceVmp;
        c.antiDecompilerLevel = antiDecompilerLevel;
        c.antiDebug = antiDebug;
        c.vmpSelfCheck = vmpSelfCheck;
        c.scatterStrings = scatterStrings;
        c.watermark = watermark;
        c.integrityCheck = integrityCheck;
        c.exceptionJumpObf = exceptionJumpObf;
        c.nativeAntiHook = nativeAntiHook;
        c.nullGuard = nullGuard;
        c.controlFlowStrength = controlFlowStrength;
        c.stringEncryptionStrength = stringEncryptionStrength;
        c.cfgGraphDispatcher = cfgGraphDispatcher;
        c.pumpEnabled = pumpEnabled;
        c.pumpStrictMode = pumpStrictMode;
        c.pumpSpt = pumpSpt; c.pumpDft = pumpDft; c.pumpTsc = pumpTsc; c.pumpOsc = pumpOsc;
        c.pumpCrc = pumpCrc; c.pumpEoc = pumpEoc; c.pumpMsc = pumpMsc; c.pumpMse = pumpMse;
        c.pumpCgo = pumpCgo; c.pumpSce = pumpSce; c.pumpPgm = pumpPgm; c.pumpSra = pumpSra;
        c.pumpAcf = pumpAcf; c.pumpBdi = pumpBdi; c.pumpSare = pumpSare;
        c.pumpGraphOptimize = pumpGraphOptimize;
        c.pumpReportDir = pumpReportDir;
        c.keepPrefixes.addAll(keepPrefixes);
        c.excludeControlFlowPrefixes.addAll(excludeControlFlowPrefixes);
        c.keepMembers.addAll(keepMembers);
        c.nativeMethods.addAll(nativeMethods);
        c.vmpMethods.addAll(vmpMethods);
        c.bfvmMethods.addAll(bfvmMethods);
        c.nativeEligiblePrefixes.addAll(nativeEligiblePrefixes);
        c.nativeExcludePrefixes.addAll(nativeExcludePrefixes);
        c.vmpExcludePrefixes.addAll(vmpExcludePrefixes);
        c.vmpIncludePrefixes.addAll(vmpIncludePrefixes);
        c.bodyProtectExcludePrefixes.addAll(bodyProtectExcludePrefixes);
        c.jnicExcludePrefixes.addAll(jnicExcludePrefixes);
        c.jnicIncludePrefixes.addAll(jnicIncludePrefixes);
        c.cc = cc;
        c.protectNativeLibs = protectNativeLibs;
        c.nativeSrox = nativeSrox;
        c.nativeSroxLevel = nativeSroxLevel;
        c.nativeSroxReport = nativeSroxReport;
        c.licPublicKey = licPublicKey;
        c.licAppSecret = licAppSecret;
        c.failOnNativeError = failOnNativeError;
        c.jnicFullCoverage = jnicFullCoverage;
        c.vmpFullCoverage = vmpFullCoverage;
        c.entryPoints.addAll(entryPoints);
        c.mainClass = mainClass;
        c.plaintextAudit = plaintextAudit;
        c.encryptResourcePatterns.addAll(encryptResourcePatterns);
        c.excludeResourcePatterns.addAll(excludeResourcePatterns);
        c.encryptClassPrefixes.addAll(encryptClassPrefixes);
        c.obfuscationScope = obfuscationScope;
        c.includePatterns.addAll(includePatterns);
        c.excludePatterns.addAll(excludePatterns);
        c.includeResourcePatterns.addAll(includeResourcePatterns);
        c.excludeResourcePatterns2.addAll(excludeResourcePatterns2);
        // Adaptive library handling state.
        c.neverFail = neverFail;
        c.renamePackages = renamePackages;
        c.fixedXorKey = fixedXorKey;
        c.rollbackToOriginalBytes = rollbackToOriginalBytes;
        c.verifyDump = verifyDump;
        c.packThreads = packThreads;
        c.keepAttributes.addAll(keepAttributes);
        c.autoKeepRules = autoKeepRules;
        c.quiet = quiet;
        c.suppressWarnings = suppressWarnings;
        c.methodInlineExtract = methodInlineExtract;
        c.eraseAnnotations = eraseAnnotations;
        c.eraseDebugInfo = eraseDebugInfo;
        c.eraseSignatures = eraseSignatures;
        c.keepSourceFile = keepSourceFile;
        c.keepLineNumbers = keepLineNumbers;
        c.keepLocalVariables = keepLocalVariables;
        c.keepMethodParameters = keepMethodParameters;
        c.shrink = shrink;
        c.shrinkMembers = shrinkMembers;
        c.shrinkResources = shrinkResources;
        c.optimize = optimize;
        c.stripCalls.addAll(stripCalls);
        c.stripLogs = stripLogs;
        c.stripKotlinIntrinsics = stripKotlinIntrinsics;
        c.nameHash = nameHash;
        c.nameSalt = nameSalt;
        c.nameDictionary.addAll(nameDictionary);
        c.overloadInduction = overloadInduction;
        c.nameMode = nameMode;
        c.flattenPackages = flattenPackages;
        c.onlyRenamePrivate = onlyRenamePrivate;
        c.separateFieldNamespace = separateFieldNamespace;
        c.adaptResourceFileNames = adaptResourceFileNames;
        c.adaptResourceFileContents = adaptResourceFileContents;
        c.keepClassSpecifications.addAll(keepClassSpecifications);
        c.hideCallGraph = hideCallGraph;
        c.fakeDebugInfo = fakeDebugInfo;
        c.whiteboxStrings = whiteboxStrings;
        c.obfuscateConstants = obfuscateConstants;
        c.mbaConstants = mbaConstants;
        c.mbaRewrite = mbaRewrite;
        c.sedVx = sedVx;
        c.sedVxMaxSlices = sedVxMaxSlices;
        c.sedVxBudget = sedVxBudget;
        c.parallelThreads = parallelThreads;
        c.gpuAccel = gpuAccel;
        c.silentShield = silentShield;
        c.silentShieldReport = silentShieldReport;
        c.modernStackAdapt = modernStackAdapt;
        c.adaptabilityReport = adaptabilityReport;
        // Library classifier: clone its prefix sets (the new instance already
        // has the defaults; copy user additions/overrides on top).
        for (String p : libraryClassifier.getUserPrefixes()) {
            c.libraryClassifier.addUserPrefix(p);
        }
        // Re-apply only the user-added library prefixes (defaults already present).
        // We can't distinguish default from user-added, so we copy the entire
        // set — duplicates are harmless (Set semantics).
        for (String p : libraryClassifier.getLibraryPrefixes()) {
            c.libraryClassifier.addLibraryPrefix(p);
        }
        if (!libraryClassifier.isUseDefaultPrefixes()) {
            c.libraryClassifier.clearDefaults();
        }
        return c;
    }

    @Override
    public String toString() {
        return "ProtectionConfig{rename=" + renameIdentifiers + ", strings=" + encryptStrings
                + ", cf=" + obfuscateControlFlow + "(" + controlFlowStrength + ")"
                + ", classEnc=" + encryptClasses + ", vmp=" + enableVmp + ", vmpInterleave=" + vmpInterleave + ", vmpIsa=" + vmpIsa + ", vmpHetero=" + vmpHetero + "(" + vmpArchitectures + "/" + vmpCamouflage + "/" + vmpStateCoupling + "/" + vmpDynamicMutation + ")" + ", jnicIsa=" + jnicIsa + ", cfgGraph=" + cfgGraphDispatcher
                + ", pump=" + pumpEnabled + "/" + (isPumpAdvanced() ? "advanced" : "custom")
                + ", bfvm=" + enableBfvm + "(" + bfvmMethods.size() + ")"
                + ", bfShield=" + brainfuckShield + "(" + brainfuckShieldLevel + ")"
                + ", reflGate=" + reflectionGate
                + ", jnic=" + enableJnic + ", native=" + nativeMethods.size()
                + ", resources=" + obfuscateResources
                + ", bfLoader=" + brainfuckLoader
                + ", bfMcHybrid=" + brainfuckMcHybrid
                + ", autoMc=" + autoAdaptMinecraft
                + ", antiDec=" + antiDecompilerLevel + ", antiDbg=" + antiDebug
                + ", vmpChk=" + vmpSelfCheck + ", scatter=" + scatterStrings
                + ", wm=" + (watermark != null) + ", integ=" + integrityCheck
                + ", exJmp=" + exceptionJumpObf + ", ntvHook=" + nativeAntiHook
                + ", nullGuard=" + nullGuard + ", otp=" + isEnableOtp()
                + ", keepPrefix=" + keepPrefixes + ", cc=" + cc
                + ", nativeLibs=" + protectNativeLibs
                + ", shieldNativeOutput=" + shieldNativeOutput
                + ", srox=" + nativeSrox + "(" + nativeSroxLevel + ")"
                + ", vmpExc=" + vmpExcludePrefixes + ", jnicExc=" + jnicExcludePrefixes
                + ", lic=" + isLicensed()
                + ", scope=" + obfuscationScope
                + ", include=" + includePatterns.size()
                + ", exclude=" + excludePatterns.size()
                + ", incRes=" + includeResourcePatterns.size()
                + ", excRes2=" + excludeResourcePatterns2.size()
                + ", neverFail=" + neverFail
                + ", renamePackages=" + renamePackages
                + ", fixedXorKey=" + fixedXorKey
                + ", mbaConst=" + mbaConstants
                + ", mbaRewrite=" + mbaRewrite
                + ", jnicFull=" + jnicFullCoverage
                + ", autoKeep=" + autoKeepRules
                + ", silentShield=" + silentShield
                + ", stackAdapt=" + modernStackAdapt
                + ", libPrefixes=" + libraryClassifier.getLibraryPrefixes().size()
                + ", userPrefixes=" + libraryClassifier.getUserPrefixes().size()
                + ", keepAttrs=" + keepAttributes
                + ", kx=" + kryptonXEnabled + "(" + kryptonXMode
                + ",grain=" + kryptonXGrain + ",lang=" + kryptonXLanguage
                + ",crypto=" + kryptonXCryptography + "/" + kryptonXAlgorithmProfile
                + ",dkg=" + kryptonXDistributedKey + "/" + kryptonXDistributedKeyMode
                + ",authz=" + kryptonXAuthorization + ",leakage=" + kryptonXLeakage
                + ",formal=" + kryptonXFormalVerification
                + ",hardware=" + kryptonXHardwareValidation
                + ",strict=" + kryptonXCompatibilityStrict + ")}";
    }

    // === One-shot "everything at maximum strength" preset (全开·可开关) ===
    private boolean allMax = false;
    public boolean isAllMax() { return allMax; }
    public void setAllMax(boolean v) { allMax = v; }

    /**
     * Applies the maximum-strength preset to EVERY option in one shot.
     * This is the "全开" toggle: one config line (`allMax = true`) turns on all
     * Java-layer transforms, VMP(full)+native VMP, JNIC(full), BrainfuckShield,
     * native shell M3, every kboxDedeobfShieldV1 S/D/C/X layer at level 3, plus
     * auto-adaptation so ANY project type (standalone / library / MC mod /
     * Spring Boot / Kotlin) degrades gracefully instead of failing.
     *
     * <p>Semantics: config lines AFTER {@code allMax = true} override individual
     * keys, so put it first and override only what the target project needs
     * (e.g. {@code controlFlowStrength = 2} for very large inputs,
     * {@code encryptClasses = false} for Mixin mods).
     *
     * <p>Not forced here: {@code brainfuckLoader} (changes the jar layout; the
     * pipeline auto-degrades it when incompatible), {@code cc} (machine path),
     * {@code bfvmMethod}/{@code vmpMethod}/{@code nativeMethod} (method lists are
     * project-specific; VMP/JNIC still auto-select when coverage is full).
     */
    public void applyMaxStrength() {
        allMax = true;
        // ---- naming / strings ----
        // PL-08: renamePackages is deliberately NOT forced by allMax. Moving
        // classes into random packages breaks Spring classpath* component
        // scanning (basePackage refers to original names), File-based service
        // discovery and any ClassLoader.getResource probing; the default is
        // false exactly for that reason. Users who want it set it explicitly.
        renameIdentifiers = true;
        obfuscateEntryPoint = true;
        encryptStrings = true;
        stringEncryptionStrength = 3;
        whiteboxStrings = true;
        scatterStrings = true;
        fixedXorKey = true;
        // ---- control flow / constants / types ----
        obfuscateControlFlow = true;
        controlFlowStrength = 3;
        exceptionJumpObf = true;
        hideCallGraph = true;
        fakeDebugInfo = true;
        methodInlineExtract = true;
        // 元数据擦除：调试属性（SourceFile/LineNumberTable/LVT/MethodParameters）默认已开——
        // SourceFile 未擦会让"改名"100% 可反查原名（v3.0.1 强度测试报告 P0）。最大强度
        // 额外擦除 Signature/InnerClasses/EnclosingMethod（牺牲泛型反射，换取结构信息不泄漏）。
        eraseDebugInfo = true;
        eraseSignatures = true;
        // eraseAnnotations is deliberately NOT part of the max preset: erasing
        // RUNTIME annotations changes observable application semantics (an app
        // that reads its own annotations suddenly sees null), and the erase list
        // can never enumerate every annotation a framework reads reflectively.
        // The pass stays available as an explicit opt-in.
        obfuscateConstants = true;
        mbaConstants = 2;
        // Run-time MBA rewrite (live arithmetic -> bitwise identity trees).
        mbaRewrite = 3;
        typeConfusionStrength = 2;
        // ---- anti analysis / debug ----
        antiDecompilerLevel = 3;
        antiDebug = true;
        vmpSelfCheck = true;
        integrityCheck = true;
        nativeAntiHook = true;
        // nullGuard is deliberately NOT part of the max preset: it rewrites the
        // observable semantics of Class.getResourceAsStream (a genuinely missing
        // resource stops returning null and yields an empty stream instead), so
        // any code that tests for null to detect absence silently flips. The pass
        // stays available as an explicit opt-in.
        // ---- VMP + native VMP ----
        enableVmp = true;
        vmpFullCoverage = true;
        vmpProtectRuntime = true;
        enableVmpNative = true;
        vmpHetero = true;
        vmpArchitectures = "all";
        vmpCamouflage = 2;
        vmpStateCoupling = 2;
        vmpDynamicMutation = true;
        // ---- JNIC ----
        enableJnic = true;
        jnicFullCoverage = true;
        jnicEplDriven = true;
        // ---- BFVM / BrainfuckShield（BFVM 需 bfvmMethod；无则无害） ----
        enableBfvm = true;
        brainfuckShield = true;
        brainfuckShieldLevel = 3;
        // ---- K-OTP 一次性程序（依赖 JNIC 原生种子） ----
        enableOtp = true;
        // ---- native shell ----
        nativeShell = 3;
        // SROX：构建期自研究（PE 壳）
        nativeSrox = true;
        nativeSroxLevel = 3;
        // ---- jar 自带原生库完整加壳（.dll 走 kboXShield PE 壳 + 虚拟化；.so/.dylib 加密） ----
        protectNativeLibs = true;
        // ---- JNIC/VMP/native-crypto 原生产物加壳（KBNL 外层 + kboXShield 内层 PE 壳/VM） ----
        shieldNativeOutput = true;
        // ---- class encryption / resources（BF 模式下自动降档，降级时恢复） ----
        encryptClasses = true;
        obfuscateResources = true;
        // ---- kboxDedeobfShieldV1：S1-S5 / D1-D5 / C1-C5 / X1-X2 全拉满 ----
        methodSplit = 3;
        opaqueStateMachine = 3;
        sentinelInterleave = 3;
        honeypotLevel = 3;
        blobMockFill = 3;
        stackFrameRedirect = 3;
        entropyTimeAnchor = 3;
        selfWipeSections = 3;
        processHeartbeat = 3;
        honeypotPe = 3;
        oneTimeSemantic = 3;
        lineageChain = 3;
        selfRefAuth = 3;
        multiRep = 3;
        polyGold = 3;
        signalPoison = 3;
        buildSigBind = 3;
        // ---- reflection gate（自动 allowlist） ----
        reflectionGate = true;
        // ---- NextGen20261220 pump technology advanced preset ----
        pumpEnabled = true;
        pumpStrictMode = true;
        pumpSpt = true; pumpDft = true; pumpTsc = true; pumpOsc = true;
        pumpCrc = true; pumpEoc = true; pumpMsc = true; pumpMse = true;
        pumpCgo = true; pumpSce = true; pumpPgm = true; pumpSra = true;
        pumpAcf = true; pumpBdi = true; pumpSare = true; pumpGraphOptimize = true;
        // ---- auto-adaptation / resilience ----
        autoAdaptMinecraft = true;
        silentShield = true;
        modernStackAdapt = true;
        neverFail = true;
        rollbackToOriginalBytes = true;
        autoKeepRules = true;
        fixKotlinMetadata = true;
    }

    /** Parse a member spec "owner#name#desc" -> trimmed array, or null on bad input. */
    public static String[] parseMemberSpec(String spec) {
        String[] parts = spec.split("#");
        if (parts.length == 3) return parts;
        parts = spec.split("\\s+");
        if (parts.length == 3) return parts;
        return null;
    }

    /** Build a member spec key from ASM-style parts. */
    public static String memberKey(String owner, String name, String desc) {
        return owner.replace('/', '.') + "#" + name + "#" + desc;
    }
}
