package com.kbox.kx;

import com.kbox.kx.compat.KxCompatGate;
import com.kbox.kx.config.KxConfig;
import com.kbox.kx.crypto.KxCryptoCore;
import com.kbox.kx.grain.KxGrain;
import com.kbox.kx.ir.KxIr;
import com.kbox.kx.ir.KxTranslator;
import com.kbox.kx.report.KxReport;
import com.kbox.kx.semantic.KxSemanticAnalysis;
import com.kbox.kx.semantic.KxSemanticTransformer;
import com.kbox.kx.status.KxRegistry;
import com.kbox.kx.status.KxStatus;

import org.objectweb.asm.tree.AnnotationNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * KX 唯一门面：{@code validate(cfg)} → {@code apply(input)} → 报告。
 *
 * <p>执行顺序（与架构文档第 4 节一致）：</p>
 * <pre>
 * compat gate → translate → semantic analysis → semantic transform
 *            → grain emit → report
 * </pre>
 *
 * <p>失败语义：任一类出现“翻译不支持 / 语义校验 ERROR”即整类回滚
 * （本项目从不提前修改原 {@code ClassNode}，只在全部方法通过后才提交替换），
 * 并计入 {@code failedClasses}；strict 兼容冲突直接拒绝整个构建、不写 grain。</p>
 */
public final class KxModule {

    public static final String VERSION = KxGrain.VERSION;

    private final KxRegistry registry = new KxRegistry();
    private final KxCompatGate gate = new KxCompatGate();
    private final KxCryptoCore crypto = new KxCryptoCore();

    public KxModule() {
        registerDefaults();
    }

    /** 默认能力状态（全部来自本仓库的真实证据，不含任何“勾选即升级”）。 */
    private void registerDefaults() {
        registry.register("kx.module", KxStatus.UNIT_TESTED,
                "KxSelfTest#module 端到端（合成类 + 假管线输入）");
        registry.register("kx.config", KxStatus.UNIT_TESTED,
                "KxSelfTest#config 解析/默认值/非法值");
        registry.register("kx.compat-gate", KxStatus.UNIT_TESTED,
                "KxSelfTest#compat 第 8 节矩阵");
        registry.register("kx.report", KxStatus.UNIT_TESTED,
                "KxSelfTest#report key=value 字段");
        registry.register("kx.ir", KxStatus.UNIT_TESTED,
                "KxSelfTest#ir 往返等价 + CheckClassAdapter 校验");
        registry.register("kx.semantic-analysis", KxStatus.UNIT_TESTED,
                "KxSelfTest#semantic 人为破坏可检出");
        registry.register("kx.semantic-transform", KxStatus.UNIT_TESTED,
                "KxSelfTest#transform 恒等掩码桩与栈帧不变");
        registry.register("kx.crypto", KxStatus.UNIT_TESTED,
                "KxSelfTest#crypto GCM/nonce/HMAC/轮换");
        registry.register("kx.grain", KxStatus.UNIT_TESTED,
                "KxSelfTest#grain emit/load 与篡改检测");
        registry.register("kx.dkg", KxStatus.UNIT_TESTED,
                "KxSelfTest#dkg Shamir/Feldman/refresh/revoke");
        registry.register("kx.authz", KxStatus.UNIT_TESTED,
                "KxSelfTest#authz 五类行为 + 限流");
        registry.register("kx.leakage", KxStatus.UNIT_TESTED,
                "KxSelfTest#leakage UNMEASURED 强制标记");
        registry.register("kx.language", KxStatus.UNIT_TESTED,
                "IR 子集语言规范 + 校验器；完整语言前端未实现");
        registry.register("kx.runtime", KxStatus.INTERFACE_ONLY,
                "仅后端枚举与空适配，无注入实现；native 后端未实现");
        registry.register("kx.formal", KxStatus.DESIGNED,
                "T8..T14 声明登记完成；无 Lean 4 证明产物");
        registry.register("kx.hardware", KxStatus.UNSUPPORTED,
                "环境报告第 10 节：无示波器/EM/故障注入实验台");
        registry.register("kx.audit", KxStatus.UNSUPPORTED,
                "无第三方审计方");
    }

    public KxRegistry getRegistry() {
        return registry;
    }

    // ------------------------------------------------------------------
    // validate
    // ------------------------------------------------------------------

    /** 配置校验结果。 */
    public static final class ValidationResult {
        private final boolean accepted;
        private final List<String> errors;
        private final List<String> warnings;
        private final List<String> notes;

        ValidationResult(boolean accepted, List<String> errors,
                         List<String> warnings, List<String> notes) {
            this.accepted = accepted;
            this.errors = Collections.unmodifiableList(errors);
            this.warnings = Collections.unmodifiableList(warnings);
            this.notes = Collections.unmodifiableList(notes);
        }

        public boolean isAccepted() {
            return accepted;
        }

        public List<String> getErrors() {
            return errors;
        }

        public List<String> getWarnings() {
            return warnings;
        }

        public List<String> getNotes() {
            return notes;
        }

        public String summary() {
            return "accepted=" + accepted + ",errors=" + errors + ",warnings="
                    + warnings + ",notes=" + notes;
        }
    }

    /**
     * 未实现能力开启时：strict 直接拒绝；非 strict 降级为 warning。
     * TRADITIONAL 模式或 enabled=false 时不进入 KX 路径，直接接受。
     */
    public ValidationResult validate(KxConfig cfg) {
        List<String> errors = new ArrayList<String>();
        List<String> warnings = new ArrayList<String>();
        List<String> notes = new ArrayList<String>();
        if (cfg == null) {
            errors.add("KxConfig 为空");
            return new ValidationResult(false, errors, warnings, notes);
        }
        if (!cfg.isEnabled() || cfg.getMode() == KxConfig.Mode.TRADITIONAL) {
            notes.add("KX 未启用（enabled=" + cfg.isEnabled() + ", mode="
                    + cfg.getMode() + "），管线行为保持 Mode A");
            return new ValidationResult(true, errors, warnings, notes);
        }

        requireCapability(cfg.isGrainEnabled(), "kx.grain", "grain", errors, warnings);
        requireCapability(cfg.isLanguageEnabled(), "kx.language", "language",
                errors, warnings);
        requireCapability(cfg.isCryptographyEnabled(), "kx.crypto", "cryptography",
                errors, warnings);
        requireCapability(cfg.isDistributedKeyEnabled(), "kx.dkg", "distributedKey",
                errors, warnings);
        requireCapability(cfg.isAuthorizationEnabled(), "kx.authz", "authorization",
                errors, warnings);
        requireCapability(cfg.isLeakageEnabled(), "kx.leakage", "leakage",
                errors, warnings);
        requireCapability(cfg.isFormalVerificationEnabled(), "kx.formal",
                "formalVerification", errors, warnings);
        requireCapability(cfg.isHardwareValidationEnabled(), "kx.hardware",
                "hardwareValidation", errors, warnings);

        if (cfg.getRuntimeBackend() == KxConfig.RuntimeBackend.NATIVE) {
            requireCapability(true, "kx.runtime", "runtime.backend=native",
                    errors, warnings);
        }
        if (KxConfig.PROFILE_APPROVED.equals(cfg.getAlgorithmProfile())) {
            notes.add("算法 profile=approved（JDK JCA：AES-256-GCM/HMAC-SHA256/SHA-256）");
        } else {
            errors.add("算法 profile 未审计: " + cfg.getAlgorithmProfile()
                    + "（仅允许 approved）");
        }
        if (!cfg.isCompatibilityStrict()) {
            warnings.add("compatibility.strict=false：冲突组合不会被拒绝，"
                    + "可能产出不可解析产物");
        }
        boolean strict = cfg.isCompatibilityStrict();
        if (!strict) {
            warnings.addAll(errors);
            errors.clear();
        }
        return new ValidationResult(errors.isEmpty(), errors, warnings, notes);
    }

    private void requireCapability(boolean enabled, String capability, String name,
                                   List<String> errors, List<String> warnings) {
        if (!enabled) {
            return;
        }
        KxStatus status = registry.status(capability);
        if (status == null) {
            errors.add(name + " 已开启，但能力 " + capability + " 未登记");
            return;
        }
        if (!status.isImplementedAtLeast()) {
            errors.add(name + " 已开启，但能力 " + capability + " 当前状态为 "
                    + status + "（未达到 IMPLEMENTED）；证据: "
                    + registry.evidence(capability));
        }
    }

    // ------------------------------------------------------------------
    // apply
    // ------------------------------------------------------------------

    /** 管线输入（由主代理的接线层构造）。 */
    public static final class KxPipelineInput {
        private final Map<String, ClassNode> classes;
        private final KxConfig config;
        private final Path workDir;
        private final Set<String> enabledProtections;
        private final byte[] seed;

        public KxPipelineInput(Map<String, ClassNode> classes, KxConfig config,
                               Path workDir) {
            this(classes, config, workDir,
                    Collections.<String>emptySet(), null);
        }

        public KxPipelineInput(Map<String, ClassNode> classes, KxConfig config,
                               Path workDir, Set<String> enabledProtections,
                               byte[] seed) {
            if (classes == null) {
                throw new IllegalArgumentException("类集合不能为空");
            }
            if (config == null) {
                throw new IllegalArgumentException("KxConfig 不能为空");
            }
            if (workDir == null) {
                throw new IllegalArgumentException("工作目录不能为空");
            }
            this.classes = classes;
            this.config = config;
            this.workDir = workDir;
            this.enabledProtections = enabledProtections == null
                    ? new LinkedHashSet<String>() : enabledProtections;
            this.seed = seed == null ? null : copy(seed);
        }

        public Map<String, ClassNode> getClasses() {
            return classes;
        }

        public KxConfig getConfig() {
            return config;
        }

        public Path getWorkDir() {
            return workDir;
        }

        public Set<String> getEnabledProtections() {
            return enabledProtections;
        }

        public byte[] getSeed() {
            return seed == null ? null : copy(seed);
        }
    }

    /** 执行结果。 */
    public static final class KxResult {
        private final boolean success;
        private final boolean rejected;
        private final boolean disabled;
        private final KxStatus status;
        private final Map<String, String> stats;
        private final String report;
        private final List<String> failedClasses;
        private final List<String> skippedClasses;
        private final Path outputDir;
        private final String rejectionReason;

        KxResult(boolean success, boolean rejected, boolean disabled, KxStatus status,
                 Map<String, String> stats, String report, List<String> failedClasses,
                 List<String> skippedClasses, Path outputDir, String rejectionReason) {
            this.success = success;
            this.rejected = rejected;
            this.disabled = disabled;
            this.status = status;
            this.stats = Collections.unmodifiableMap(stats);
            this.report = report;
            this.failedClasses = Collections.unmodifiableList(failedClasses);
            this.skippedClasses = Collections.unmodifiableList(skippedClasses);
            this.outputDir = outputDir;
            this.rejectionReason = rejectionReason;
        }

        public boolean isSuccess() {
            return success;
        }

        public boolean isRejected() {
            return rejected;
        }

        public boolean isDisabled() {
            return disabled;
        }

        public KxStatus getStatus() {
            return status;
        }

        public Map<String, String> getStats() {
            return stats;
        }

        public String getReport() {
            return report;
        }

        public List<String> getFailedClasses() {
            return failedClasses;
        }

        public List<String> getSkippedClasses() {
            return skippedClasses;
        }

        public Path getOutputDir() {
            return outputDir;
        }

        public String getRejectionReason() {
            return rejectionReason;
        }
    }

    public KxResult apply(KxPipelineInput input) throws IOException {
        if (input == null) {
            throw new IllegalArgumentException("输入不能为空");
        }
        KxConfig cfg = input.getConfig();
        Map<String, String> stats = new LinkedHashMap<String, String>();
        List<String> failed = new ArrayList<String>();
        List<String> skipped = new ArrayList<String>();
        stats.put("classes.total", String.valueOf(input.getClasses().size()));
        stats.put("kx.version", VERSION);

        ValidationResult validation = validate(cfg);
        if (!validation.isAccepted()) {
            stats.put("kx.stage", "rejected-config");
            String report = KxReport.render(registry, stats, cfg)
                    + "error=kx.config.reject " + validation.getErrors() + "\n";
            Path outDir = input.getWorkDir().resolve("kx");
            KxReport.write(outDir.resolve("report.txt"), report);
            return new KxResult(false, true, false, KxStatus.BLOCKED, stats, report,
                    failed, skipped, outDir,
                    "配置校验失败: " + validation.getErrors());
        }
        if (validation.getNotes().size() > 0 && !cfg.isEnabled()) {
            stats.put("kx.stage", "disabled");
            String report = KxReport.render(registry, stats, cfg)
                    + "kx.disabled=true\n"
                    + "kx.note=" + validation.getNotes() + "\n";
            return new KxResult(true, false, true, KxStatus.PLANNED, stats, report,
                    failed, skipped, null, null);
        }

        byte[] seed = input.getSeed();
        if (seed == null) {
            seed = crypto.generateKey();
            stats.put("grain.seed", "generated");
        } else {
            stats.put("grain.seed", "provided");
        }
        KxGrain grain = new KxGrain(seed, cfg, crypto);
        grain.setRegistry(registry);

        int processedClasses = 0;
        int processedMethods = 0;
        int failedMethods = 0;
        int transformSites = 0;
        int rejects = 0;

        List<String> classNames = new ArrayList<String>(input.getClasses().keySet());
        Collections.sort(classNames);
        for (String className : classNames) {
            ClassNode cn = input.getClasses().get(className);
            if (cn == null) {
                continue;
            }
            KxCompatGate.Result decision = gate.check(className, isMixinClass(cn),
                    input.getEnabledProtections(), cfg);
            if (decision.isReject()) {
                rejects++;
                stats.put("kx.stage", "rejected-compat");
                stats.put("compat.reason", decision.getReason());
                String report = KxReport.render(registry, stats, cfg)
                        + "error=kx.compat.reject " + sanitize(decision.getReason())
                        + "\n";
                Path outDir = input.getWorkDir().resolve("kx");
                KxReport.write(outDir.resolve("report.txt"), report);
                return new KxResult(false, true, false, KxStatus.BLOCKED, stats,
                        report, failed, skipped, outDir, decision.getReason());
            }
            if (decision.isSkip()) {
                skipped.add(className);
                continue;
            }

            processedClasses++;
            List<Integer> replaceIndexes = new ArrayList<Integer>();
            List<MethodNode> replacements = new ArrayList<MethodNode>();
            int classSites = 0;
            String failure = null;
            int localFailedMethods = 0;

            for (int i = 0; i < cn.methods.size(); i++) {
                MethodNode mn = cn.methods.get(i);
                KxIr ir;
                try {
                    ir = KxTranslator.translate(cn.name, mn);
                } catch (KxTranslator.UnsupportedException e) {
                    failure = mn.name + mn.desc + ": " + e.getMessage();
                    localFailedMethods++;
                    break;
                } catch (RuntimeException e) {
                    failure = mn.name + mn.desc + ": 翻译异常 "
                            + e.getClass().getSimpleName();
                    localFailedMethods++;
                    break;
                }
                KxSemanticAnalysis.Report analysis = KxSemanticAnalysis.analyze(ir);
                if (analysis.hasErrors()) {
                    failure = mn.name + mn.desc + ": " + analysis.summary();
                    localFailedMethods++;
                    break;
                }
                KxSemanticTransformer.Result transformed =
                        KxSemanticTransformer.transform(ir);
                if (transformed.isChanged()) {
                    MethodNode rebuilt = KxTranslator.toMethodNode(ir);
                    replaceIndexes.add(Integer.valueOf(i));
                    replacements.add(rebuilt);
                    classSites += transformed.getSites();
                }
                processedMethods++;
            }

            if (failure == null) {
                for (int k = 0; k < replaceIndexes.size(); k++) {
                    cn.methods.set(replaceIndexes.get(k).intValue(), replacements.get(k));
                }
                transformSites += classSites;
            } else {
                // 整类回滚：本类未做任何替换，原 MethodNode 保持原样
                failedMethods += localFailedMethods;
                failed.add(className + " (" + failure + ")");
            }
            grain.addClass(cn);
        }

        stats.put("classes.processed", String.valueOf(processedClasses));
        stats.put("classes.skipped", String.valueOf(skipped.size()));
        stats.put("classes.failed", String.valueOf(failed.size()));
        stats.put("methods.processed", String.valueOf(processedMethods));
        stats.put("methods.failed", String.valueOf(failedMethods));
        stats.put("transform.sites", String.valueOf(transformSites));
        stats.put("compat.rejects", String.valueOf(rejects));

        Path outDir = input.getWorkDir().resolve("kx");
        if (cfg.isGrainEnabled()) {
            KxGrain.EmitResult emit = grain.emit(outDir);
            stats.put("grain.classes", String.valueOf(emit.getClasses()));
            stats.put("grain.methods", String.valueOf(emit.getMethods()));
            stats.put("grain.bytes", String.valueOf(emit.getSnapshotBytes()));
            stats.put("grain.dir", emit.getDirectory().toString());
        } else {
            stats.put("grain", "disabled");
        }
        stats.put("kx.stage", failed.isEmpty() ? "done" : "done-with-rollbacks");

        String report = KxReport.render(registry, stats, cfg)
                + "kx.failed.classes=" + failed + "\n"
                + "kx.skipped.classes=" + skipped + "\n";
        KxReport.write(outDir.resolve("report.txt"), report);

        KxStatus status = registry.status("kx.module");
        return new KxResult(failed.isEmpty(), false, false,
                status == null ? KxStatus.IMPLEMENTED : status, stats, report,
                failed, skipped, outDir, null);
    }

    // ------------------------------------------------------------------

    private static boolean isMixinClass(ClassNode cn) {
        return hasMixinAnnotation(cn.visibleAnnotations)
                || hasMixinAnnotation(cn.invisibleAnnotations);
    }

    private static boolean hasMixinAnnotation(List<AnnotationNode> annotations) {
        if (annotations == null) {
            return false;
        }
        for (AnnotationNode a : annotations) {
            if (a.desc != null
                    && a.desc.startsWith("Lorg/spongepowered/asm/mixin/")) {
                return true;
            }
        }
        return false;
    }

    private static String sanitize(String text) {
        if (text == null) {
            return "-";
        }
        return text.replace('\n', ' ').replace('\r', ' ').replace('=', ':');
    }

    private static byte[] copy(byte[] src) {
        byte[] out = new byte[src.length];
        System.arraycopy(src, 0, out, 0, src.length);
        return out;
    }
}
