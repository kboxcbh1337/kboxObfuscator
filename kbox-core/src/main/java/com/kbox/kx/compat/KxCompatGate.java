package com.kbox.kx.compat;

import com.kbox.kx.config.KxConfig;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * strict 模式下的组合校验（架构文档第 8 节矩阵）。
 *
 * <p>输入约定：{@code enabledProtections} 表示<b>对当前类/方法已生效</b>的既有
 * 保护项集合（由管线在逐类调用时填充，而不是全局开关全集）。因此
 * {@code "vmp"} 出现在集合里就意味着“该类/方法已被 VMP 改写”。</p>
 *
 * <p>支持的键：{@code vmp, bfvm, jnic, renamePackages, mixin, nativeLibs, aeg, java8}。
 * 未知键被忽略（既有管线可能加入新阶段，不应让 KX 崩溃）。</p>
 */
public final class KxCompatGate {

    public static final String VMP = "vmp";
    public static final String BFVM = "bfvm";
    public static final String JNIC = "jnic";
    public static final String RENAME_PACKAGES = "renamePackages";
    public static final String MIXIN = "mixin";
    public static final String NATIVE_LIBS = "nativeLibs";
    public static final String AEG = "aeg";
    public static final String JAVA8 = "java8";

    private static final Set<String> KNOWN;

    static {
        Set<String> s = new LinkedHashSet<String>();
        s.add(VMP);
        s.add(BFVM);
        s.add(JNIC);
        s.add(RENAME_PACKAGES);
        s.add(MIXIN);
        s.add(NATIVE_LIBS);
        s.add(AEG);
        s.add(JAVA8);
        KNOWN = Collections.unmodifiableSet(s);
    }

    /** 校验结论。 */
    public enum Decision {
        /** 允许 KX 处理该类。 */
        ALLOW,
        /** 跳过该类（保留原样，不视为失败）。 */
        SKIP_CLASS,
        /** strict 下拒绝整个构建。 */
        REJECT
    }

    /** 结论 + 明确原因（原因会写进 report.txt，不允许空）。 */
    public static final class Result {
        private final Decision decision;
        private final String reason;

        Result(Decision decision, String reason) {
            this.decision = decision;
            this.reason = reason;
        }

        public Decision getDecision() {
            return decision;
        }

        public String getReason() {
            return reason;
        }

        public boolean isReject() {
            return decision == Decision.REJECT;
        }

        public boolean isSkip() {
            return decision == Decision.SKIP_CLASS;
        }

        public boolean isAllow() {
            return decision == Decision.ALLOW;
        }

        @Override
        public String toString() {
            return decision.name() + ": " + reason;
        }
    }

    /** 不带类注解信息时的入口：Mixin 类按“集合里含 mixin 且类名带 mixin 特征”判定。 */
    public Result check(String className, Set<String> enabledProtections, KxConfig cfg) {
        boolean mixinClass = enabledProtections != null
                && enabledProtections.contains(MIXIN)
                && looksLikeMixinName(className);
        return check(className, mixinClass, enabledProtections, cfg);
    }

    /**
     * 主入口。
     *
     * @param className          内部名（{@code a/b/C}）
     * @param mixinClass         该类是否为 Mixin 目标类（由调用方按注解判定）
     * @param enabledProtections 当前类/方法已生效的保护项
     * @param cfg                KX 配置（决定 strict 行为）
     */
    public Result check(String className, boolean mixinClass,
                        Set<String> enabledProtections, KxConfig cfg) {
        if (cfg == null) {
            throw new IllegalArgumentException("KxConfig 不能为空");
        }
        Set<String> enabled = normalize(enabledProtections);
        boolean strict = cfg.isCompatibilityStrict();
        String cls = className == null ? "<unknown>" : className;

        if (enabled.contains(VMP)) {
            if (strict) {
                return new Result(Decision.REJECT,
                        "KX×VMP 同方法冲突: " + cls
                                + " 的方法体已被 VMP 改写为自定义栈式字节码，KX IR 不可解析");
            }
            return new Result(Decision.ALLOW,
                    "非 strict: 允许 KX×VMP 组合，产物可能无法解析（" + cls + "）");
        }
        if (enabled.contains(BFVM)) {
            if (strict) {
                return new Result(Decision.REJECT,
                        "KX×BFVM 同类冲突: " + cls
                                + " 的类体已转为 blob，KX 产物无法参与完整性哈希");
            }
            return new Result(Decision.ALLOW,
                    "非 strict: 允许 KX×BFVM 组合，KX 快照将缺少该类（" + cls + "）");
        }
        if (enabled.contains(JNIC)) {
            if (strict) {
                return new Result(Decision.REJECT,
                        "KX×JNIC 同方法冲突: " + cls
                                + " 的方法体已迁至 native，KX 无字节码可变换");
            }
            return new Result(Decision.ALLOW,
                    "非 strict: 允许 KX×JNIC 组合，该方法不进入 KX IR（" + cls + "）");
        }
        if (mixinClass) {
            return new Result(Decision.SKIP_CLASS,
                    "KX×Mixin 豁免: " + cls + " 为 Mixin 目标类，跳过方法体并保留注解");
        }

        StringBuilder note = new StringBuilder("允许: ").append(cls);
        if (enabled.contains(RENAME_PACKAGES)) {
            note.append("; 已重命名，KX 只处理重命名后名称");
        }
        if (enabled.contains(NATIVE_LIBS)) {
            note.append("; 与原生库保护不共享文件域");
        }
        if (enabled.contains(AEG)) {
            note.append("; AEG 为打包后容器层，KX 先于打包完成");
        }
        if (enabled.contains(JAVA8)) {
            note.append("; 目标 Java 8，KX 桩代码以 --release 8 编译");
        }
        return new Result(Decision.ALLOW, note.toString());
    }

    /** 把调用方传入的集合规范化为已知键（大小写不敏感），未知键丢弃。 */
    public static Set<String> normalize(Set<String> raw) {
        Set<String> out = new LinkedHashSet<String>();
        if (raw == null) {
            return out;
        }
        for (String s : raw) {
            if (s == null) {
                continue;
            }
            String t = s.trim();
            if (KNOWN.contains(t)) {
                out.add(t);
                continue;
            }
            for (String k : KNOWN) {
                if (k.equalsIgnoreCase(t)) {
                    out.add(k);
                    break;
                }
            }
        }
        return out;
    }

    /** 已知保护项全集（供 CLI/GUI 校验输入）。 */
    public static Set<String> knownProtections() {
        return KNOWN;
    }

    private static boolean looksLikeMixinName(String className) {
        if (className == null) {
            return false;
        }
        String lower = className.toLowerCase();
        return lower.contains("/mixin/") || lower.endsWith("mixin")
                || lower.startsWith("mixin/");
    }
}
