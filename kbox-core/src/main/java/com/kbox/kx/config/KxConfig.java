package com.kbox.kx.config;

import java.util.Properties;

/**
 * KRYPTON-X 的独立配置值对象。
 *
 * <p>刻意不依赖 {@code com.kbox.core.config.ProtectionConfig}：KX 必须能在
 * 独立单元测试中构造，也避免把 1528 行的既有配置类拖进 KX 的测试路径。
 * 键空间与架构文档第 5 节完全一致，所有键都是 {@code kryptonX.*}。</p>
 *
 * <p>解析规则：未识别的键直接忽略；已知键取值非法则抛
 * {@link IllegalArgumentException}，绝不静默降级——KX 的 strict 语义要求
 * “错误配置必须显式失败”。</p>
 */
public final class KxConfig {

    /** KX 工作模式。 */
    public enum Mode {
        /** 传统模式：KX 不参与。 */
        TRADITIONAL,
        /** 语义保护模式：IR 翻译 + 语义校验 + 语义转换。 */
        SEMANTIC_PROTECTION,
        /** 混合模式：逐子能力开关。 */
        HYBRID;

        public static Mode parse(String text) {
            if (text == null) {
                throw new IllegalArgumentException("kryptonX.mode 不能为空");
            }
            String t = text.trim().toLowerCase();
            if ("traditional".equals(t)) {
                return TRADITIONAL;
            }
            if ("semantic-protection".equals(t) || "semantic_protection".equals(t)) {
                return SEMANTIC_PROTECTION;
            }
            if ("hybrid".equals(t)) {
                return HYBRID;
            }
            throw new IllegalArgumentException("kryptonX.mode 非法值: " + text);
        }
    }

    /** 运行时后端。native 后端在本工程内没有实现，strict 下必须拒绝。 */
    public enum RuntimeBackend {
        AUTO,
        JAVA,
        NATIVE;

        public static RuntimeBackend parse(String text) {
            if (text == null) {
                throw new IllegalArgumentException("kryptonX.runtime.backend 不能为空");
            }
            String t = text.trim().toLowerCase();
            if ("auto".equals(t)) {
                return AUTO;
            }
            if ("java".equals(t)) {
                return JAVA;
            }
            if ("native".equals(t)) {
                return NATIVE;
            }
            throw new IllegalArgumentException("kryptonX.runtime.backend 非法值: " + text);
        }
    }

    /** 分布式密钥生命周期模式。 */
    public enum DistributedKeyMode {
        CONTINUOUS,
        TERMINATION;

        public static DistributedKeyMode parse(String text) {
            if (text == null) {
                throw new IllegalArgumentException("kryptonX.distributedKey.mode 不能为空");
            }
            String t = text.trim().toLowerCase();
            if ("continuous".equals(t)) {
                return CONTINUOUS;
            }
            if ("termination".equals(t)) {
                return TERMINATION;
            }
            throw new IllegalArgumentException(
                    "kryptonX.distributedKey.mode 非法值: " + text);
        }
    }

    /** 目前唯一允许的密码学算法 profile（其余一律按未审计处理）。 */
    public static final String PROFILE_APPROVED = "approved";

    private final boolean enabled;
    private final Mode mode;
    private final boolean grainEnabled;
    private final boolean languageEnabled;
    private final RuntimeBackend runtimeBackend;
    private final boolean cryptographyEnabled;
    private final String algorithmProfile;
    private final boolean distributedKeyEnabled;
    private final DistributedKeyMode distributedKeyMode;
    private final boolean authorizationEnabled;
    private final boolean leakageEnabled;
    private final boolean formalVerificationEnabled;
    private final boolean hardwareValidationEnabled;
    private final boolean compatibilityStrict;

    private KxConfig(Builder b) {
        this.enabled = b.enabled;
        this.mode = b.mode;
        this.grainEnabled = b.grainEnabled;
        this.languageEnabled = b.languageEnabled;
        this.runtimeBackend = b.runtimeBackend;
        this.cryptographyEnabled = b.cryptographyEnabled;
        this.algorithmProfile = b.algorithmProfile;
        this.distributedKeyEnabled = b.distributedKeyEnabled;
        this.distributedKeyMode = b.distributedKeyMode;
        this.authorizationEnabled = b.authorizationEnabled;
        this.leakageEnabled = b.leakageEnabled;
        this.formalVerificationEnabled = b.formalVerificationEnabled;
        this.hardwareValidationEnabled = b.hardwareValidationEnabled;
        this.compatibilityStrict = b.compatibilityStrict;
    }

    // ------------------------------------------------------------------
    // 默认值与解析
    // ------------------------------------------------------------------

    /** 架构文档第 5 节的默认值。 */
    public static KxConfig defaults() {
        return new Builder().build();
    }

    /** 从 Properties 解析；未识别键忽略，非法值抛 IllegalArgumentException。 */
    public static KxConfig fromProperties(Properties p) {
        if (p == null) {
            return defaults();
        }
        Builder b = new Builder();
        b.enabled = readBoolean(p, "kryptonX.enabled", b.enabled);
        String mode = readString(p, "kryptonX.mode");
        if (mode != null) {
            b.mode = Mode.parse(mode);
        }
        b.grainEnabled = readBoolean(p, "kryptonX.grain.enabled", b.grainEnabled);
        b.languageEnabled = readBoolean(p, "kryptonX.language.enabled", b.languageEnabled);
        String backend = readString(p, "kryptonX.runtime.backend");
        if (backend != null) {
            b.runtimeBackend = RuntimeBackend.parse(backend);
        }
        b.cryptographyEnabled = readBoolean(p, "kryptonX.cryptography.enabled", b.cryptographyEnabled);
        String profile = readString(p, "kryptonX.cryptography.algorithmProfile");
        if (profile != null) {
            b.algorithmProfile = validateProfile(profile);
        }
        b.distributedKeyEnabled = readBoolean(p, "kryptonX.distributedKey.enabled", b.distributedKeyEnabled);
        String dkgMode = readString(p, "kryptonX.distributedKey.mode");
        if (dkgMode != null) {
            b.distributedKeyMode = DistributedKeyMode.parse(dkgMode);
        }
        b.authorizationEnabled = readBoolean(p, "kryptonX.authorization.enabled", b.authorizationEnabled);
        b.leakageEnabled = readBoolean(p, "kryptonX.leakage.enabled", b.leakageEnabled);
        b.formalVerificationEnabled = readBoolean(p, "kryptonX.formalVerification.enabled", b.formalVerificationEnabled);
        b.hardwareValidationEnabled = readBoolean(p, "kryptonX.hardwareValidation.enabled", b.hardwareValidationEnabled);
        b.compatibilityStrict = readBoolean(p, "kryptonX.compatibility.strict", b.compatibilityStrict);
        return b.build();
    }

    /** 供报告/回写使用的键值视图（不含未识别键）。 */
    public Properties toProperties() {
        Properties p = new Properties();
        p.setProperty("kryptonX.enabled", Boolean.toString(enabled));
        p.setProperty("kryptonX.mode", modeName(mode));
        p.setProperty("kryptonX.grain.enabled", Boolean.toString(grainEnabled));
        p.setProperty("kryptonX.language.enabled", Boolean.toString(languageEnabled));
        p.setProperty("kryptonX.runtime.backend", runtimeBackend.name().toLowerCase());
        p.setProperty("kryptonX.cryptography.enabled", Boolean.toString(cryptographyEnabled));
        p.setProperty("kryptonX.cryptography.algorithmProfile", algorithmProfile);
        p.setProperty("kryptonX.distributedKey.enabled", Boolean.toString(distributedKeyEnabled));
        p.setProperty("kryptonX.distributedKey.mode",
                distributedKeyMode.name().toLowerCase());
        p.setProperty("kryptonX.authorization.enabled", Boolean.toString(authorizationEnabled));
        p.setProperty("kryptonX.leakage.enabled", Boolean.toString(leakageEnabled));
        p.setProperty("kryptonX.formalVerification.enabled",
                Boolean.toString(formalVerificationEnabled));
        p.setProperty("kryptonX.hardwareValidation.enabled",
                Boolean.toString(hardwareValidationEnabled));
        p.setProperty("kryptonX.compatibility.strict", Boolean.toString(compatibilityStrict));
        return p;
    }

    // ------------------------------------------------------------------
    // Getter
    // ------------------------------------------------------------------

    public boolean isEnabled() {
        return enabled;
    }

    public Mode getMode() {
        return mode;
    }

    public boolean isGrainEnabled() {
        return grainEnabled;
    }

    public boolean isLanguageEnabled() {
        return languageEnabled;
    }

    public RuntimeBackend getRuntimeBackend() {
        return runtimeBackend;
    }

    public boolean isCryptographyEnabled() {
        return cryptographyEnabled;
    }

    public String getAlgorithmProfile() {
        return algorithmProfile;
    }

    public boolean isDistributedKeyEnabled() {
        return distributedKeyEnabled;
    }

    public DistributedKeyMode getDistributedKeyMode() {
        return distributedKeyMode;
    }

    public boolean isAuthorizationEnabled() {
        return authorizationEnabled;
    }

    public boolean isLeakageEnabled() {
        return leakageEnabled;
    }

    public boolean isFormalVerificationEnabled() {
        return formalVerificationEnabled;
    }

    public boolean isHardwareValidationEnabled() {
        return hardwareValidationEnabled;
    }

    public boolean isCompatibilityStrict() {
        return compatibilityStrict;
    }

    /** TRADITIONAL 模式等价于关闭语义层（即使 enabled=true）。 */
    public boolean isSemanticLayerActive() {
        return enabled && mode != Mode.TRADITIONAL;
    }

    // ------------------------------------------------------------------
    // 内部工具
 // ------------------------------------------------------------------

    private static String readString(Properties p, String key) {
        String v = p.getProperty(key);
        if (v == null) {
            return null;
        }
        v = v.trim();
        return v.isEmpty() ? null : v;
    }

    private static boolean readBoolean(Properties p, String key, boolean dflt) {
        String v = readString(p, key);
        if (v == null) {
            return dflt;
        }
        if ("true".equalsIgnoreCase(v)) {
            return true;
        }
        if ("false".equalsIgnoreCase(v)) {
            return false;
        }
        throw new IllegalArgumentException(key + " 非法布尔值: " + v);
    }

    private static String validateProfile(String profile) {
        String v = profile.trim().toLowerCase();
        if (PROFILE_APPROVED.equals(v)) {
            return PROFILE_APPROVED;
        }
        throw new IllegalArgumentException(
                "kryptonX.cryptography.algorithmProfile 非法值: " + profile
                        + "（仅支持 " + PROFILE_APPROVED + "）");
    }

    private static String modeName(Mode m) {
        switch (m) {
            case TRADITIONAL:
                return "traditional";
            case HYBRID:
                return "hybrid";
            case SEMANTIC_PROTECTION:
            default:
                return "semantic-protection";
        }
    }

    @Override
    public String toString() {
        return "KxConfig{enabled=" + enabled + ", mode=" + mode + ", grain=" + grainEnabled
                + ", language=" + languageEnabled + ", backend=" + runtimeBackend
                + ", crypto=" + cryptographyEnabled + "/" + algorithmProfile
                + ", dkg=" + distributedKeyEnabled + "/" + distributedKeyMode
                + ", authz=" + authorizationEnabled + ", leakage=" + leakageEnabled
                + ", formal=" + formalVerificationEnabled
                + ", hardware=" + hardwareValidationEnabled
                + ", strict=" + compatibilityStrict + "}";
    }

    /** 构造器：只允许本类与测试代码通过默认值路径使用。 */
    private static final class Builder {
        boolean enabled = false;
        Mode mode = Mode.SEMANTIC_PROTECTION;
        boolean grainEnabled = true;
        boolean languageEnabled = true;
        RuntimeBackend runtimeBackend = RuntimeBackend.AUTO;
        boolean cryptographyEnabled = true;
        String algorithmProfile = PROFILE_APPROVED;
        boolean distributedKeyEnabled = false;
        DistributedKeyMode distributedKeyMode = DistributedKeyMode.CONTINUOUS;
        boolean authorizationEnabled = true;
        boolean leakageEnabled = true;
        boolean formalVerificationEnabled = false;
        boolean hardwareValidationEnabled = false;
        boolean compatibilityStrict = true;

        KxConfig build() {
            return new KxConfig(this);
        }
    }
}
