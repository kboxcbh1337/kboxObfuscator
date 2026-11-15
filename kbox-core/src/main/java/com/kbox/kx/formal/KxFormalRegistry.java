package com.kbox.kx.formal;

import com.kbox.kx.status.KxStatus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * T8–T14 安全声明注册表。
 *
 * <p>本类<b>只做声明登记与升级门禁，不执行任何证明</b>。当前状态如实反映
 * 本环境能力：无 Lean 4、无硬件实验台、无独立审计方。</p>
 *
 * <p>升级规则：目标状态对应的证据标签必须存在，且声明的全部字段非空。
 * 因此 {@code canPromote(id, FORMALLY_VERIFIED)} 在当前环境下恒为 false，
 * 不存在“越级”路径。</p>
 */
public final class KxFormalRegistry {

    /** 证据条目。 */
    public static final class Evidence {
        private final String tag;
        private final String note;

        public Evidence(String tag, String note) {
            this.tag = tag;
            this.note = note;
        }

        public String getTag() {
            return tag;
        }

        public String getNote() {
            return note;
        }

        @Override
        public String toString() {
            return tag + ": " + note;
        }
    }

    /** 一条安全声明。 */
    public static final class Declaration {
        private final String id;
        private final String topic;
        private String mathDefinition;
        private String attackerModel;
        private String assumptions;
        private String parameterRange;
        private String capabilities;
        private String boundaries;
        private String proofDependencies;
        private String codeMapping;
        private String automatedTests;
        private String openIssues;
        private KxStatus status;
        private final List<Evidence> evidence = new ArrayList<Evidence>();

        Declaration(String id, String topic, KxStatus status) {
            this.id = id;
            this.topic = topic;
            this.status = status;
        }

        void fill(String math, String attacker, String assum, String params,
                  String caps, String bounds, String proof, String code,
                  String tests, String open) {
            this.mathDefinition = math;
            this.attackerModel = attacker;
            this.assumptions = assum;
            this.parameterRange = params;
            this.capabilities = caps;
            this.boundaries = bounds;
            this.proofDependencies = proof;
            this.codeMapping = code;
            this.automatedTests = tests;
            this.openIssues = open;
        }

        public String getId() {
            return id;
        }

        public String getTopic() {
            return topic;
        }

        public String getMathDefinition() {
            return mathDefinition;
        }

        public String getAttackerModel() {
            return attackerModel;
        }

        public String getAssumptions() {
            return assumptions;
        }

        public String getParameterRange() {
            return parameterRange;
        }

        public String getCapabilities() {
            return capabilities;
        }

        public String getBoundaries() {
            return boundaries;
        }

        public String getProofDependencies() {
            return proofDependencies;
        }

        public String getCodeMapping() {
            return codeMapping;
        }

        public String getAutomatedTests() {
            return automatedTests;
        }

        public String getOpenIssues() {
            return openIssues;
        }

        public KxStatus getStatus() {
            return status;
        }

        void setStatus(KxStatus status) {
            this.status = status;
        }

        public List<Evidence> getEvidence() {
            return Collections.unmodifiableList(evidence);
        }

        /** 10 个必填字段是否齐全（缺任何一项都不得升级）。 */
        public boolean isComplete() {
            return notEmpty(mathDefinition) && notEmpty(attackerModel)
                    && notEmpty(assumptions) && notEmpty(parameterRange)
                    && notEmpty(capabilities) && notEmpty(boundaries)
                    && notEmpty(proofDependencies) && notEmpty(codeMapping)
                    && notEmpty(automatedTests) && notEmpty(openIssues);
        }

        private static boolean notEmpty(String s) {
            return s != null && !s.trim().isEmpty();
        }
    }

    private static final Map<String, String> REQUIRED_TAGS =
            new LinkedHashMap<String, String>();
    private static final Map<String, Set<String>> MULTI_TAGS =
            new LinkedHashMap<String, Set<String>>();

    static {
        REQUIRED_TAGS.put(KxStatus.INTERFACE_ONLY.name(), "IFACE_SPEC");
        REQUIRED_TAGS.put(KxStatus.IMPLEMENTED.name(), "CODE_REF");
        REQUIRED_TAGS.put(KxStatus.UNIT_TESTED.name(), "UNIT_TEST");
        REQUIRED_TAGS.put(KxStatus.INTEGRATION_TESTED.name(), "INTEGRATION");
        REQUIRED_TAGS.put(KxStatus.FORMALLY_VERIFIED.name(), "MACHINE_CHECK");
        REQUIRED_TAGS.put(KxStatus.HARDWARE_TESTED.name(), "HARDWARE_BENCH");
        REQUIRED_TAGS.put(KxStatus.INDEPENDENTLY_AUDITED.name(), "AUDIT_REPORT");

        Set<String> verified = new LinkedHashSet<String>();
        verified.add("MACHINE_CHECK");
        verified.add("HARDWARE_BENCH");
        verified.add("AUDIT_REPORT");
        verified.add("REGRESSION");
        MULTI_TAGS.put(KxStatus.VERIFIED.name(), verified);
    }

    private final Map<String, Declaration> declarations =
            new LinkedHashMap<String, Declaration>();

    public KxFormalRegistry() {
        Declaration t8 = add("T8", "DKG 安全", KxStatus.PLANNED,
                "Shamir(n,t) 在 GF(p) 上的多项式插值与 Feldman 承诺 "
                        + "g^{a_k} mod p 的一致性方程",
                "可读取公开承诺的被动攻击者；可篡改自己份额的主动参与者，"
                        + "但控制的参与方不超过 t-1",
                "p 为 2048 位 probable prime；生成元固定为 2；随机源为 SecureRandom；"
                        + "单进程模拟多方刷新",
                "n<=16, 2<=t<=n, |p|>=2048 bit",
                "split / reconstruct / verifyShare / refresh / revoke",
                "不实现真实多方交互协议；不声明 UC 安全；g 的阶不可控",
                "需 Lean 4 中 Shamir 插值与 Feldman 承诺的形式化引理",
                "com.kbox.kx.dkg.KxDistributedKey",
                "KxSelfTest 的 dkg-* 用例（门限重构/篡改检测/刷新/撤销）",
                "未给出份额隐藏的概率界；刷新只做单进程等价模拟");
        t8.status = KxStatus.PLANNED;

        Declaration t9 = add("T9", "语义接口隔离", KxStatus.DESIGNED,
                "翻译函数 T: ASM tree → KX IR → ASM tree 在已验证子集上保持"
                        + "可观察行为等价",
                "可完整读取字节码的静态分析者；不假设其能执行目标程序",
                "仅覆盖已验证子集（字段、方法、数组、跳转、异常、同步、宽类型）；"
                        + "invokedynamic 明确排除",
                "方法粒度；Java 8 字节码",
                "IR 往返、语义校验、整类回滚",
                "不做运行期隔离，不改变类加载行为，不提供机密性",
                "需机械化证明翻译器等价（当前未开始）",
                "com.kbox.kx.ir.KxTranslator / KxSemanticAnalysis",
                "KxSelfTest 的 ir-* 用例（CheckClassAdapter 校验 + 结构化比较）",
                "泛型签名、注解默认值、异常表嵌套组合未做形式化覆盖");
        t9.evidence.add(new Evidence("IFACE_SPEC",
                "架构文档第 7 节已定义接口边界；无隔离实现"));

        Declaration t10 = add("T10", "抽象探测安全", KxStatus.PLANNED,
                "抽象探测者通过 IR 层查询获得的信息上界模型",
                "可多次调用并观察输入/输出配对的探测者",
                "仅在该模型内成立，明确不代表真实 CPU 行为",
                "IR 指令粒度",
                "语义校验与分类记录",
                "不覆盖时序、缓存、功耗等物理通道",
                "需先建立 IR 级探测模型与对抗样本",
                "com.kbox.kx.semantic.KxSemanticAnalysis",
                "KxSelfTest 的 semantic-* 用例（人为破坏可检出）",
                "探测者的查询预算尚未量化");

        Declaration t11 = add("T11", "跨执行安全", KxStatus.PLANNED,
                "多次执行之间随机数与状态复用的安全性条件",
                "可观察多次执行输出的攻击者",
                "假设 SecureRandom 可用；每次 emit 使用独立种子",
                "nonce 12 字节、计数器 8 字节、保留密钥代数 <= 8",
                "GCM nonce 唯一性、密钥轮换、重放拒绝",
                "不分析 JIT/GC 等运行期状态复用",
                "需建立完整随机数源清单并形式化 nonce 唯一性",
                "com.kbox.kx.crypto.KxCryptoCore",
                "KxSelfTest 的 crypto-* 用例（nonce 重用拒绝、轮换后旧数据可解）",
                "跨进程/跨机器的 nonce 空间未覆盖");

        Declaration t12 = add("T12", "物理实现符合性", KxStatus.UNSUPPORTED,
                "无（缺硬件实验台）",
                "具备示波器/电磁探头/故障注入设备的物理攻击者",
                "本机无任何硬件测量设备，也无第三方实验室",
                "不适用",
                "不适用",
                "完全不支持，不产出任何物理侧结论",
                "需 CPA/DPA/EM/故障注入实验台",
                "不适用",
                "无",
                "无可执行测试");
        t12.evidence.add(new Evidence("ENV_LIMIT",
                "环境报告第 10 节：无示波器/电磁探头/故障注入设备"));

        Declaration t13 = add("T13", "授权域隔离", KxStatus.DESIGNED,
                "五类行为上的授权判定函数 A(ctx, resource) ∈ {ALLOW, DENY(code)}",
                "可伪造调用方身份/域/时间窗口的本地攻击者",
                "调用方身份由宿主传入且不信任其自报；域必须与资源声明一致",
                "五类行为、四类统一错误、每调用方 10 次/分钟（可配）",
                "授权上下文绑定、域边界、限流、统一错误、访问日志",
                "不做密码学身份认证；日志仅本地可见",
                "需把判定函数形式化为状态机并证明无信息泄漏",
                "com.kbox.kx.authz.KxAuthzEngine",
                "KxSelfTest 的 authz-* 用例（五类行为与限流）",
                "身份来源的真实性未证明；日志完整性未纳入模型");
        t13.evidence.add(new Evidence("IFACE_SPEC",
                "架构文档第 7 节已定义五类行为；运行时决策已实现但未形式化"));

        Declaration t14 = add("T14", "受限泄漏模拟", KxStatus.PLANNED,
                "Leakage(x) = PublicMetadata + AuthorizedOutput + ExplicitError "
                        + "+ DeclaredSideChannels",
                "可观察输出/错误/时间/资源的攻击者",
                "未测量项一律标记 UNMEASURED，禁止以 0 代替",
                "9 个泄漏类别、4 个通道归属",
                "分类记录与报告",
                "Real/Ideal 模型比较尚未实现",
                "需定义 Real/Ideal 实验并给出比较接口",
                "com.kbox.kx.leakage.KxLeakageModel",
                "KxSelfTest 的 leakage-* 用例（UNMEASURED 强制标记）",
                "无真实侧信道采样，无法给出上界");
    }

    private Declaration add(String id, String topic, KxStatus status,
                            String math, String attacker, String assumptions,
                            String params, String caps, String bounds,
                            String proof, String code, String tests, String open) {
        Declaration d = new Declaration(id, topic, status);
        d.fill(math, attacker, assumptions, params, caps, bounds, proof, code,
                tests, open);
        declarations.put(id, d);
        return d;
    }

    public synchronized Declaration get(String id) {
        return declarations.get(id);
    }

    public synchronized List<Declaration> all() {
        return Collections.unmodifiableList(
                new ArrayList<Declaration>(declarations.values()));
    }

    public synchronized KxStatus status(String id) {
        Declaration d = declarations.get(id);
        return d == null ? null : d.getStatus();
    }

    public synchronized Set<String> ids() {
        return new LinkedHashSet<String>(declarations.keySet());
    }

    public synchronized void addEvidence(String id, String tag, String note) {
        Declaration d = declarations.get(id);
        if (d == null) {
            throw new IllegalArgumentException("未知声明: " + id);
        }
        if (tag == null || tag.trim().isEmpty()) {
            throw new IllegalArgumentException("证据标签不能为空");
        }
        d.evidence.add(new Evidence(tag.trim(), note == null ? "" : note));
    }

    /**
     * 是否允许把 id 升级到 target。缺字段/缺证据/降级/同级返回 false。
     * FORMALLY_VERIFIED 需要 MACHINE_CHECK，当前环境不存在该证据，因此恒为 false。
     */
    public synchronized boolean canPromote(String id, KxStatus target) {
        return explain(id, target) == null;
    }

    /** 返回不允许升级的原因；允许时返回 null。 */
    public synchronized String explain(String id, KxStatus target) {
        Declaration d = declarations.get(id);
        if (d == null) {
            return "未知声明: " + id;
        }
        if (target == null || !target.isPositive()) {
            return "目标状态必须是正向状态（UNSUPPORTED/BLOCKED 不是升级）";
        }
        if (!d.getStatus().isPositive() || target.rank() <= d.getStatus().rank()) {
            return "不允许降级或同级变更: " + d.getStatus() + " -> " + target;
        }
        if (!d.isComplete()) {
            return "声明字段不完整，不得升级";
        }
        Set<String> required = MULTI_TAGS.get(target.name());
        if (required != null) {
            for (String tag : required) {
                if (!hasTag(d, tag)) {
                    return "缺少证据 " + tag + "，无法升级到 " + target;
                }
            }
            return null;
        }
        String tag = REQUIRED_TAGS.get(target.name());
        if (tag == null) {
            return "目标状态没有定义证据谓词: " + target;
        }
        if (!hasTag(d, tag)) {
            return "缺少证据 " + tag + "，无法升级到 " + target;
        }
        return null;
    }

    private static boolean hasTag(Declaration d, String tag) {
        for (Evidence e : d.evidence) {
            if (tag.equals(e.getTag())) {
                return true;
            }
        }
        return false;
    }
}
