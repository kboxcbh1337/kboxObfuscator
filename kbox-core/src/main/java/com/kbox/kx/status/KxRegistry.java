package com.kbox.kx.status;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 能力状态注册表：能力名 → (状态, 证据说明)。
 *
 * <p>规则（架构文档第 1、6 节强制要求）：</p>
 * <ul>
 *   <li>没有证据的能力不得登记为正向状态；</li>
 *   <li>等级 KX-P1..P9 由各自的证据谓词独立判定，<b>等级之间不传播</b>；</li>
 *   <li>缺少证据时降级到实际达到的最弱状态，而不是按相邻等级推断。</li>
 * </ul>
 */
public final class KxRegistry {

    /** 单个能力登记项（不可变）。 */
    public static final class Entry {
        private final String capability;
        private final KxStatus status;
        private final String evidence;

        Entry(String capability, KxStatus status, String evidence) {
            this.capability = capability;
            this.status = status;
            this.evidence = evidence;
        }

        public String getCapability() {
            return capability;
        }

        public KxStatus getStatus() {
            return status;
        }

        public String getEvidence() {
            return evidence;
        }

        @Override
        public String toString() {
            return capability + "=" + status + " (" + evidence + ")";
        }
    }

    /**
     * KX-P1..P9 的证据谓词：每一级需要哪些能力达到什么状态。
     * 注意 P6/P7/P8 的目标状态是形式化/硬件/审计，本环境不可能满足，
     * 因此评估结果会如实降到 BLOCKED/UNSUPPORTED。
     */
    private static final String[][] LEVEL_CAPS = {
            // P1 配置 / 兼容门禁 / 报告落地
            {"kx.config", "kx.compat-gate", "kx.report"},
            // P2 IR 翻译 + 语义校验往返等价
            {"kx.ir", "kx.semantic-analysis"},
            // P3 密码学
            {"kx.crypto"},
            // P4 grain 受保护表示
            {"kx.grain"},
            // P5 授权与泄漏模型
            {"kx.authz", "kx.leakage"},
            // P6 形式化验证（需证明检查器）
            {"kx.formal"},
            // P7 硬件侧信道/物理实现符合性
            {"kx.hardware"},
            // P8 独立审计
            {"kx.audit"},
            // P9 整体验证
            {"kx.module", "kx.config", "kx.compat-gate", "kx.report", "kx.ir",
                    "kx.semantic-analysis", "kx.semantic-transform", "kx.crypto",
                    "kx.grain", "kx.authz", "kx.leakage", "kx.formal", "kx.hardware",
                    "kx.audit"}
    };

    private static final KxStatus[] LEVEL_TARGET = {
            KxStatus.UNIT_TESTED,
            KxStatus.UNIT_TESTED,
            KxStatus.UNIT_TESTED,
            KxStatus.UNIT_TESTED,
            KxStatus.UNIT_TESTED,
            KxStatus.FORMALLY_VERIFIED,
            KxStatus.HARDWARE_TESTED,
            KxStatus.INDEPENDENTLY_AUDITED,
            KxStatus.VERIFIED
    };

    private final Map<String, Entry> entries = new LinkedHashMap<String, Entry>();

    /**
     * 登记一个能力。证据必须非空，否则正向状态会被强制降级为 PLANNED
     * （避免“勾选即升级”）。
     */
    public synchronized void register(String capability, KxStatus status, String evidence) {
        if (capability == null || capability.trim().isEmpty()) {
            throw new IllegalArgumentException("能力名不能为空");
        }
        if (status == null) {
            throw new IllegalArgumentException("能力状态不能为空: " + capability);
        }
        String cap = capability.trim();
        String ev = evidence == null ? "" : evidence.trim();
        KxStatus effective = status;
        if (status.isPositive() && ev.isEmpty() && status != KxStatus.PLANNED
                && status != KxStatus.DESIGNED) {
            effective = KxStatus.PLANNED;
        }
        entries.put(cap, new Entry(cap, effective, ev));
    }

    public synchronized KxStatus status(String capability) {
        Entry e = entries.get(capability);
        return e == null ? null : e.getStatus();
    }

    public synchronized String evidence(String capability) {
        Entry e = entries.get(capability);
        return e == null ? null : e.getEvidence();
    }

    /** 能力名集合（按登记顺序）。 */
    public synchronized Set<String> capabilities() {
        return new LinkedHashSet<String>(entries.keySet());
    }

    /** 能力 → 状态快照。 */
    public synchronized Map<String, KxStatus> snapshot() {
        Map<String, KxStatus> m = new LinkedHashMap<String, KxStatus>();
        for (Entry e : entries.values()) {
            m.put(e.getCapability(), e.getStatus());
        }
        return m;
    }

    /** 能力 → 登记项快照（含证据）。 */
    public synchronized Map<String, Entry> entrySnapshot() {
        return new LinkedHashMap<String, Entry>(entries);
    }

    /**
     * 评估 KX-P{p} 等级。规则：需该等级全部能力“有证据且状态达到目标”。
     * 缺少证据/能力未登记 → PLANNED；出现 BLOCKED/UNSUPPORTED 能力 → 对应终态；
     * 否则取所需能力中最弱状态（缺证据即降级），等级之间互不传播。
     */
    public synchronized KxStatus evaluateLevel(int p) {
        if (p < 1 || p > LEVEL_CAPS.length) {
            throw new IllegalArgumentException("等级编号必须在 1..9: " + p);
        }
        String[] caps = LEVEL_CAPS[p - 1];
        KxStatus target = LEVEL_TARGET[p - 1];
        KxStatus weakest = null;
        boolean missing = false;
        boolean blocked = false;
        boolean unsupported = false;

        for (String cap : caps) {
            Entry e = entries.get(cap);
            if (e == null || e.getEvidence() == null || e.getEvidence().isEmpty()) {
                missing = true;
                continue;
            }
            KxStatus st = e.getStatus();
            if (st == KxStatus.BLOCKED) {
                blocked = true;
                continue;
            }
            if (st == KxStatus.UNSUPPORTED) {
                unsupported = true;
                continue;
            }
            if (!st.isPositive()) {
                missing = true;
                continue;
            }
            if (weakest == null || st.rank() < weakest.rank()) {
                weakest = st;
            }
        }

        if (blocked) {
            return KxStatus.BLOCKED;
        }
        if (unsupported) {
            return KxStatus.UNSUPPORTED;
        }
        if (missing || weakest == null) {
            return KxStatus.PLANNED;
        }
        if (weakest.atLeast(target)) {
            return target;
        }
        return weakest;
    }

    /** 所有等级评估结果，按 P1..P9 顺序。 */
    public synchronized List<KxStatus> evaluateAllLevels() {
        List<KxStatus> out = new ArrayList<KxStatus>(9);
        for (int i = 1; i <= 9; i++) {
            out.add(evaluateLevel(i));
        }
        return out;
    }

    /** 某等级所需能力的可读说明（报告与 CLI 提示用）。 */
    public static String levelRequirements(int p) {
        if (p < 1 || p > LEVEL_CAPS.length) {
            throw new IllegalArgumentException("等级编号必须在 1..9: " + p);
        }
        StringBuilder sb = new StringBuilder();
        sb.append("KX-P").append(p).append(" requires ");
        String[] caps = LEVEL_CAPS[p - 1];
        for (int i = 0; i < caps.length; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(caps[i]);
        }
        sb.append(" >= ").append(LEVEL_TARGET[p - 1].name());
        return sb.toString();
    }
}
