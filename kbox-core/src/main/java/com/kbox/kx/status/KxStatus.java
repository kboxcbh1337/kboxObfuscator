package com.kbox.kx.status;

/**
 * 能力状态枚举：与 KX 架构文档第 1 节完全一致。
 *
 * <p>顺序（rank）只表示“推进程度”，不表示“安全性等价”。任何等级评估都必须
 * 结合证据，{@link #rank()} 为 -1 的两种状态（UNSUPPORTED/BLOCKED）永远
 * 不能作为“已达成”的状态使用。</p>
 */
public enum KxStatus {

    PLANNED(0, "计划中"),
    DESIGNED(1, "设计完成"),
    INTERFACE_ONLY(2, "仅接口"),
    IMPLEMENTED(3, "已实现"),
    UNIT_TESTED(4, "单元测试通过"),
    INTEGRATION_TESTED(5, "集成测试通过"),
    FORMALLY_VERIFIED(6, "形式化验证通过"),
    HARDWARE_TESTED(7, "硬件测试通过"),
    INDEPENDENTLY_AUDITED(8, "独立审计通过"),
    VERIFIED(9, "整体验证通过"),
    /** 环境不具备条件（例如无硬件实验台、无第三方审计方）。 */
    UNSUPPORTED(-1, "环境不支持"),
    /** 被外部条件阻塞（例如缺 Lean 4 工具链），解阻后需重新评估。 */
    BLOCKED(-2, "被阻塞");

    private final int rank;
    private final String label;

    KxStatus(int rank, String label) {
        this.rank = rank;
        this.label = label;
    }

    public int rank() {
        return rank;
    }

    public String label() {
        return label;
    }

    /** 是否为“正向推进”状态（UNSUPPORTED/BLOCKED 返回 false）。 */
    public boolean isPositive() {
        return rank >= 0;
    }

    /** 是否为“已实现或更高”的状态（不含 UNSUPPORTED/BLOCKED）。 */
    public boolean isImplementedAtLeast() {
        return rank >= IMPLEMENTED.rank;
    }

    /**
     * 当前状态是否至少达到 required。
     * UNSUPPORTED/BLOCKED 永远不满足任何正向要求。
     */
    public boolean atLeast(KxStatus required) {
        if (required == null || !required.isPositive()) {
            return false;
        }
        return isPositive() && rank >= required.rank;
    }

    /** 解析配置/报告中的状态名，大小写不敏感；非法值返回 null。 */
    public static KxStatus parse(String text) {
        if (text == null) {
            return null;
        }
        String t = text.trim();
        for (KxStatus s : values()) {
            if (s.name().equalsIgnoreCase(t)) {
                return s;
            }
        }
        return null;
    }
}
