package com.kbox.kx.dkg;

import com.kbox.kx.crypto.KxCryptoException;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 分布式密钥：Shamir 秘密共享 + Feldman VSS + 份额刷新 + 参与者退出 + 审计日志。
 *
 * <p>真实性边界（必须如实说明）：</p>
 * <ul>
 *   <li>素数域使用 <b>RFC 3526 第 14 组 2048 位 MODP 安全素数</b>（标准化的
 *       DH 群，不是自造参数）；{@code q = (p-1)/2} 为素数，{@code g=2} 的阶为
 *       {@code q}，因此份额与多项式系数都在 {@code Z_q} 上运算，Feldman 承诺
 *       与份额校验在数学上自洽。</li>
 *   <li>承诺只能检测<b>份额不一致/被篡改</b>；T8 在形式化注册表中仍为
 *       PLANNED，因为尚无可验证的攻击者模型与多方协议证明。</li>
 *   <li>份额刷新在单进程内用一条零常数随机多项式模拟“所有参与方各自刷新后求和”
 *       的等价结果，不实现真实的多方交互协议。</li>
 *   <li>{@code destroy()} 只能把本实例持有的引用置零；BigInteger 不可变，
 *       也无法证明磁盘/备份等物理介质副本消失——返回文本会明确写出这一点。</li>
 * </ul>
 */
public final class KxDistributedKey {

    /** 密钥生命周期模式。 */
    public enum Mode {
        CONTINUOUS,
        TERMINATION;

        public static Mode parse(String text) {
            if (text == null) {
                throw new IllegalArgumentException("分布式密钥模式不能为空");
            }
            String t = text.trim().toLowerCase();
            if ("continuous".equals(t)) {
                return CONTINUOUS;
            }
            if ("termination".equals(t)) {
                return TERMINATION;
            }
            throw new IllegalArgumentException("未知分布式密钥模式: " + text);
        }
    }

    /** 份额（x 为参与者编号，从 1 开始）。 */
    public static final class Share {
        private final int index;
        private final BigInteger value;

        public Share(int index, BigInteger value) {
            if (index <= 0) {
                throw new IllegalArgumentException("份额编号必须 >= 1");
            }
            if (value == null) {
                throw new IllegalArgumentException("份额值不能为空");
            }
            this.index = index;
            this.value = value;
        }

        public int getIndex() {
            return index;
        }

        public BigInteger getValue() {
            return value;
        }

        /** 返回被篡改后的副本（仅用于测试/审计演示）。 */
        public Share tampered(int delta) {
            return new Share(index, value.add(BigInteger.valueOf(delta)).mod(GROUP_Q));
        }

        @Override
        public String toString() {
            return "Share(" + index + ", " + value.bitLength() + " bits)";
        }
    }

    /** 不可变审计记录。 */
    public static final class AuditEntry {
        private final String operation;
        private final List<Integer> participants;
        private final long timestamp;
        private final boolean success;
        private final String result;

        AuditEntry(String operation, List<Integer> participants, long timestamp,
                   boolean success, String result) {
            this.operation = operation;
            this.participants = Collections.unmodifiableList(
                    new ArrayList<Integer>(participants));
            this.timestamp = timestamp;
            this.success = success;
            this.result = result;
        }

        public String getOperation() {
            return operation;
        }

        public List<Integer> getParticipants() {
            return participants;
        }

        public long getTimestamp() {
            return timestamp;
        }

        public boolean isSuccess() {
            return success;
        }

        public String getResult() {
            return result;
        }

        @Override
        public String toString() {
            return operation + " participants=" + participants + " time=" + timestamp
                    + " result=" + (success ? "OK" : "FAIL") + " (" + result + ")";
        }
    }

    private static final BigInteger MODP_P = new BigInteger(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
                    + "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
                    + "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
                    + "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
                    + "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
                    + "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
                    + "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
                    + "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
                    + "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
                    + "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
                    + "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16);

    /** 子群阶 {@code q = (p-1)/2}（素数）；多项式与份额都在 Z_q 上运算。 */
    private static final BigInteger GROUP_Q = MODP_P.subtract(BigInteger.ONE)
            .shiftRight(1);

    private static final BigInteger GENERATOR = BigInteger.valueOf(2);

    private final BigInteger p;
    private final int sharesCount;
    private final int threshold;
    private final Mode mode;
    private final SecureRandom random = new SecureRandom();

    private final List<Share> heldShares = new ArrayList<Share>();
    private BigInteger[] commitments = new BigInteger[0];
    private final Set<Integer> revoked = new LinkedHashSet<Integer>();
    private final List<AuditEntry> audit = new ArrayList<AuditEntry>();

    public KxDistributedKey(int sharesCount, int threshold, Mode mode) {
        if (sharesCount < 1) {
            throw new IllegalArgumentException("参与方数量必须 >= 1");
        }
        if (threshold < 1 || threshold > sharesCount) {
            throw new IllegalArgumentException("阈值必须在 1.." + sharesCount + " 之间");
        }
        if (mode == null) {
            throw new IllegalArgumentException("模式不能为空");
        }
        this.sharesCount = sharesCount;
        this.threshold = threshold;
        this.mode = mode;
        this.p = MODP_P;
        audit.add(new AuditEntry("INIT", Collections.<Integer>emptyList(),
                System.currentTimeMillis(), true,
                "p=RFC3526-2048 MODP, q=(p-1)/2, n=" + sharesCount + ", t="
                        + threshold + ", mode=" + mode));
    }

    public BigInteger modulus() {
        return p;
    }

    public int getSharesCount() {
        return sharesCount;
    }

    public int getThreshold() {
        return threshold;
    }

    public Mode getMode() {
        return mode;
    }

    // ------------------------------------------------------------------
    // 分裂 / 重构
    // ------------------------------------------------------------------

    public synchronized List<Share> split(BigInteger secret) {
        if (secret == null || secret.signum() < 0 || secret.compareTo(GROUP_Q) >= 0) {
            throw new IllegalArgumentException("秘密必须落在 [0, q) 内");
        }
        BigInteger[] coefficients = new BigInteger[threshold];
        coefficients[0] = secret;
        for (int k = 1; k < threshold; k++) {
            coefficients[k] = randomBelow(GROUP_Q);
        }
        List<Share> shares = new ArrayList<Share>(sharesCount);
        for (int i = 1; i <= sharesCount; i++) {
            shares.add(new Share(i, evaluate(coefficients, i)));
        }
        commitments = new BigInteger[threshold];
        for (int k = 0; k < threshold; k++) {
            commitments[k] = GENERATOR.modPow(coefficients[k], p);
        }
        heldShares.clear();
        heldShares.addAll(shares);
        revoked.clear();
        audit.add(new AuditEntry("SPLIT", indices(shares), System.currentTimeMillis(),
                true, "threshold=" + threshold + ", commitments=" + threshold));
        return shares;
    }

    public List<Share> split(byte[] secretBytes) {
        if (secretBytes == null || secretBytes.length == 0) {
            throw new IllegalArgumentException("秘密字节不能为空");
        }
        BigInteger secret = new BigInteger(1, secretBytes);
        return split(secret.mod(GROUP_Q));
    }

    /**
     * 用至少 t 个份额重构秘密。含被撤销参与者的份额、被篡改的份额、
     * 或少于 t 个不同份额都会被拒绝。
     */
    public synchronized BigInteger reconstruct(List<Share> shares) {
        if (shares == null || shares.isEmpty()) {
            throw new IllegalArgumentException("份额列表不能为空");
        }
        List<Share> distinct = new ArrayList<Share>();
        Set<Integer> seen = new LinkedHashSet<Integer>();
        for (Share s : shares) {
            if (s == null) {
                continue;
            }
            if (s.getIndex() < 1 || s.getIndex() > sharesCount) {
                audit.add(new AuditEntry("RECONSTRUCT", Collections.singletonList(
                        s.getIndex()), System.currentTimeMillis(), false,
                        "份额编号越界"));
                throw new KxCryptoException("SHARE_INVALID", "份额编号越界");
            }
            if (revoked.contains(s.getIndex())) {
                audit.add(new AuditEntry("RECONSTRUCT", Collections.singletonList(
                        s.getIndex()), System.currentTimeMillis(), false,
                        "份额已被撤销"));
                throw new KxCryptoException("REVOKED_SHARE",
                        "参与者 " + s.getIndex() + " 已退出，份额被拒");
            }
            if (seen.add(s.getIndex())) {
                distinct.add(s);
            }
        }
        if (distinct.size() < threshold) {
            audit.add(new AuditEntry("RECONSTRUCT", indices(distinct),
                    System.currentTimeMillis(), false,
                    "份额不足: " + distinct.size() + "/" + threshold));
            throw new KxCryptoException("INSUFFICIENT_SHARES",
                    "份额不足: " + distinct.size() + "/" + threshold);
        }
        if (commitments.length > 0) {
            for (Share s : distinct) {
                if (!verifyShare(s)) {
                    audit.add(new AuditEntry("RECONSTRUCT", indices(distinct),
                            System.currentTimeMillis(), false,
                            "VSS 校验失败: 份额 " + s.getIndex() + " 被篡改"));
                    throw new KxCryptoException("SHARE_INVALID",
                            "份额 " + s.getIndex() + " 未通过 Feldman VSS 校验");
                }
            }
        }
        BigInteger secret = lagrangeAtZero(distinct);
        audit.add(new AuditEntry("RECONSTRUCT", indices(distinct),
                System.currentTimeMillis(), true, "ok"));
        return secret;
    }

    // ------------------------------------------------------------------
    // Feldman VSS
    // ------------------------------------------------------------------

    public synchronized boolean verifyShare(Share share) {
        if (share == null || commitments.length == 0) {
            return false;
        }
        if (share.getValue().signum() < 0
                || share.getValue().compareTo(GROUP_Q) >= 0) {
            return false;
        }
        int i = share.getIndex();
        BigInteger left = GENERATOR.modPow(share.getValue(), p);
        BigInteger right = BigInteger.ONE;
        BigInteger power = BigInteger.ONE;
        BigInteger x = BigInteger.valueOf(i);
        for (int k = 0; k < commitments.length; k++) {
            right = right.multiply(commitments[k].modPow(power, p)).mod(p);
            // 指数在子群阶 q 上运算，保证与份额的 Z_q 求值一致
            power = power.multiply(x).mod(GROUP_Q);
        }
        return left.equals(right);
    }

    public synchronized boolean verifyAll(List<Share> shares) {
        if (shares == null) {
            return false;
        }
        for (Share s : shares) {
            if (!verifyShare(s)) {
                return false;
            }
        }
        return true;
    }

    public synchronized BigInteger[] getCommitments() {
        return copyCommitments();
    }

    // ------------------------------------------------------------------
    // 刷新 / 退出
    // ------------------------------------------------------------------

    /**
     * 份额刷新：秘密不变、阈值不变，所有份额更新；旧份额不再通过新承诺校验。
     * 单进程模拟“每方各自提交零常数多项式”的求和结果。
     */
    public synchronized List<Share> refresh(List<Share> shares) {
        if (shares == null || shares.size() < threshold) {
            throw new IllegalArgumentException("刷新需要全部参与方的份额");
        }
        if (commitments.length == 0) {
            throw new IllegalStateException("尚未 split，无法刷新");
        }
        BigInteger[] delta = new BigInteger[threshold];
        delta[0] = BigInteger.ZERO;
        for (int k = 1; k < threshold; k++) {
            delta[k] = randomBelow(GROUP_Q);
        }
        List<Share> refreshed = new ArrayList<Share>(shares.size());
        for (Share s : shares) {
            BigInteger v = s.getValue().add(evaluate(delta, s.getIndex()))
                    .mod(GROUP_Q);
            refreshed.add(new Share(s.getIndex(), v));
        }
        for (int k = 1; k < threshold; k++) {
            commitments[k] = commitments[k]
                    .multiply(GENERATOR.modPow(delta[k], p)).mod(p);
        }
        heldShares.clear();
        heldShares.addAll(refreshed);
        audit.add(new AuditEntry("REFRESH", indices(shares),
                System.currentTimeMillis(), true,
                "threshold 不变, 份额已更新"));
        return refreshed;
    }

    /** 参与者退出：该编号的旧份额永久失效。 */
    public synchronized void revoke(int index) {
        if (index < 1 || index > sharesCount) {
            throw new IllegalArgumentException("参与方编号越界: " + index);
        }
        revoked.add(index);
        audit.add(new AuditEntry("REVOKE", Collections.singletonList(index),
                System.currentTimeMillis(), true, "该份额永久失效"));
    }

    public synchronized boolean isRevoked(int index) {
        return revoked.contains(index);
    }

    public synchronized Set<Integer> revokedParticipants() {
        return new LinkedHashSet<Integer>(revoked);
    }

    // ------------------------------------------------------------------
    // 审计 / 销毁
    // ------------------------------------------------------------------

    public synchronized List<AuditEntry> auditLog() {
        return Collections.unmodifiableList(new ArrayList<AuditEntry>(audit));
    }

    /**
     * termination 模式下的销毁。返回文本会明确声明：本方法只能清除本实例
     * 持有的引用，<b>无法证明物理介质（磁盘、备份、交换文件、其它进程内存）
     * 上的副本已经消失</b>。
     */
    public synchronized String destroy() {
        long now = System.currentTimeMillis();
        if (mode != Mode.TERMINATION) {
            audit.add(new AuditEntry("DESTROY", indices(heldShares), now, false,
                    "continuous 模式不提供销毁语义"));
            return "continuous 模式不提供销毁语义：密钥在生命周期内持续可用，"
                    + "请改用 termination 模式后重建。";
        }
        int count = heldShares.size();
        // BigInteger 不可变，无法就地清零；这里直接断开列表持有的引用。
        heldShares.clear();
        for (int i = 0; i < commitments.length; i++) {
            commitments[i] = BigInteger.ZERO;
        }
        commitments = new BigInteger[0];
        audit.add(new AuditEntry("DESTROY", Collections.singletonList(count), now, true,
                "本地引用已清除"));
        return "termination 模式：已清除本实例持有的 " + count + " 个份额引用与承诺。"
                + "限制：BigInteger 不可变，GC 前无法保证内存清零；"
                + "无法证明物理介质（磁盘、备份、交换文件、其它进程内存）上的副本消失。"
                + "该结论不是“密钥已不可恢复”的证明。";
    }

    /** 返回销毁说明（不执行销毁）。 */
    public String destroyLimitations() {
        return "destroy() 只能清除进程内引用；BigInteger 不可变，"
                + "无法证明物理介质副本消失，也不能证明已从内存中彻底抹除。";
    }

    /** 导出份额为文本（审计/迁移用，不加密，调用方需自行保护）。 */
    public synchronized String exportShares(List<Share> shares) {
        StringBuilder sb = new StringBuilder();
        sb.append("p=").append(p.toString(16)).append('\n');
        for (Share s : shares) {
            sb.append(s.getIndex()).append(':').append(s.getValue().toString(16))
                    .append('\n');
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------
    // 数学工具
    // ------------------------------------------------------------------

    private BigInteger evaluate(BigInteger[] coefficients, int x) {
        BigInteger xi = BigInteger.valueOf(x);
        BigInteger acc = BigInteger.ZERO;
        for (int k = coefficients.length - 1; k >= 0; k--) {
            acc = acc.multiply(xi).add(coefficients[k]).mod(GROUP_Q);
        }
        return acc;
    }

    private BigInteger lagrangeAtZero(List<Share> shares) {
        BigInteger secret = BigInteger.ZERO;
        for (int i = 0; i < shares.size(); i++) {
            BigInteger xi = BigInteger.valueOf(shares.get(i).getIndex());
            BigInteger num = BigInteger.ONE;
            BigInteger den = BigInteger.ONE;
            for (int j = 0; j < shares.size(); j++) {
                if (i == j) {
                    continue;
                }
                BigInteger xj = BigInteger.valueOf(shares.get(j).getIndex());
                num = num.multiply(xj.negate()).mod(GROUP_Q);
                den = den.multiply(xi.subtract(xj)).mod(GROUP_Q);
            }
            BigInteger li = num.multiply(den.modInverse(GROUP_Q)).mod(GROUP_Q);
            secret = secret.add(shares.get(i).getValue().multiply(li)).mod(GROUP_Q);
        }
        return secret;
    }

    private BigInteger randomBelow(BigInteger bound) {
        BigInteger r;
        do {
            r = new BigInteger(bound.bitLength(), random);
        } while (r.compareTo(bound) >= 0 || r.signum() == 0);
        return r;
    }

    private BigInteger[] copyCommitments() {
        BigInteger[] out = new BigInteger[commitments.length];
        System.arraycopy(commitments, 0, out, 0, commitments.length);
        return out;
    }

    private static List<Integer> indices(List<Share> shares) {
        List<Integer> out = new ArrayList<Integer>(shares.size());
        for (Share s : shares) {
            if (s != null) {
                out.add(s.getIndex());
            }
        }
        return out;
    }

    /** 份额索引映射（便于上层按参与者管理）。 */
    public static Map<Integer, Share> indexMap(List<Share> shares) {
        Map<Integer, Share> m = new LinkedHashMap<Integer, Share>();
        for (Share s : shares) {
            m.put(s.getIndex(), s);
        }
        return m;
    }
}
