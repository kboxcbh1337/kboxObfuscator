# NextGen1219 — 技术选型（TECHNOLOGY_SELECTION）

每条选型给出：用途、为什么选它、代价、兼容性限制、当前状态。

## 1. 字节码读取/写入：ASM 9.10.1（保留）
- 用途：解析、变换、写回 class。
- 理由：现有全链路已使用；`asm-tree` 便于重写；`asm-util` 的 `CheckClassAdapter` 可用于验证。
- 代价：需手动维护 StackMapTable（`COMPUTE_FRAMES` 有类加载风险）。
- 限制：需 `ClassFileCompat` 处理 Java 27 之前版本。
- 状态：VERIFIED（构建/测试）。

## 2. 全程序分析：自建轻量图 + 可选 ISR-X 模型
- 用途：调用图、类关系、反射 keep。
- 理由：`DependencyAnalyzer`/`ClassGraph` 已存在；ISR-X 有 CFG/SDG 但未接入，直接依赖会引入不稳定 API。
- 方案：先扩展 `ClassGraph`，把 ISR-X 作为“研究后端”通过适配器接入。
- 状态：IMPLEMENTED（现有图）；ISR-X 为 UNIT_TESTED 但未接入。

## 3. 控制流变换：CFG 级重写 + 验证双保险
- 理由：现有 `Flattener` 已有基本块切分；`SmtVerifier` 可对有界整数语义做证明。
- 代价：异常边/同步块处理复杂。
- 方案：只在 `CheckClassAdapter` 通过且 `SmtVerifier` 不返回 DISPROVED 时提交。
- 状态：部分 IMPLEMENTED；需 Phase 2 重构。

## 4. 字符串保护：AES-CTR（默认）+ ChaCha20-Poly1305（高敏感）
- 理由：AES-CTR 兼容现有 KBNL 密钥域；AEAD 已有实现可复用。
- 代价：AEAD 每字符串 16 字节 tag；解密需 nonce。
- 限制：客户端密钥不可保密。
- 状态：AES-CTR UNIT_TESTED；AEAD UNIT_TESTED（容器层），字符串层未接入。

## 5. VMP：ISA 版本化 + 独立引擎
- 理由：审计确认现有为共享解释器；异构必须体现在执行架构。
- 方案：
  - `VmpIsaVersion` 记录每方法 ISA；
  - `VmpEngineV1`（现有语义）与 `VmpEngineV2`（新编码/新栈模型）为不同类；
  - 翻译器按版本选择编码器。
- 代价：两套解释器维护成本；需差分测试。
- 状态：PLANNED；本轮先补指令矩阵（lowering）。

## 6. JNIC：保留 C 解释器 + 平台矩阵
- 理由：现有 `kbox_jnic_interp_v3.c` 覆盖 switch/多维数组/WIDE；改动风险高。
- 方案：不改解释器语义，只扩展构建矩阵与选择器报告。
- 限制：indy 仍拒绝。
- 状态：IMPLEMENTED（单平台）。

## 7. 密码学：JDK JCA + 自实现 ChaCha20
- 理由：JDK 8 无 ChaCha20-Poly1305；自实现 `ChaCha20`/`ChaCha20Poly1305` 已通过 RFC 向量测试（`KbnlAeadRegressionTest`）。
- 限制：自实现需持续审计；优先 JCA 的 AES-GCM/Ed25519。
- 状态：UNIT_TESTED。

## 8. 完整性：SHA-256 + Ed25519 签名
- 理由：JDK 8 支持 SHA-256；Ed25519 需 JDK 15+，旧运行时降级。
- 方案：签名覆盖完整性哈希；更新包单独密钥域。
- 状态：IMPLEMENTED。

## 9. 测试：JUnit 4 + 自建差分夹具
- 理由：现有测试用 JUnit 4；`tools/allmax` 已是脚本级差分。
- 方案：把关键差分固化为 JUnit（本轮 `VmpSwitchLoweringTest` 即此模式）。
- 状态：VERIFIED（31 项）。

## 10. 不选用的方案
- 直接引入 Soot/WALA 运行时依赖：体积大、JDK 兼容复杂；仅作为评估实验室的外部工具。
- 复制商业 VM 的私有 ISA：法律与维护风险。
- 以“反调试 API 数量”作为强度指标：不可验证。