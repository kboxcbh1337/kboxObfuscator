# NextGen1219 — 升级路线（UPGRADE_PLAN）

原则：保留现有模块与公开入口（CLI 参数、Maven goal、GUI 习惯、配置键），按依赖与风险分批实施；每批必须有代码、测试、文档、状态更新。不以“版本名”宣称完成度。

## Phase 0 — 审计与研究（本轮完成）
- 交付：`SOURCE_AUDIT.md`、`CURRENT_CAPABILITIES.md`、`TECHNICAL_DEBT.md`、`COMPATIBILITY_MATRIX.md`、`COMPETITOR_RESEARCH.md`、`TECHNOLOGY_SELECTION.md`、`RESEARCH_REFERENCES.md`。
- 证据：实际 `clean install` + `test`（31/31）。

## Phase 1 — Protection Orchestrator（进行中）
目标：把 `ProtectionPipeline` 的阶段顺序显式化，但不改对外行为。

本轮已完成“统一阶段报告”：`StageRecorder` 通过 `KBoxLog.StageObserver` 自动记录每个阶段的状态与耗时，失败时标记最后一个阶段，并把 native crypto 从 JNIC 计时中拆出。剩余工作是把阶段顺序抽成显式 `PipelineStage` 列表。

- 新增 `com.kbox.core.pipeline.PipelineStage`（`name/stageIndex/run(ctx)`）。
- 新增 `ProtectionContext`：输入/输出、`ProtectionConfig` 只读快照、`ClassGraph`、`ProtectionReport`、`WorkDir`。
- `ProtectionPipeline` 改为“构造阶段列表 + 循环执行”，保留原阶段顺序与日志文本。
- 新增 `ProtectionReport`：每阶段状态（SKIPPED/RAN/FAILED/ROLLED_BACK）、耗时、覆盖计数，输出 `protection-report.json` + `.txt`。
- 测试：阶段顺序快照测试、失败注入回滚测试。
- 风险：高（触及主流程）；必须逐阶段迁移，保留旧路径。

## Phase 2 — 全程序分析与语义变换
- 建立 CFG/支配树/方法调用图（可复用 `isr-x` 的只读模型，但不直接依赖其未稳定 API）。
- 控制流变换改为“CFG 级基本块重排 + 栈帧重算 + CheckClassAdapter 校验”。
- 每条变换加 `SmtVerifier`/差分双保险。
- 测试：异常边、同步块、try/finally、循环、switch。

## Phase 3 — Advanced String Protection
- 高敏感字符串改 AEAD（复用 `ChaCha20Poly1305`）。
- 明文生命周期：解码后 `char[]` 清零、缓存策略可配置。
- 分级：低敏感（CTR）/高敏感（AEAD + 分散）。
- 兼容：`Class.forName`/注解/序列化保留规则不变。

## Phase 4 — 异构 VMP 2.0（核心研发）
- 先做“架构差异可验证”的最小闭环：
  1. `VmpIsaVersion`（v1 = 现有 ISA；v2 = 新 ISA，不同指令编码与栈模型）。
  2. 每方法记录 ISA 版本；解释器按版本分派到独立 `VmpEngineV1/VmpEngineV2` 类（不同字节码，不是配置参数）。
  3. `VmpArchitectureReport`：版本分布、指令数、handler 差异摘要。
- 再扩：独立栈机 vs 寄存器机；不同常量池编码；不同异常表表示。
- 测试：同一 fixture 分别用 v1/v2 虚拟化，行为逐项一致；反编译/静态分析差异报告。
- 边界：`invokedynamic`/`WIDE`/3+ 维仍回退，报告明确。

## Phase 5 — JNIC Engine 2.0
- 平台矩阵：Windows x86-64（已验证）、Linux x86-64、macOS ARM64/x86-64；ARM64 需交叉工具链。
- 方法选择：可翻译性分析输出“拒绝原因码”。
- 运行时：异常语义、对象生命周期、线程兼容测试。
- 报告：可转换/成功/失败/不支持原因/开销/库体积。

## Phase 6 — Crypto Engine
- 统一 `CryptoEngine` 门面：HKDF/AES-GCM/ChaCha20-Poly1305/Ed25519。
- 用途隔离：构建种子、数据密钥、签名公钥、更新密钥分域。
- nonce 管理：AEAD 每次随机或计数器持久化，禁止复用。
- 密钥轮换：`keyVersion` 字段 + 兼容旧版本解密。

## Phase 7 — Runtime Integrity
- 产物签名（Ed25519）+ 关键文件/资源/配置哈希。
- 更新包签名验证、版本回滚保护。
- 失败策略：`fail-open`/`fail-closed` 显式配置，默认不影响合法用户。

## Phase 8 — kboXShield
- ARM64 明确边界（先拒绝并报告，不假装支持）。
- 延迟导入/chained unwind 实测。
- 独立解析器 + 真实运行测试。

## Phase 9 — Protection Evaluation Lab
- 固定样本集（`tools/allmax/fixtures` 扩展）。
- 指标：结构恢复率、方法语义恢复率、字符串暴露、分析时间。
- 工具：CFR/FernFlower/ASM/Soot/WALA（合法、隔离、自有样本）。
- 输出可复现评分 JSON。

## Phase 10 — GUI/CLI/Maven 集成
- 新配置项全部有默认值与文档。
- GUI 显示：阶段、覆盖率、VMP/JNIC 覆盖、兼容性、性能、验证结果。
- 不提供“假开关”：未实现项置灰并标状态。

## Phase 11 — 完整测试与发布
- 多层测试：单元/集成/差分/属性/JVM 验证/运行时/回归/性能/评估/可复现构建。
- 发布包、变更日志、`MASTER_REPORT.md` 等六份总报告。

## 本轮已实施（Phase 0 + 部分 Phase 4 基础）
- `VmpLowering`：switch 与 1–2 维 MULTIANEWARRAY 降低到现有 ISA。
- `VmpSwitchLoweringTest`：7 个端到端差分测试（真实类加载 + 反射调用）。
- 全部 31 项测试通过。
