# NextGen1219 — 技术债（TECHNICAL_DEBT）

按“影响 × 修复成本”排序。每条给出证据与建议，不把计划写成已完成。

| 编号 | 债务 | 证据 | 影响 | 建议 |
|---|---|---|---|---|
| TD-1 | `VmpPassPipeline.flatten/substitute` 是错误实现，已禁用但代码仍在 | 类注释自述 `flatten` 假设空栈、`substitute` 算错 | 维护者误开即破坏语义 | 删除死代码或改成“仅用于研究”的独立包并加 `@Deprecated` + 禁用开关 |
| TD-2 | VMP 单一共享解释器，无 ISA 版本化 | `VmpInterpreter.OP_HANDLER` 单表 | 无法做异构 VM、无法演进 ISA | 引入 `VmpIsaVersion` + 每方法版本号；新增 ISA 时旧方法仍可执行 |
| TD-3 | VMP 指令矩阵不全（invokedynamic/WIDE/3+ 维） | `VmpTranslator` 拒绝 | 覆盖不足、静默回退 | 已有 lowering 框架；后续补 `WIDE`（大局部变量）与 indy 研究 |
| TD-4 | `ProtectionPipeline` 1,400+ 行单类，阶段间靠可变 `cfg` | 源码 | 难测试、易回归 | 抽出 `PipelineStage` 接口与阶段注册表；`cfg` 改为只读快照 |
| TD-5 | `Packager` 4,300+ 行 | 源码 | 同上 | 拆分 manifest / entrypoint / guard / native / integrity |
| TD-6 | 配置项多但未逐项接线 | `ProtectionConfig` 中 `multiRep/polyGold/signalPoison/...` | 用户以为开启即生效 | 增加“配置项 → 实际使用点”审计表；未接线项标 `INTERFACE_ONLY` 或删除 |
| TD-7 | 测试以单元为主，缺端到端差分 | 6 个测试文件 | 保护产物可能启动失败 | 把 `tools/allmax` 脚本纳入 CI，输出 JSON 报告 |
| TD-8 | JNIC 无跨平台矩阵 | `NativeCompiler` 仅本机 OS | 无法承诺 ARM64/Android | 引入交叉编译器探测 + 每平台 runner |
| TD-9 | 字符串 AES-CTR 无认证 | `AesStringEncryptor` 注释 | 篡改不可检测 | 对高敏感字符串改用 AEAD（ChaCha20-Poly1305 已存在） |
| TD-10 | `DesktopGui` 与 `ProtectorGui` 双 UI | 两文件 73KB/34KB | 维护成本 | 明确其一为唯一入口，另一个标 `UNSUPPORTED` |
| TD-11 | 构建依赖失效的 `C:\Users\cbh12\.m2` 联接 | 构建日志 | 新环境无法构建 | 在 BUILD.md 写明 `-s` 用法或修复联接 |
| TD-12 | 覆盖报告只统计 VMP | `VmpCoverageReport` | 无法回答“整体保护覆盖” | 新增 `ProtectionReport` 聚合所有 pass |
| TD-13 | `VmpCoverageReport.addFailed` 把失败写进 unsupported 列表 | 源码 | 报告口径混淆 | 拆分 `failedKeys` |
| TD-14 | 反调试/完整性检测无自动化回归 | 无对应测试 | 平台升级后静默失效 | 用可注入的时钟/进程探针做单测 |