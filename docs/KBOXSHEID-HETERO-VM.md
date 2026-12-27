# kboXShield 多架构虚拟机（Hetero VM A–G）

> 引入版本：NextGen20261220（2026-12-26）｜模块：`com.kbox.core.shield`
> 相关类：`HeteroVm`、`HeteroVmTest`、`ReverseDifficulty`、`SroxEngine`、`ShieldPacker`、`MetaInner`、`VmMeta`

> **NextGen20261227 版本关系说明：** Java/JVM 路径的 VM-A～VM-G 已升级为七套完全独立、各自拥有完整 handler 机器码的引擎（见 [JAVA-VMP-HETERO.md](JAVA-VMP-HETERO.md)）。本文描述的 kboXShield 独立 PE 路径保持下述原生机器码边界：A/栈与 B/寄存器为已验证后端，C–G 为构建期前端/Meta 表示，不把两条路径的实现边界混写。UI 已为 kboXShield 提供独立产品页、多架构选择、适配策略、伪装/耦合/动态重构、完整性、难度评估与报告展示。

## 1. 目标与边界

本扩展解决原有 kboXShield 仅以 A/栈 与 B/寄存器 两种固定族生成镜像、且所有 VM 共用同一份外层 Meta 解释器镜像的问题。现在每个被虚拟化函数可以获得不同的架构前端、伪装角色、调度方式、操作数/常量表示与独立 Meta 解释器。

**必须如实说明的物理边界：**

- PE 运行期已固化的机器后端仍为 **Family A（栈式）** 与 **Family B（寄存器式）**，外层由 **Meta VM** 执行。
- VM-C..VM-G 是本版本新增的**构建期架构前端/表示层**，分别通过依赖调度、编码块号状态机、令牌前导、混合变换与独立 Meta 层落地到上述已验证后端；它们不是七套完全独立的原生 handler 机器码。
- 本版本实现的是**构建期动态架构重构**（跨构建改变架构集合、调度、映射、层级与逐镜像 Meta）。运行期在两个不同机器模型之间迁移状态并重建执行上下文仍未实现，不在本版本的能力声明中。
- “无限种 Java/C 代码”不是可验证的能力承诺。kboXShield 对 x64 C/C++/Rust 等编译出的 PE 代码仍受 `LiftX64` 指令子集限制；不可提升函数会被保留为原实现，并在覆盖率/适配报告中计数。`strict` 模式可在覆盖不完整时拒绝打包。

## 2. 七种架构

| 架构 | 执行模型 | 本版本落地方式 | 典型伪装角色 |
|---|---|---|---|
| VM-A | Stack-based | `IrCompile.irCompile` → A/栈后端 | business-logic / runtime-helper |
| VM-B | Register-based | `IrCompile.irCompileB` → B/寄存器后端 | state-manager / scheduler |
| VM-C | Dataflow-based | `SroxTransforms.dataflowSchedule` 基本块内 RAW/WAR/WAW DAG 拓扑重排 → A/B 后端 | data-processor |
| VM-D | Control-flow-based | `IrFlatten.flattenEncoded` 随机编码块号 + switch 派发器 → A/B 后端 | scheduler / state-manager |
| VM-E | Token-based | 常量拆分 + `SroxTransforms.tokenPreamble` 随机令牌链 → A/B 后端 | token-codec / runtime-helper |
| VM-F | Hybrid | 数据流重排 + 令牌链 + 编码 CFG 派发器 → A/B 后端 | hybrid-component |
| VM-G | Meta-interpreter | 寄存器内层镜像 + 该镜像专属 Meta 程序（独立 seed/opcode 映射） | runtime-helper / business-logic |

每个函数由 `HeteroVm.enabledForBuild()` 和 `HeteroVm.pickArch()` 依据构建种子与 IR 特征选择架构；SROX 候选轮次会轮转探索已启用架构。候选只有通过：

1. 有界 IR 差分语义验证；
2. 无内存函数的镜像执行等价门；
3. 后续打包期的 `VmEngine` 自检与 `ShieldVerify` PE 自检；

才会被接受，否则回滚/跳过。

## 3. 动态变化与伪装

### 3.1 以构建为单位的动态变化

`dynamicVm=true`（默认）时，以下结构由 `sroxSeed` 驱动变化：

- `auto`：每个构建从 A–G 中选出 4–7 种架构并打乱；
- 每函数主架构及 SROX 候选架构顺序；
- per-image `VmBuilder` seed → opcode 映射、立即数填充、handler 选择、调度（table/switch）；
- CFG 编码块号映射；
- 数据流拓扑优先级；
- 令牌前导常量；
- 逐镜像 Meta seed、Meta opcode 映射与 handler 偏移表；
- 伪装角色编号。

固定 `--shield-seed` 时，上述结构决策可复现（注意：payload/节密钥仍使用 `URANDOM`，因此不把“同 seed 字节一致”作为承诺）。

### 3.2 伪装等级

- `0`：角色与架构一一对应；
- `1`：角色按种子轮换；
- `2`：角色与真实架构解耦，同一外部标签可对应不同真实前端。

架构 ID、伪装角色、后端、调度与 profile salt 写入 `VmImageHeader.flags` 的未使用高位（bits 8..23）。引擎只读取低 8 位 family，因此该元数据不影响执行，可用于报告与审计。

## 4. 嵌套 VM 与跨层状态耦合

当前 PE 中每个 VM 镜像后面都跟随自己的 Meta 镜像：`[inner image][per-VM Meta image]`。打包期不再为全部函数复用同一份 Meta 镜像，而是为每个镜像派生独立 `metaSeed` 并生成独立 Meta 程序。

跨层耦合：

1. `HeteroVm.couplingToken(buildSeed, funcRva, archId, metaSeed)` 生成 32 位绑定令牌；
2. 令牌写入内层镜像头 `reserved[3]`（offset 60，`VmInnerState.IH_COUPLING`）；
3. `MetaInner.vmBuildInnerMeta(seed, expectedCoupling)` 把期望值编入该 VM 专属 Meta 程序；
4. Meta 解释器启动时读取内层头 offset 60，不等即返回 `M_ERR_BAD_MAGIC`；
5. 运行期 `kbox_vm_run` 之外的任何修改若破坏绑定，VM 自检会失败并进入终止路径。

`--shield-vm-state-coupling` 支持 `0..2`：`0` 关闭；`1` 启用逐镜像绑定；`2` 在报告与种子派生中启用增强层级耦合（同一绑定机制，评估权重更高）。

## 5. 多层动态加密

保持并强化现有层次，不虚构新的未验证密码算法：

1. 原始 PE 各节 ChaCha20 加密；
2. payload ChaCha20 加密；
3. 每个 VM 镜像内 opcode 映射与字节码按绝对偏移 keystream 就地解密/回写；
4. 每个 VM 专属 Meta 程序自身再按 keystream 就地解密/回写。

不同镜像使用由构建种子、函数 RVA、架构 ID、镜像密钥混入的独立 Meta seed，因此跨函数不再呈现统一 Meta 密文流。

## 6. 运行期完整性验证

`runtimeIntegrity=true`（默认）自动把 `KBOX_DEF_INTEGRITY (0x2000)` 并入写入 KboxConfig 的 `defFlags`，无需启用高风险的 `0x3FFFF` 全防御包。它校验 stub blob 的代码/数据区 `[entryOff, iatOff)` 的运行期 CRC；另外，stub 启动时逐个执行 `KboxVmRec` 自检镜像，任一返回码或结果不符即跳过 OEP。payload 解密校验、VM/Meta 镜像头与耦合令牌校验以及 VM 自检共同覆盖后续运行层；不得把该 CRC 宣称成对已解密 payload/全部 VM 镜像的独立整包哈希。

可分别控制：

- `--shield-runtime-integrity` / `--shield-no-runtime-integrity`；
- 显式 `--shield-def-flags` 仍可与自动位叠加。

## 7. 自动逆向恢复难度评估

`reverseAssessment=true` 时，`ReverseDifficulty` 依据可观测构建事实输出 0–100 启发式分数与等级，写入日志、CLI JSON（`reverseDifficulty` / `reverseGrade` / `reverseAssessment`）与 SROX 报告：

- 已使用架构数；
- 逐镜像 Meta 层数量；
- 状态耦合、伪装、动态重构等级；
- SROX 语义变换等级；
- 加密层；
- 运行期完整性与 VM 自检；
- 实际虚拟化覆盖率（并扣除跳过比例）。

**该分数不是不可破解证明，也不能替代盲测。** 权重在 `ReverseDifficulty.java` 中公开固定，便于第三方复验与重新标定。

## 8. 适配性与 CLI / UI

### 8.1 适配策略

- `auto`（默认）：按 IR 特征（内存、分支、常量数、长度、原生片段）为函数匹配架构亲和度；
- `best-effort`：沿用自动匹配，无法提升或构建失败的函数保留原实现并记入报告；
- `strict`：当 `.pdata` 函数覆盖不完整时直接拒绝打包，避免“部分覆盖却当作全覆盖”。

适配统计写入 CLI JSON、日志和 UI 难度评估面板：`translated / functionsSeen`、跳过总数、`lift` 跳过数、`image` 跳过数。

### 8.2 CLI

```powershell
java -jar kbox-obfuscator-nextgen.jar --shield-dll in.dll --shield-out out.dll `
  --shield-vm-arch all `
  --shield-vm-camouflage 2 `
  --shield-vm-state-coupling 2 `
  --shield-vm-compat auto `
  --shield-srox-level 3 --shield-srox-rounds 6 --shield-srox-verify 4 `
  --shield-seed 0x2222 --shield-report out.report.json
```

`--shield-vm-arch` 接受 `auto`、`all`、`a,b,g`、`stack,register,dataflow,controlflow,token,hybrid,meta` 等组合。

### 8.3 HTML UI

`--gui`（或 `--gui-html`）进入 kboXShield 页后新增“多架构虚拟机”卡片：

- 架构模式（auto / all / custom）与 A–G 复选框；
- 动态伪装、跨层状态耦合、适配策略；
- 动态架构重构、运行期完整性、逆向难度评估开关；
- 完成后在页面展示启发式评估报告。

## 9. 当前验证记录（2026-12-26）

已执行：

- `HeteroVmTest`：5 项测试全部通过，覆盖 A–G 编译执行、逐镜像 Meta 耦合拒绝篡改、数据流/令牌/编码 CFG 语义保持、跨构建动态选择、难度评分单调性。
- x64 MinGW O0 C DLL（35 个 `.pdata` 函数，其中 5 个可提升、4 个导出）：
  - `--shield-vm-arch all` 构建后 arch 分布覆盖 C/D/E/F，宿主加载并调用 4 个导出全部返回正确；
  - `--shield-vm-arch a,b,g` 构建后 arch 分布覆盖 A/B/G，宿主加载并调用全部正确；
  - 以上构建均启用 `camouflage=2`、`coupling=2`、`runtimeIntegrity=true`、SROX=3；产物成功通过导出表保留校验与运行期 VM 自检。
- `mvn -pl kbox-core -Dtest=HeteroVmTest test` 通过。
- `--shield-vm-compat strict` 在 5/35 部分覆盖样本上按预期以退出码 4 拒绝打包；无效架构参数以退出码 2 拒绝。

尚未覆盖：x86 下新前端端到端、运行期主动篡改攻击复现、真实恶意分析者盲测、不同编译器/优化级别的大规模适配矩阵。发布说明不得越级声称。
