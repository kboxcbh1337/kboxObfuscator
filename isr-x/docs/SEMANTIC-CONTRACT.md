# ISR-X P4 — Semantic Preservation Contract

> 阶段：P4（Semantic Preservation Contract）
> 状态：**UNIT_TESTED**（75 条断言 PASS / 0 FAIL；P1 124、P2 237、P3 67 回归全部 PASS；全量构建通过。尚未接入混淆管线，因此不宣称 INTEGRATION_TESTED / VERIFIED）
> 依赖方向：`com.kbox.isr.contract` → `com.kbox.isr.sdg` → `com.kbox.isr.analysis` → `com.kbox.isr.frontend`（单向；未修改 P1–P3 任何既有文件）
> 本阶段不创建 P5+ 任何模块，不修改 `build.ps1`，不触碰 `ProtectionPipeline` / `ProtectorCli` / `ProtectionConfig`。

---

## 1. 范围与产出

P4 的职责是把 P1–P3 的可测事实固化为**方法级语义合同**：一个规范化语义摘要、一个密封/验证合同模型、一个完整性校验器，用于回答“某次变换前后，方法可测量的语义是否一致”。

新增 4 个源文件（以包为边界，源码位于 `kbox-core/src/main/java/com/kbox/isr/contract/`）：

| 文件 | 职责 |
|---|---|
| `SemanticDigest.java` | 规范化语义摘要（7 类事实 + SHA-256 指纹） |
| `SemanticContract.java` | 合同密封、逐条款验证、观测豁免 |
| `ContractValidator.java` | 合同完整性与验证结果一致性校验（只判定，不修复） |
| `IsrContractSelfTest.java` | P4 自测（11 组，main + PASS/FAIL，无 JUnit） |

本阶段**不**宣称的能力（明确边界）：

- 不做差分执行、不做对象兼容测试集、不做运行期行为证明（属 P11 验证框架 V1–V5）。
- 不把“摘要一致”解释为“语义一定等价”，只解释为“在可测事实层面未被证伪”。
- 不接入混淆管线，不产生 `META-INF/kbox/isr/**` 产物。

---

## 2. 语义摘要（`SemanticDigest`）

### 2.1 构建入口

```
SemanticDigest.of(IsrMethod)                       // 内部构建 CFG / EffectIr / IdentityIr / SDG
SemanticDigest.of(method, cfg, effects, identity, sdg)  // 复用已有分析产物
```

`of(IsrMethod)` 依次调用 P2 的 `ControlFlowGraph.build`、`EffectIr.build`、`IdentityIr.build`、P3 的 `SdgBuilder.build`，再交给第二个重载，避免上层重复分析。

### 2.2 状态

| Status | 条件 | 用途 |
|---|---|---|
| `OK` | 有代码，且 `isBciExact()`、`cfg.isUsable()`、`sdg.isUsable()` 同时成立 | 可作为合同基线 |
| `NO_CODE` | 抽象 / native / 无指令 | 合同为 `NOT_APPLICABLE` |
| `INCOMPLETE` | 有代码，但 BCI 不精确或 CFG/SDG 不可用 | 拒绝密封（不产生条款），`problems` 记录原因 |

状态推导只读取既有模型的公开查询接口，不复制 P2/P3 的算法。

### 2.3 事实分类与清单

事实 id 在单个摘要内全局唯一；所有集合型事实排序后以逗号连接，空集记为 `none`。简单方法共 **102** 条事实。

| 类别 | 事实 id | 含义 |
|---|---|---|
| `SIGNATURE` | `descriptor` / `access` / `declaredExceptions` | 方法描述符、语义访问标志（STATIC/SYNCHRONIZED/NATIVE/ABSTRACT/VARARGS/STRICTFP）、声明异常 |
| `EXCEPTIONS` | `handlerTypes` / `tryCatchEntries` / `throwingInstructions` | 异常表捕获类型集合、条目数、隐式可抛指令数 |
| `EFFECT_PROFILE` | `effect.<EffectKind>`（16）/ `sideEffect.<SideEffectClass>`（8）/ `heuristicEffects` / `throwingEffectSites` / `orderingLinks` | 效果种类与副作用类计数、启发式站点数、程序序依赖链接数 |
| `EFFECT_TARGETS` | `fieldReads` / `fieldWrites` / `staticReads` / `staticWrites` / `calls` / `allocationTypes` / `allocationKind.<Kind>`（4） | 符号化字段/静态字段/调用目标集合，分配静态类型与分配种类计数 |
| `IDENTITY_PROFILE` | `allocations` / `nonEscaping` / `identitySensitive` / `operation.<Kind>`（10）/ `heuristicOperations` | 分配数、可证不逃逸数、身份敏感标志、身份操作计数 |
| `CONTROL_SHAPE` | `instructions` / `instruction.<Kind>`（6）/ `localSlots` / `blocks` / `reachableBlocks` / `backEdges` / `loop` | 指令组合、局部槽集合、块/循环形状 |
| `DEPENDENCY_SHAPE` | `cfgStatus` / `sdgStatus` / `sdgNodes` / `sdgNode.<Kind>`（6）/ `sdgEdges` / `sdgEdge.<Kind>`（11）/ `coverage.*`（12） | 依赖图规模与 P3 覆盖计数 |

### 2.4 规范化与指纹

- 事实按固定分组顺序依次写入，组内顺序固定；集合型事实先排序。
- 规范文本每行 `Category|id|value`，行间 `\n`。
- `hex = SHA-256(UTF-8(canonicalText))`，小写 64 字符。
- 同一方法两次分析得到**逐字节相同**的规范文本与哈希（自测断言）。

### 2.5 明确不进入摘要的内容

| 内容 | 原因 |
|---|---|
| 常量池字面量 / `ldc` 常量值 | 字符串加密、常量重写会改变表示而未必改变行为；其运行期取值需差分执行验证（P11） |
| `maxStack` / `maxLocals` / `LineNumberTable` / `LocalVariableTable` | 编码与调试信息，不构成可观察语义 |
| 指令顺序本身 | 摘要只记录组合与依赖规模，不要求字节级一致 |

---

## 3. 合同（`SemanticContract`）

### 3.1 密封

```
SemanticContract.seal(baseline)
SemanticContract.seal(baseline, observedOnly)   // 仅 CONTROL_SHAPE / DEPENDENCY_SHAPE 可放宽
```

- 基线 `OK` → `SEALED`：**每条事实生成一条条款**，期望值 = 基线值。
- 基线 `NO_CODE` → `NOT_APPLICABLE`：0 条款。
- 基线 `INCOMPLETE` → `INCOMPLETE`：0 条款，拒绝给出可验证合同。
- `observedOnly` 中的类别，其条款降为 `OBSERVED`（记录差异、不判失败）。
- **核心类别不可豁免**：`SIGNATURE`、`EXCEPTIONS`、`EFFECT_PROFILE`、`EFFECT_TARGETS`、`IDENTITY_PROFILE` 出现在 `observedOnly` 中时抛 `IllegalArgumentException`（fail-closed，自测有断言）。

### 3.2 验证

`verify(candidateDigest)` 从不抛异常，返回 `Verification{outcome, results, problems}`：

| Outcome | 条件 |
|---|---|
| `PASS` | 合同已密封、候选摘要 `OK`、方法键一致、所有 `ENFORCED` 条款相等 |
| `FAIL` | 方法键不一致，或任一 `ENFORCED` 条款缺失/不相等 |
| `NOT_PROVEN` | 合同非 `SEALED`，或候选为 `null`，或候选摘要非 `OK` |

每个条款产出一条 `ClauseResult`（`PASS` / `FAIL` / `IGNORED`），携带期望值与候选实际值；`OBSERVED` 条款的差异写入 `problems` 并计入 `ignored`，不改变 `outcome`。因此失败信息是**具体类别 + 具体事实**，不是笼统的“哈希不一致”。

---

## 4. 校验器（`ContractValidator`）

只判定、不修复；任何不一致都保留为 `problems`，由上层门禁决定拒绝。

### 4.1 合同校验（密封态 13 项）

1. 基线摘要存在
2. 方法键一致
3. 合同状态与基线状态匹配
4. 基线事实 id 唯一
5. 基线事实值非空
6. 基线 SHA-256 与规范文本一致（重算）
7. 条款数 == 基线事实数
8. 条款 id 唯一
9. 条款 id 均存在于基线
10. 条款期望值等于基线事实值（无漂移）
11. 核心类别未被降为 `OBSERVED`
12. 至少一条 `ENFORCED` 条款
13. 每个类别至少一条条款

非密封态只检查“条款为空”等 7 项。

### 4.2 验证结果校验（8 项）

1. 合同存在 / 2. 验证结果存在 / 3. 结果数等于条款数（未执行时为 0，仅允许 `NOT_PROVEN`）/ 4. 结果 id 唯一 / 5. 结果 id 均属于合同 / 6. 结果的类别与强制级别与条款一致 / 7. 存在 `ENFORCED` 失败时结果必须为 `FAIL` / 8. `PASS` 必须来自已密封合同且零失败。

---

## 5. 测试证据（真实运行）

入口：`com.kbox.isr.contract.IsrContractSelfTest`（main + `[PASS]/[FAIL]`，失败 `System.exit(1)`）。夹具 = ASM 运行时生成类 + 真实 javac 编译的本测试类，不依赖预构建产物。

```
ISR-X P4 SelfTest: PASS=75 FAIL=0      (exit 0)
ISR-X P1 SelfTest: PASS=124 FAIL=0     (exit 0, 回归)
ISR-X P2 SelfTest: PASS=237 FAIL=0     (exit 0, 回归)
ISR-X P3 SelfTest: PASS=67 FAIL=0      (exit 0, 回归)
```

| 用例 | 关键断言（实际观测值） |
|---|---|
| `contract-digest-determinism` | 同一字节两次解析 → 哈希与规范文本完全相同；哈希 64 字符；102 条事实；`OK` 无问题 |
| `contract-digest-distinguishes` | if/else 与循环方法哈希不同；`instruction.CONDITIONAL` 均为 1；循环方法 `loop=true` |
| `contract-seal-verify-pass` | 102 条款全部 `ENFORCED`；合同校验 13 项 0 问题；自验证 `PASS`、0 失败 0 忽略；验证结果校验 8 项 0 问题 |
| `contract-verify-fail` | `(I)I` 合同对 `(J)J` 候选 → `FAIL`；`descriptor` 条款按 `SIGNATURE` 类别失败 |
| `contract-control-shape-relaxation` | if/else 与 switch 严格验证 `FAIL`；`CONTROL_SHAPE` 放宽后 `PASS`、12 条 `IGNORED`、2 条 observed 差异记录 |
| `contract-core-category-rejected` | `SIGNATURE` / `EFFECT_PROFILE` / `EFFECT_TARGETS` 豁免均被拒绝；无基线密封被拒绝 |
| `contract-no-code` | 抽象方法 → `NO_CODE` / `NOT_APPLICABLE`、0 条款、验证 `NOT_PROVEN` |
| `contract-try-catch` | `handlerTypes` 含 `java/lang/ArithmeticException`；异常表 1 条；自验证 `PASS` |
| `contract-javac-class` | 本测试类 `check(ZLjava/lang/String;)V` → `OK`，密封与自验证通过 |
| `contract-null-candidate` | `verify(null)` → `NOT_PROVEN` 且原因记录；结果校验一致 |
| `contract-det-serialization` | 合同与验证文本两次生成完全相同；含 `sha256=` 与规范条款行 |

---

## 6. 构建验证

```
kbox-core (--release 8, 254 个源文件)   OK (累计 618 个 class)
kbox-agent / kbox-gui / kbox-cli        OK
dist/kboxObfuscatorb3.jar               4,853,573 bytes
jar 内 com/kbox/isr/**                  162 个 class
  其中 com/kbox/isr/contract/**         28 个 class
```

`build.ps1` 未被修改。构建噪声与 P1–P3 相同：既有类使用 ASM 已废弃 API，javac 在 stderr 输出“已过时的 API”注释，`$ErrorActionPreference='Stop'` 会把它当作终止错误，因此在**调用侧**包装（吞掉 javac stderr、保留退出码）完成验证。该问题与 P4 无关。

---

## 7. 已知限制（如实）

| 限制 | 影响 | 后续 |
|---|---|---|
| 摘要来自静态模型，不是执行结果 | `PASS` 仅表示可测事实未被证伪 | P11 V1–V5 差分执行 |
| 不覆盖常量与字符串字面量 | 字符串加密不会被合同发现（其表示变化本身也不应被判失败） | P11 |
| 不支持重命名容错 | 方法/字段/调用目标改名会使 `SIGNATURE` / `EFFECT_TARGETS` 条款失败 | P9 Execution Planner 在重命名前后分别建立合同，或引入名称映射（尚未实现） |
| 不感知指令重排 | 依赖规模/覆盖计数变化会失败（保守） | 若确需放宽，只能显式声明 `DEPENDENCY_SHAPE` 为 `OBSERVED`，且核心类别仍强制 |
| 无 points-to | 字段/数组目标仍是符号化集合 | P6 JSIL / 后续别名细化 |
| 未接入管线 | 无管线阶段、无产物、无 CLI | P13 |

---

## 8. 状态标记

| 组件 | 状态 | 证据 |
|---|---|---|
| `com.kbox.isr.contract`（P4） | **UNIT_TESTED** | 75 断言 PASS；P1/P2/P3 回归 PASS；全量构建通过；未接入管线 |
| P5 Graph Core | PLANNED | 尚未创建 `com.kbox.isr.graph` |

---

## PHASE REPORT — P4

| 项 | 内容 |
|---|---|
| Phase ID | P4 — Semantic Preservation Contract |
| Implemented | 语义摘要（7 类 102 条事实 + SHA-256 指纹）、合同密封/逐条款验证/观测豁免、合同与验证结果完整性校验器 |
| Modified | 无既有源文件；`PROJECT-AUDIT.md` 仅更新 §10.2 与 §12 状态标记 |
| New Files | `isr/contract/{SemanticDigest,SemanticContract,ContractValidator,IsrContractSelfTest}.java`；`isr-x/docs/SEMANTIC-CONTRACT.md` |
| Build | `build.ps1` 全量通过：kbox-core 254 源文件 → 618 class；fat jar 4,853,573 bytes；既有工程文件未改动 |
| Unit Test | `IsrContractSelfTest`：PASS=75 FAIL=0（exit 0） |
| Integration Test | 未实施（P4 不接入管线，按阶段规范不创建集成点） |
| Semantic Validation | 摘要确定性、跨方法区分、合同自验证、失败定位到具体条款、核心类别 fail-closed、`NO_CODE`/`null` 降级均已用真实断言验证 |
| Compatibility | `--release 8` 编译通过；未引入新依赖；未修改既有工程文件；ASM 9.10.1 |
| Known Limitations | 见 §7（静态模型、无常量、无重命名容错、无 points-to、未接入管线） |
| Remaining Work | P5 Graph Core；后续阶段按计划推进 |
| Next Phase Decision | **允许进入 P5（Graph Core）**，待用户确认后开始；P4 未产生任何管线副作用 |

---

## 9. 兼容性与后续约束（留给 P5+）

1. 合同必须在**原始语义**上建立一次（重命名/平坦化/VMP 之前），变换后对候选摘要复验；核心类别不得豁免。
2. 合同失败 → 该模块强制走 JVM Bridge（P8），禁止通过配置绕过。
3. 任何新增事实类别必须同时更新 `SemanticDigest.Category`、`ContractValidator` 的核心类别规则与本文档；新增核心类别必须先实现验证再声明。
