# ISR-X P3 — Semantic Dependency Graph

> 阶段：P3（Semantic Dependency Graph）
> 状态：**UNIT_TESTED**（67 条断言 PASS / 0 FAIL；P1 124、P2 237 回归全部 PASS；全量构建通过。尚未接入混淆管线，因此不宣称 INTEGRATION_TESTED / VERIFIED）
> 依赖方向：`com.kbox.isr.sdg` → `com.kbox.isr.analysis` → `com.kbox.isr.frontend`（单向；未修改 P1/P2 任何既有文件）
> 本阶段不创建 P4+ 任何模块（`contract` / `graph` / `jsil` / `nativecore` / `bridge` 均未创建）。

---

## 1. 范围与产出

P3 的职责是把 P2 的**控制流 + 类型 + 效果 + 身份**四套投影，收敛为**方法级的语义依赖图**：一个节点/边模型、一个构建器、一个校验器、一个确定性序列化器。

新增 7 个源文件：

| 文件 | 职责 |
|---|---|
| `kbox-core/src/main/java/com/kbox/isr/analysis/cfg/PostDominators.java` | 后支配树（反向图上的 Cooper-Harvey-Kennedy，虚拟 exit 根） |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgNode.java` | 节点值对象（6 种 Kind） |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgEdge.java` | 边值对象（11 种 Kind + 证据字符串） |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgGraph.java` | 不可变图 + 状态 + 覆盖计数 + 邻接查询 |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgBuilder.java` | 六类依赖的构建器 |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgValidator.java` | 结构 + 覆盖完整性校验（不修复） |
| `kbox-core/src/main/java/com/kbox/isr/sdg/SdgSerializer.java` | 确定性文本投影与单行摘要 |
| `kbox-core/src/main/java/com/kbox/isr/sdg/IsrSdgSelfTest.java` | P3 自测（11 组，main + PASS/FAIL，无 JUnit） |

> 说明：`PostDominators` 放在 `analysis/cfg` 包内，因为它是 CFG 的结构性质；`sdg` 包只消费它。

---

## 2. 节点模型（`SdgNode`）

| Kind | 含义 | bci | block | varIndex |
|---|---|---|---|---|
| `METHOD_ENTRY` | 每个有代码方法的合成入口（id 恒为 0） | -1 | -1 | -1 |
| `PARAMETER` | 入参槽位；实例方法含 `this`（slot 0） | -1 | -1 | 槽位 |
| `INSTRUCTION` | 一条真实 JVM 指令，按**精确 BCI** 定位 | 真实 BCI | 所在块 | 指令的局部槽（如有） |
| `FIELD` | 符号化实例字段位置 `instance:Owner.field` | -1 | -1 | -1 |
| `STATIC_FIELD` | 符号化静态字段位置 `static:Owner.field` | -1 | -1 | -1 |
| `ARRAY` | 单一符号化数组位置 `array:*` | -1 | -1 | -1 |

设计取舍：

- 节点 id **稠密、0 起、按构建顺序**，`id == 在 getNodes() 中的下标`，由校验器强制。
- 内存节点**不做实例敏感**：`instance:Owner.field` 代表方法内该字段的所有实例。在没有 points-to 的前提下，这是唯一可靠的选择。
- 参数节点使用描述符文本；`this` 用占位描述符 `Lthis;`，仅用于标识，不参与类型推演。
- 数组**折叠为单节点**：两个不同数组引用可能互为别名，拆开会漏掉真实依赖。

---

## 3. 边模型（`SdgEdge`）

每条边携带 `sourceId / targetId / kind / evidence`，`evidence` 为**非空**的人类可读事实（哪条定值、哪个别名假设、哪个受保护区间、哪个后支配关系）。校验器拒绝空证据。

| Kind | 方向 | 语义 |
|---|---|---|
| `DATA_LOCAL` | 定义指令/参数 → 使用指令 | 局部变量槽的定值到达 |
| `DATA_FIELD_WRITE` | 写指令 → FIELD | 实例字段被写入 |
| `DATA_FIELD_READ` | FIELD → 读指令 | 实例字段值流入指令 |
| `DATA_STATIC_WRITE` | 写指令 → STATIC_FIELD | 静态字段被写入 |
| `DATA_STATIC_READ` | STATIC_FIELD → 读指令 | 静态字段值流入指令 |
| `DATA_ARRAY_WRITE` | 写指令 → ARRAY | 数组元素被写入（保守：任意数组） |
| `DATA_ARRAY_READ` | ARRAY → 读指令 | 数组元素值流入指令（保守：任意数组） |
| `CONTROL` | 分支终止指令 → 被依赖块首指令 | 后支配意义下的控制依赖 |
| `EFFECT_ORDER` | 副作用指令 → 副作用指令 | 同目标程序序 / 数组访问保守序 |
| `IDENTITY` | 分配指令 → 身份操作指令 | 身份操作可能观察到该分配 |
| `EXCEPTION` | 受保护抛异常指令 → handler 首指令 | 异常控制转移，证据含捕获类型 |

边按 `source|target|kind|evidence` 去重；构建器不产生自环，也不产生重复边。

---

## 4. 构建流程（`SdgBuilder.build(IsrMethod)`）

构建顺序（保证节点 id 与边的输出顺序确定）：

1. `METHOD_ENTRY`
2. `PARAMETER`（`this` + 描述符参数槽；槽位按 `long/double` 占 2 计算）
3. 每条指令一个 `INSTRUCTION` 节点（`cfg.getBlockAtBci` 定位块）
4. 局部数据依赖
5. 内存依赖
6. 效果次序依赖
7. 身份依赖
8. 异常依赖
9. 控制依赖

### 4.1 局部数据依赖（定值到达）

- **定义**：`ISTORE..ASTORE` 与 `IINC`；**使用**：`ILOAD..ALOAD`、`IINC`、`RET`。
- **块级不动点**：块 OUT = (IN − 本块 kill 的槽位定义) ∪ 本块各槽位最后一次定义；块 IN = 全部前驱 OUT 的并集（含异常前驱，保守）；入口块额外并入参数定义。
- **块内精确解析**：按指令序维护"当前到达定义集合"，使用点逐条解析；定义点先移除同槽旧定义再加入自身。
- 只遍历 `isReachable()` 的块；迭代上限 1000（防御性 guard，正常不触发）。
- **回边自环**：`IINC` 同时是定义与使用，经回边可能在自身使用点看到自己上一轮的定值；静态自环不是依赖，故跳过 `definition == nodeId` 的情况（已在代码注释中说明）。
- 使用点找不到任何到达定义时，写入 `problems` 并计入覆盖率分母，不会被静默忽略。

> 明确范围：`DATA_LOCAL` 只建模**局部变量槽**。操作数栈上的值流不单独建边（由指令节点与效果/控制边共同承载），这是本阶段的边界，不是隐式实现。

### 4.2 内存依赖

数据源为 P2 `EffectIr` 的 site：

| EffectKind | 产生的边 |
|---|---|
| `FIELD_READ` | FIELD → 指令（`DATA_FIELD_READ`） |
| `FIELD_WRITE` | 指令 → FIELD（`DATA_FIELD_WRITE`） |
| `STATIC_FIELD_READ` | STATIC_FIELD → 指令（`DATA_STATIC_READ`） |
| `STATIC_FIELD_WRITE` | 指令 → STATIC_FIELD（`DATA_STATIC_WRITE`） |
| `ARRAY_READ` | ARRAY → 指令（`DATA_ARRAY_READ`） |
| `ARRAY_WRITE` | 指令 → ARRAY（`DATA_ARRAY_WRITE`） |

字段节点 key 为 `F:owner.name:desc` / `S:owner.name:desc`，同一目标只建一个节点。数组统一使用 `A:*`。

### 4.3 效果次序依赖

1. 复用 `EffectSite.getOrderingDependencies()`（P2 已建立的同目标程序序链：实例字段、静态字段、monitor），逐条翻译为 `EFFECT_ORDER` 边。
2. 额外把**所有数组访问按程序序串成一条链**（`EFFECT_ORDER`），弥补数组折叠为单节点后的次序信息。

### 4.4 身份依赖

- 分配点（P2 `IdentityIr`）→ 身份操作（`REFERENCE_COMPARE`、`IDENTITY_HASH_CODE`、弱/软/虚引用、monitor 等）。
- 连边条件：**分配 BCI 早于操作 BCI**，或**方法含循环**（`cfg.hasLoop()`，回边可能让操作先于分配执行）。证据中显式写明是否因循环而放宽。
- 本依赖是"可能观察到"的保守近似，不是 points-to 结论。

### 4.5 异常依赖

- 对每条 `mayThrow()` 指令，扫描异常表项；若 `startBci ≤ bci < endBci`，连边：该指令 → `handlerBci` 对应指令节点。
- 证据包含：受保护区间 `[start,end)` 与捕获类型（`null` 记为 `any`）。
- 覆盖率记录 `protectedThrowingSites` 与 `protectedThrowingSitesWithEdge`，校验器要求两者相等。
- 同一指令可对多个 handler 各产生一条边（多 catch 或嵌套 try）。

### 4.6 控制依赖（后支配 + FOW）

算法（Ferrante-Ottenstein-Warren）：

1. `PostDominators.compute(cfg)` 得到直接后支配 `ipdom`。
2. 只考虑**可达且存在终止指令**、且**不同普通后继数 ≥ 2** 的块（`switch` 每个 case 计一条，异常边不计入）。
3. 设分支块 `B`，`stop = ipdom(B)`。对每个普通后继 `S`：
   - 若 `S == B` 或 `S` 后支配 `B`，跳过（该后继不依赖本分支）；
   - 从 `S` 沿 `ipdom` 上行，直到 `stop`，路径上每个块的**首指令**都与 `B` 的终止指令建 `CONTROL` 边；
   - 上行 guard 为块数，防止异常数据导致死循环。
4. 控制边一律为"分支指令 → 被依赖块首指令"，端点都是 `INSTRUCTION` 节点（校验器强制）。

---

## 5. 后支配树（`PostDominators`）

- 仅在**普通边**（非 `EXCEPTION`）上构建；异常控制转移由 SDG 的 `EXCEPTION` 边单独表达。若把异常边混入后支配，每个可能抛异常的块都会被 handler 后支配，真实分支结构会被抹平。
- 虚拟 exit 节点 id = `blockCount`，接收所有"无普通后继"的块（`return` / `athrow` / 落空）。
- 在反向图上求 RPO，再跑 Cooper-Harvey-Kennedy 迭代求 `idom`。
- API：`getImmediatePostDominator(int)`、`postDominates(a,b)`（自反；不可达 exit 返回 false）、`reachesExit(int)`、`getVirtualExitId()`、`getReachingExitCount()`、`getGraph()`。

---

## 6. 图状态与降级

| Status | 产生条件 | 节点/边 |
|---|---|---|
| `OK` | 方法有代码，且 `isBciExact()` 与 CFG `isUsable()` 同时成立 | 完整构建 |
| `NO_CODE` | 抽象 / native / 无指令 | 空图，`problems` 记录原因 |
| `UNUSABLE_CFG` | BCI 不精确，或 CFG 为 `INEXACT_BCI` / `INCONSISTENT` | 空图，`problems` 记录 CFG 状态 |

`build()` **从不抛异常**；错误进入 `getProblems()`，消费方用 `isUsable()` 门禁。CFG 自身的问题会以 `cfg: ...` 前缀并入 `problems`，不隐藏。

---

## 7. 校验器（`SdgValidator`）

`validate(graph)` 返回 `Result{isConsistent, checks, problems, checkCount, problemCount, format}`。非 `OK` 图只检查"必须为空"（1 项）。`OK` 图共 **13 项**：

| # | 检查 |
|---|---|
| 1 | 节点 id 稠密（`id == 下标`） |
| 2 | 边端点均存在 |
| 3 | 边证据非空 |
| 4 | 无自环 |
| 5 | 无重复边（source/target/kind/evidence） |
| 6 | 指令节点都有 blockId |
| 7 | 内存节点至少有一条入射/出射边 |
| 8 | 指令节点数 == 指令总数 |
| 9 | 效果站点映射数 == 效果站点数 |
| 10 | 已解析局部读点数 == 局部读点总数 |
| 11 | 受保护抛异常点有 handler 边数 == 受保护抛异常点数 |
| 12 | 分配点映射数 == 分配点数 |
| 13 | 身份操作映射数 == 身份操作数 |

校验器**只判定，不修复**：任何不一致都保留为 `problems`，由上层门禁决定拒绝。

---

## 8. 确定性序列化（`SdgSerializer`）

- `toText(graph)`：`SDG <methodKey> <status> nodes=N edges=M`；
  - 节点行：`N id KIND bci= block= var= label=`（按稠密 id）；
  - 边行：`E src -> dst KIND evidence`（按构建顺序）。
- `toSummary(graph)`：单行，按边类型输出非零计数（`DATA_LOCAL=3 CONTROL=2 ...`）。
- 输出是图的纯函数：不含哈希、时间戳、地址；同一方法两次构建文本完全一致（有断言）。

---

## 9. 测试证据（真实运行）

入口：`com.kbox.isr.sdg.IsrSdgSelfTest`（main + `[PASS]/[FAIL]`，失败 `System.exit(1)`）。测试输入 = ASM 运行时生成类 + 真实 javac 编译类（测试类自身），不依赖预构建产物。

```
ISR-X P3 SelfTest: PASS=67 FAIL=0      (exit 0)
ISR-X P2 SelfTest: PASS=237 FAIL=0     (exit 0, 回归)
ISR-X P1 SelfTest: PASS=124 FAIL=0     (exit 0, 回归)
```

本次运行时通过 `dist/kboxObfuscatorb3.jar` 直接执行上述三个入口，结果与阶段内一致。

| 用例 | 关键断言（实际观测值） |
|---|---|
| `sdg-linear` | 4 条指令 / 4 个指令节点 / 1 个参数节点；参数定义到达首条 load；store 到达后续 load 且证据含 `v1`；13 checks / 0 problems |
| `sdg-branch-control` | `IFLE` 两条 `CONTROL`（then / else 各一）；总计 13 checks / 0 problems |
| `sdg-loop` | 循环头 load 有 3 条入射依赖；入口 store 与 `IINC` 都到达循环头；exit load 看到最后一次 `IINC`；校验 0 问题 |
| `sdg-fields` | 1 个 FIELD 节点；FIELD→read、write→FIELD；同目标 read→write 有 `EFFECT_ORDER` |
| `sdg-arrays` | 1 个 ARRAY 节点；write→ARRAY、ARRAY→read；数组访问保守次序边 |
| `sdg-try-catch` | `IDIV`→handler 的 `EXCEPTION` 边；证据含 `java/lang/ArithmeticException`；受保护抛异常点 = 1 |
| `sdg-identity` | `NEW` → `identityHashCode` 的 `IDENTITY` 边；分配映射数 = 1 |
| `sdg-post-dominators` | diamond：join 是 branch 的直接后支配；两条臂均被 join 直接后支配，且都不后支配 branch |
| `sdg-det-serialization` | 两次构建文本完全相同；头部 `SDG sum(I)I OK`；`N 0 METHOD_ENTRY`；摘要含 `DATA_LOCAL=` 与 `CONTROL=` |
| `sdg-no-code` | 抽象方法 → `NO_CODE`，0 节点 0 边；校验 1 check / 0 problems |
| `sdg-javac-class` | 真实 javac 方法 `check(boolean,String)` → `OK`，有节点/边，校验 13 checks / 0 problems |

---

## 10. 构建验证

```
kbox-core (--release 8, 250 个源文件)   OK (累计 590 个 class)
kbox-agent / kbox-gui / kbox-cli        OK
dist/kboxObfuscatorb3.jar               4,811,314 bytes
jar 内 com/kbox/isr/**                  134 个 class
  含 com/kbox/isr/sdg/{SdgNode,SdgEdge,SdgGraph,SdgBuilder,SdgValidator,SdgSerializer,IsrSdgSelfTest}
  含 com/kbox/isr/analysis/cfg/PostDominators
```

`build.ps1` 未被修改。构建噪声与 P1/P2 相同：既有 `KotlinMetadataFixer` / `NameObfuscator` / `Packager` 使用 ASM 已废弃 API，javac 在 stderr 输出"已过时的 API"注释；`$ErrorActionPreference='Stop'` 会把它当作终止错误，因此验证在**调用侧**包装（吞掉 javac stderr、保留退出码）完成。该问题与 P3 无关，属独立构建健壮性议题。

---

## 11. 已知限制（如实）

| 限制 | 影响 | 后续 |
|---|---|---|
| 无 points-to | 字段节点不做实例敏感；数组折叠为单节点 | P4/P6（合同层可按需细化） |
| 局部数据流只覆盖变量槽 | 操作数栈值流不单独建边 | 由 P4 合同/后续图层按需补充 |
| 身份依赖是保守近似 | 分配→身份操作按 BCI 顺序或"含循环即连边"，不证别名 | P4 Semantic Contract |
| 异常边按异常表项连边 | 不区分异常对象传播路径；`mayThrow` 来自 P1 指令模型 | 精确异常路径需后续数据流 |
| 控制依赖只看普通后继 | 仅异常边退出的块不参与分支依赖；异常由 `EXCEPTION` 边表达 | 设计选择，非缺陷 |
| 不可达块被跳过 | 死代码不产生节点内依赖（节点仍按指令建立） | 由 CFG 可达性统一决定 |
| 方法级、非过程间 | 不跨方法传播依赖 | P5 Graph Core / P4 合同 |
| 未接入管线 | 不产生运行时效果，不宣称 INTEGRATION_TESTED / VERIFIED | P13 |

---

## 12. 状态标记

| 组件 | 状态 | 证据 |
|---|---|---|
| `analysis.cfg.PostDominators` | UNIT_TESTED | diamond 用例：ipdom/后支配/双后继断言 + SDG 控制边用例 |
| `sdg.SdgNode` / `SdgEdge` / `SdgGraph` | UNIT_TESTED | 6 种节点/11 种边在 11 组用例中实际产生 |
| `sdg.SdgBuilder`（局部/内存/次序/身份/异常/控制） | UNIT_TESTED | 67 断言；全部 `OK` 图 13 checks / 0 problems |
| `sdg.SdgValidator` | UNIT_TESTED | 覆盖率六项等式在生成类与 javac 类上均成立 |
| `sdg.SdgSerializer` | UNIT_TESTED | 两次构建文本逐字节一致 |
| 管线接入 / 运行时 | PLANNED | P13 |

---

## 13. P3 PHASE REPORT

| 项目 | 内容 |
|---|---|
| **Phase ID** | P3 — Semantic Dependency Graph |
| **Implemented** | 节点/边模型；局部定值到达（含回边）；符号化字段/静态字段依赖；数组单节点保守别名；同目标效果次序 + 数组访问顺序链；分配→身份操作依赖；受保护抛异常→handler 依赖；基于后支配树（FOW）的控制依赖；覆盖计数与 13 项校验；确定性序列化 |
| **Modified** | 无既有代码修改（仅新增文件；文档更新 2 处） |
| **New Files** | 8（`cfg/PostDominators.java` + `sdg/` 7 个文件） |
| **Build** | 全量 `build.ps1` 通过：kbox-core 250 源文件 → 590 class；agent/gui/cli OK；jar 4,811,314 bytes；isr class 134 |
| **Unit Test** | P3 `PASS=67 FAIL=0`；P1 `PASS=124 FAIL=0`；P2 `PASS=237 FAIL=0`；均为 exit 0 |
| **Integration Test** | 不适用（按计划不接入管线；不虚报） |
| **Semantic Validation** | 所有 `OK` 图 13 checks / 0 problems；`NO_CODE` 图 1 check / 0 problems；覆盖率六项等式全部成立 |
| **Compatibility** | `--release 8`；ASM 9.10.1；未修改 `build.ps1` 与既有工程文件 |
| **Known Limitations** | 见 §11（无 points-to、槽级数据流、保守身份/异常/数组、方法级） |
| **Remaining Work** | 进入 P4 前无遗留缺陷；P3 未完成项均按设计推迟到后续阶段 |
| **Next Phase Decision** | **允许进入 P4 — Semantic Contract**。P3 已提供逐方法的节点/边/证据与覆盖校验，P4 可在其上定义可验证的语义合同 |

---

## 附录 A：格式示例（`SdgSerializer.toText`）

```
SDG sum(I)I OK nodes=9 edges=8
N 0 METHOD_ENTRY bci=-1 block=-1 var=-1 label=method entry
N 1 PARAMETER bci=-1 block=-1 var=0 label=p0:I
N 2 INSTRUCTION bci=0 block=0 var=-1 label=iconst_0
...
E 1 -> 5 DATA_LOCAL local v0 reaching definition at bci 3
E 2 -> 4 DATA_LOCAL local v1 reaching definition at bci 3
E 5 -> 7 CONTROL block B2 is control-dependent on branch at bci 5
```

> 上例中的 id/BCI 仅示意字段格式；真实输出以 `SdgSerializer` 为准，且对同一方法恒定。

## 附录 B：不变量（供后续阶段依赖）

1. `OK` 图的节点 id 稠密、`id == 下标`。
2. 每条边都有非空证据，没有自环与重复边。
3. `CONTROL` / `EXCEPTION` 边两端必为 `INSTRUCTION` 节点。
4. 任一指令至多一个 `INSTRUCTION` 节点（按 BCI 唯一）。
5. 内存节点必须至少连接一条边（无悬空符号位置）。
6. 覆盖率六项等式恒成立（否则 `SdgValidator` 判失败）。
7. 同一方法的两次构建产生完全相同的 `toText()`。
