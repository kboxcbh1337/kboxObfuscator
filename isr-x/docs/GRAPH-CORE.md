# ISR-X P5 — Graph Core

> 阶段：P5（Graph Core）
> 状态：**UNIT_TESTED**（107 条断言 PASS / 0 FAIL；P1 124、P2 237、P3 67、P4 75 回归全部 PASS；全量构建通过。尚未接入混淆管线，因此不宣称 INTEGRATION_TESTED / VERIFIED）
> 依赖方向：`com.kbox.isr.graph` → `com.kbox.isr.frontend` + `com.kbox.isr.analysis`（CFG）+ `com.kbox.isr.sdg`（仅证据）→ 单向
> 本阶段不创建 P6+ 任何模块，不修改 `build.ps1`，不触碰 `ProtectionPipeline` / `ProtectorCli` / `ProtectionConfig`。

---

## 1. 范围与产出

P5 的职责是把 P1 的指令模型与 P2 的 CFG 变成**可执行、可复现、可观测**的方法级图执行核心：装载图为块/边视图、按确定性顺序调度、在类型化操作数栈上解释执行、按异常表精确派发异常，并对任何超出支持子集的情况**显式失败**而不是静默执行。

新增 6 个源文件（源码位于 `kbox-core/src/main/java/com/kbox/isr/graph/`）：

| 文件 | 职责 |
|---|---|
| `GraphLoader.java` | 把 `IsrMethod` 装载为 `Block` / `Edge` / `Graph`；校验 BCI 精确、CFG 可用、块覆盖、跳转与 handler 目标；可附带 `SdgGraph` 证据 |
| `ExecutionState.java` | 执行状态机、类型化 `Value`、操作数栈、局部变量槽、pc、步数预算、trace |
| `Scheduler.java` | 确定性 FIFO worklist（可设 dispatch 上限） |
| `ExceptionDispatcher.java` | 异常表派发：精确类型 / any / 可选 `TypeResolver` 子类匹配 |
| `GraphEvaluator.java` | 图解释器：算术、比较、栈操作、局部变量、分支、switch、返回、athrow、除零隐式异常 |
| `IsrGraphSelfTest.java` | P5 自测（17 组、107 项断言；ASM 夹具 + 自定义 ClassLoader 反射差分真值） |

本阶段**不**宣称的能力（明确边界）：

- 执行由 **CFG 驱动**；`SdgGraph` 只作为加载期证据记录（节点/边数与状态），**不做 SDG 求值**，也不参与控制转移决策。
- 不实现字段、数组、对象创建、方法调用、`JSR/RET`；这些指令返回 `UNSUPPORTED` 并记录 opcode 与 BCI，交由 P6 JSIL / P8 JVM Bridge 决策。
- 不接入混淆管线，不产生 `META-INF/kbox/isr/**` 产物。

---

## 2. 图模型

### 2.1 `GraphLoader`

```
GraphLoader.load(IsrMethod)
GraphLoader.load(IsrMethod, SdgGraph)     // 附带 SDG 证据
```

| Status | 条件 | 结果 |
|---|---|---|
| `OK` | 有代码、`isBciExact()`、CFG `isUsable()`、块覆盖完整、所有边/跳转/handler 目标落在块起点 | 可执行图 |
| `NO_CODE` | 抽象 / native / 无指令 | 0 块 0 边 |
| `UNUSABLE` | 任一校验失败 | 0 块 0 边，`problems` 记录全部原因 |

装载期校验项：

1. 方法有代码且指令非空。
2. `isBciExact()` 为真（否则块边界不可信）。
3. `ControlFlowGraph.build(method)` 的 `isUsable()` 为真。
4. 块覆盖完整且唯一：每条指令恰好属于一个块，块按起始 BCI 连续。
5. 每条 `CfgEdge` 的源/目标块 id 存在。
6. 分支目标、switch 各 case/default 目标、异常 handler BCI 均为块起点。
7. 非致命观察写入 `notes`：legacy `JSR/RET`、SDG 证据（`sdg status`、`nodes`、`edges`）。

`Graph` 暴露 `getStatus/isUsable/getProblems/getNotes/getBlocks/getEdges/getEntryBlock/getExitBlock/getBlock(id)/getBlockAtBci(bci)/getInstructionCount/getSdgNodeCount/getSdgStatus/getCfg`。块内 BCI 精确，因此 `getBlockAtBci` 使用 `TreeMap.floorEntry` 后再做 `containsBci`，不会把 handler 或跳转目标错配到相邻块。

### 2.2 `ExecutionState` 与 `Value`

| Status | 含义 |
|---|---|
| `CREATED` | 已创建，尚未开始 |
| `RUNNING` | 正在执行 |
| `RETURNED` | 正常返回，`returnValue` 有效 |
| `THREW` | 异常逃逸，`exceptionType` 有效 |
| `BUDGET_EXHAUSTED` | 达到步数预算 |
| `UNSUPPORTED` | 遇到支持子集之外的指令/常量 |
| `FAILED` | 内部一致性错误（如操作数栈布局非法、分支目标未解析） |

`Value.Kind` 为 `INT / LONG / FLOAT / DOUBLE / REF / NULL`。槽位规则：`LONG`、`DOUBLE` 占 2 槽，其余占 1 槽；`getSlotCount()` 与 `isCategory2()` 供 DUP 家族校验。引用值只允许 `null` 或显式传入的 token（`ofRef(token, typeName)`）；异常对象用内部 `ThrowableToken` 表示，只暴露内部类型名。

执行状态同时记录：`pc`、当前块 id、已执行步数、按指令的 `trace`、按块的 `blockOrder`。`beginInstruction` 在超预算时先置 `BUDGET_EXHAUSTED` 再返回 `false`，因此“恰好用完预算”与“超预算”都可精确断言。

### 2.3 `Scheduler`

确定性 FIFO：

```
Scheduler(entryBlockId)
schedule(blockId)   // 受 maxDispatch 限制；超过返回 false
next()              // 取出并记录 history；空则抛异常
hasNext() / isExhausted() / getPendingCount() / getHistory()
```

不使用哈希集合或随机顺序，因此同一图重复执行的块序列完全一致。

### 2.4 `ExceptionDispatcher`

```
Outcome dispatch(int throwBci, String thrownType, IsrMethod method[, TypeResolver])
```

| Outcome | 条件 |
|---|---|
| `HANDLED` | 命中异常表条目，返回 `handlerBci` 与 `matchedType` |
| `ESCAPED` | 有异常表但无条目覆盖该 BCI 或类型不匹配 |
| `NO_HANDLER_TABLE` | 方法没有异常表 |

匹配规则：按异常表**原始顺序**；`[startBci, endBci)` 必须包含抛出点；`type == null` 为 any 处理器；否则类型精确相等，或在提供 `TypeResolver{isSubtype(thrownType, handlerType)}` 时接受子类匹配。默认不内置类层次，因此引用类型的子类派发必须显式提供 oracle——这是刻意 fail-closed，避免猜测。

---

## 3. `GraphEvaluator` 执行算法

### 3.1 主循环

```
ExecutionState state = new ExecutionState(maxLocals, maxSteps);
bindArguments(method, state, args);
state.markRunning();
Scheduler scheduler = new Scheduler(entryBlockId);
while (!state.isTerminated() && scheduler.hasNext()) {
    Block block = graph.getBlock(scheduler.next());
    state.enterBlock(block.getId());
    int next = executeBlock(graph, state, block);
    if (next >= 0) scheduler.schedule(next);
}
```

`executeBlock` 顺序执行块内指令；`execute` 返回：

- `>= 0`：跳转到该 BCI 所在块（`goto` / 条件成立 / switch 命中）；
- `-1`：继续执行下一条；
- `-2`：终止（返回、异常逃逸、预算耗尽、不支持、内部失败）。

块内顺序执行完毕后，按 `block.getEndBci()` 取 fall-through 后继块并调度。

### 3.2 入口与参数绑定

- 静态方法从 slot 0 开始；实例方法 slot 0 绑定 `THIS_TOKEN`。
- 按描述符逐个绑定 `Value`，校验种类：`INT / LONG / FLOAT / DOUBLE / REF / NULL`。
- 参数数量或种类不符 → `IllegalArgumentException`（调用方错误，不进入执行状态）。

### 3.3 支持子集（真实实现）

| 类别 | 指令 |
|---|---|
| 常量 | `NOP`、`ACONST_NULL`、`ICONST_M1..ICONST_5`、`LCONST_0/1`、`FCONST_0/1/2`、`DCONST_0/1`、`BIPUSH`、`SIPUSH` |
| `ldc` | `Integer / Long / Float / Double / String`；其余常量类型 → `UNSUPPORTED` |
| 局部变量 | `ILOAD/LLOAD/FLOAD/DLOAD/ALOAD`、`ISTORE/LSTORE/FSTORE/DSTORE/ASTORE`、`IINC` |
| 栈操作 | `POP/POP2`、`DUP/DUP_X1/DUP_X2`、`DUP2/DUP2_X1/DUP2_X2`、`SWAP`（含 category-2 布局校验） |
| int 运算 | `IADD ISUB IMUL IDIV IREM INEG ISHL ISHR IUSHR IAND IOR IXOR` |
| long 运算 | `LADD LSUB LMUL LDIV LREM LNEG LSHL LSHR LUSHR LAND LOR LXOR` |
| float/double 运算 | `FADD FSUB FMUL FDIV FREM FNEG`、`DADD DSUB DMUL DDIV DREM DNEG` |
| 转换 | `I2L I2F I2D L2I L2F L2D F2I F2L F2D D2I D2L D2F I2B I2C I2S` |
| 比较 | `LCMP`、`FCMPL/FCMPG`、`DCMPL/DCMPG`（含 NaN 语义） |
| 分支 | `IFEQ IFNE IFLT IFGE IFGT IFLE`、`IF_ICMPEQ/NE/LT/GE/GT/LE`、`IF_ACMPEQ/NE`、`IFNULL/IFNONNULL`、`GOTO` |
| switch | `TABLESWITCH`、`LOOKUPSWITCH`（default + 各 case） |
| 返回 | `IRETURN LRETURN FRETURN DRETURN ARETURN RETURN` |
| 抛出 | `ATHROW` |

### 3.4 异常语义

- **显式**：`ATHROW` 对非 null 引用按异常表派发；`ATHROW null` 抛 `java/lang/NullPointerException`。
- **隐式**：int/long 除零（`IDIV/IREM/LDIV/LREM`）抛 `java/lang/ArithmeticException`；float/double 除零遵循 IEEE 语义，不抛异常。
- **handler 入口**：先清空操作数栈，只压入异常对象（与 JVM 一致），再进入 handler 块。
- **未命中**：异常类型写入 `Result.exceptionType`，状态为 `THREW`。
- 不支持指令**不会**被模拟成异常或“跳过”，一律 `UNSUPPORTED` 并记录 opcode 与 BCI。

### 3.5 `Result`

`Result` 暴露：`status`、`returnValue`、`exceptionType`、`steps`、`pc`、`failureReason`、`failureBci`、`trace`、`blockOrder`、`graphStatus`、`sdgNodeCount`、`describe()`；并提供 `isReturned/isThrew/isBudgetExhausted/isUnsupported/isFailed`。

---

## 4. 校验与 fail-closed 规则

1. 图不可用（`NO_CODE` / `UNUSABLE`）时，`evaluate` 直接返回失败结果，不尝试“尽力执行”。
2. 分支 / switch 目标未解析（`jumpTarget < 0`）→ `FAILED`，不会与表示“继续”的 `-1` 混淆而静默顺序执行。
3. 操作数栈欠载、类型不符、category-2 布局非法 → `FAILED` 并记录 BCI。
4. 任何未实现 opcode / 未支持常量 → `UNSUPPORTED`，记录 `unsupported opcode <MNEMONIC>` 与 BCI。
5. 步数超过预算 → `BUDGET_EXHAUSTED`，已执行步数可精确断言。
6. 参数与描述符不符 → `IllegalArgumentException`（调用约定错误，非字节码语义）。

---

## 5. 测试证据（真实运行）

入口：`com.kbox.isr.graph.IsrGraphSelfTest`（`main` + `[PASS]/[FAIL]`，失败 `System.exit(1)`）。夹具为 ASM 运行时生成类，经 `ClassWriter(COMPUTE_FRAMES|COMPUTE_MAXS)`（覆写 `getCommonSuperClass` 返回 `java/lang/Object`）写出、由自定义 `FixtureLoader` 定义，再用反射调用真实 JVM 作为**差分真值**。

```
ISR-X P5 SelfTest: PASS=107 FAIL=0     (exit 0)
ISR-X P4 SelfTest: PASS=75  FAIL=0     (exit 0, 回归)
ISR-X P3 SelfTest: PASS=67  FAIL=0     (exit 0, 回归)
ISR-X P2 SelfTest: PASS=237 FAIL=0     (exit 0, 回归)
ISR-X P1 SelfTest: PASS=124 FAIL=0     (exit 0, 回归)
```

| # | 用例 | 关键断言（实际观测值） |
|---|---|---|
| 1 | `graph-loader-linear` | `OK` 且可用、0 问题；入口 BCI=0；1 块 0 边；块覆盖 8/8 指令；无 SDG 时 `sdgNodeCount=-1` |
| 2 | `eval-linear-int` | `mix(5,9)=17` 与 JVM 一致；多种输入差分一致；steps>0；trace 非空；首块为 0 |
| 3 | `eval-branch` | 图可用且恰有 2 条边；两分支结果均与 JVM 一致 |
| 4 | `eval-loop` | 图可用且 `cfg.hasLoop()`；多次输入与 JVM 一致；循环块序列长度 > 3 |
| 5 | `eval-switch` | `classify`（tableswitch）与 `lookup`（lookupswitch）全部输入与 JVM 一致 |
| 6 | `eval-try-catch` | `safeDiv(1,0)=-1` 与 JVM 一致；any 处理器得 -3；`rawDiv(1,0)` → `THREW` + `java/lang/ArithmeticException`（与 JVM 类型一致）；图含指向 handler 的异常边 |
| 7 | `eval-long-double` | long/double 运算与返回值和 JVM 一致；float 结果一致 |
| 8 | `eval-stack-ops` | `DUP` 得 42；category-2 `DUP2` 布局正确；`SWAP` 结果与 JVM 一致 |
| 9 | `eval-instance-method` | 实例方法 slot 0 绑定接收者，结果与 JVM 一致 |
| 10 | `eval-budget` | 预算 40 → `BUDGET_EXHAUSTED`；`steps==40`；不返回 |
| 11 | `eval-unsupported` | `GETSTATIC` / `INVOKESTATIC` → `UNSUPPORTED`，reason 含大写 opcode 与精确 BCI |
| 12 | `eval-no-code` | 抽象方法 → `NO_CODE`、不可用、0 块；求值 → `UNSUPPORTED` 且有原因 |
| 13 | `eval-athrow-null` | `athrow null` → `THREW` + `java/lang/NullPointerException`（与 JVM 一致） |
| 14 | `exception-dispatch` | 精确类型命中、类型不匹配逃逸、范围外逃逸、未知类型逃逸、any 命中、无 oracle 不分子类、oracle 子树匹配、无异常表 → `NO_HANDLER_TABLE` |
| 15 | `eval-determinism` | 两次执行返回值、trace、块序列、步数完全相同；不同输入 trace 不同 |
| 16 | `scheduler` | FIFO 顺序 `[0,1,2]`；dispatch 上限生效并报告耗尽 |
| 17 | `sdg-evidence` | SDG `OK`；图可用；`sdgNodeCount` 与 SDG 节点数一致；`sdgStatus=OK`；notes 明确“仅证据”；求值结果正确 |

---

## 6. 构建验证

```
kbox-core (--release 8, 260 个源文件)   OK (累计 662 个 class)
kbox-agent / kbox-gui / kbox-cli        OK (累计 695 个 class)
dist/kboxObfuscatorb3.jar               4,914,654 bytes
jar 内 com/kbox/isr/**                  206 个 class
  其中 com/kbox/isr/graph/**            44 个 class
```

`build.ps1` 未被修改。构建噪声与 P1–P4 相同：既有类使用 ASM 已废弃 API，javac 在 stderr 输出“已过时的 API”注释，`$ErrorActionPreference='Stop'` 会把它当作终止错误，因此在**调用侧**包装（吞掉 javac stderr、保留退出码）完成验证。该问题与 P5 无关。

---

## 7. 已知限制（如实）

| 限制 | 影响 | 后续 |
|---|---|---|
| 不执行字段 / 数组 / 对象创建 / 方法调用 | 含这些指令的方法在对应 BCI 返回 `UNSUPPORTED` | P6 JSIL 对象互操作；P8 JVM Bridge 回退 |
| 不执行 `JSR/RET` | legacy 子程序方法可装载并记录 note，但遇到即 `UNSUPPORTED` | 仅 P8 回退 |
| 默认无类层次 | 引用类型异常只能精确匹配或 any；子类派发需显式 `TypeResolver` | P9 能力矩阵 / P11 验证 |
| 引用仅支持 null 与 token | 不能创建对象、不能读写字段、不能比较真实身份 | P6 |
| 不做类初始化 / 同步 / 监视器 | `NEW`、`MONITORENTER` 等均不支持 | P8 |
| SDG 只作证据 | 执行是纯 CFG 驱动，不宣称 SDG 求值 | P9/P10 再决定是否使用 |
| trace/blockOrder 随步数增长 | 受 `maxSteps` 约束（默认 100000） | 可按需关闭 trace |
| 未接入管线 | 无管线阶段、无产物、无 CLI | P13 |

---

## 8. 状态标记

| 组件 | 状态 | 证据 |
|---|---|---|
| `com.kbox.isr.graph`（P5） | **UNIT_TESTED** | 107 断言 PASS；P1–P4 回归 PASS；全量构建通过；未接入管线 |
| P6 JSIL 对象互操作 | PLANNED | 尚未创建 `com.kbox.isr.jsil` |

---

## PHASE REPORT — P5

| 项 | 内容 |
|---|---|
| Phase ID | P5 — Graph Core |
| Implemented | 图装载与校验（块/边/BCI/跳转/handler/覆盖）、类型化执行状态与 `Value`、确定性 FIFO 调度、异常表派发（精确/any/可选子类 oracle）、图解释器（常量/局部变量/栈操作/整型与浮点算术/比较/分支/switch/返回/athrow/除零隐式异常） |
| Modified | 无既有源文件；`PROJECT-AUDIT.md` 仅更新 §10.2 与 §12 状态标记 |
| New Files | `isr/graph/{GraphLoader,ExecutionState,Scheduler,ExceptionDispatcher,GraphEvaluator}.java`、`isr/graph/IsrGraphSelfTest.java`；`isr-x/docs/GRAPH-CORE.md` |
| Build | `build.ps1` 全量通过：kbox-core 260 源文件 → 累计 695 class；fat jar 4,914,654 bytes；既有工程文件未改动 |
| Unit Test | `IsrGraphSelfTest`：PASS=107 FAIL=0（exit 0）；P1 124 / P2 237 / P3 67 / P4 75 回归 PASS |
| Integration Test | 未实施（P5 不接入管线，按阶段规范不创建集成点） |
| Semantic Validation | 与真实 JVM 差分验证：线性算术、分支、循环、tableswitch/lookupswitch、try/catch（精确/any/逃逸）、long/double、栈操作、实例方法；预算耗尽、不支持指令、NO_CODE、athrow null、异常派发矩阵、确定性 trace 均由真实断言验证 |
| Compatibility | `--release 8` 编译通过；未引入新依赖；未修改既有工程文件；ASM 9.10.1 |
| Known Limitations | 见 §7（无字段/数组/对象/调用、无 JSR/RET、默认无类层次、引用仅 token、SDG 仅证据、未接入管线） |
| Remaining Work | P6 JSIL 对象互操作；后续阶段按计划推进 |
| Next Phase Decision | **允许进入 P6（JSIL 对象互操作）**，待用户确认后开始；P5 未产生任何管线副作用 |

---

## 9. 兼容性与后续约束（留给 P6+）

1. `GraphEvaluator` 的“不支持即 `UNSUPPORTED`”是合同，不得改为静默跳过或猜测执行；P8 JVM Bridge 以该状态作为回退信号。
2. 任何新增指令支持必须同时补充差分测试（真实 JVM 真值），并在本文档 §3.3 更新支持子集。
3. 若 P6/P9 引入基于 SDG 的调度或求值，必须新增独立开关与证据字段，不得悄悄改变现有 CFG 驱动语义。
4. `GraphLoader` 的校验项是后续阶段的输入门槛；放宽任一校验必须先证明其安全性并记录状态变更。
