# ISR-X P2 — Multi-IR Semantic Foundation

> 阶段：P2（Multi-IR Semantic Foundation）
> 状态：**UNIT_TESTED**（237 条断言 PASS / 0 FAIL，全量构建通过；尚未接入管线，因此不宣称 INTEGRATION_TESTED / VERIFIED）
> 依赖方向：`com.kbox.isr.analysis` → `com.kbox.isr.frontend`（单向，不修改 P1 代码）
> 本阶段不新增任何“空壳”下游模块（Graph Core / JSIL / Native Core / Bridge 均未创建）。

---

## 1. 范围与产出

P2 的职责是把 P1 的**结构模型**（类/字段/方法/指令/BCI）提升为三套语义投影，并显式记录三套投影之间的**信息保留与丢失**：

| 投影 | 回答的问题 | 入口 |
|---|---|---|
| Control Flow Graph | 指令如何分块、有哪些控制流边、循环头在哪 | `cfg.ControlFlowGraph.build(IsrMethod)` |
| Type IR | 每个字段/方法/指令位置的运行时类型是什么，哪些引用可证非空 | `type.TypeIr.build(IsrClassFile)` |
| Effect IR | 方法按程序序产生了哪些可观察副作用，哪些同目标副作用有次序依赖 | `effect.EffectIr.build(IsrMethod)` |
| Identity IR | 哪里分配对象、对象是否可能逃逸、哪里依赖引用身份语义 | `identity.IdentityIr.build(IsrMethod, ControlFlowGraph)` |
| 信息保留 | 三套 IR 之间哪些信息被保留、哪些丢失、校验是否通过 | `IrPreservation` + `MultiIrLink` |

新增 22 个源文件（全部位于 `kbox-core/src/main/java/com/kbox/isr/analysis/`）：

```
analysis/
├── IrKind.java                  TYPE / EFFECT / IDENTITY
├── IrPreservation.java          信息保留记录（含 format()/isUsable()）
├── MultiIrLink.java             三套 IR 绑定 + 跨 IR 一致性校验 + 保留记录生成
├── IsrAnalysisSelfTest.java     P2 自测（12 组，无 JUnit）
├── cfg/
│   ├── CfgEdge.java             FALLTHROUGH / GOTO / CONDITIONAL_TAKEN / CONDITIONAL_NOT_TAKEN /
│   │                            SWITCH_CASE / SWITCH_DEFAULT / EXCEPTION
│   ├── BasicBlock.java          块（startBci / endBci 左闭右开 / 入边 / 出边 / 可达）
│   ├── ControlFlowGraph.java    leader 式分块 + 边 + BFS 可达 + 后向边/循环头 + 状态
│   └── Dominators.java          Cooper-Harvey-Kennedy 迭代 + RPO
├── type/
│   ├── IsrType.java             描述符解析（不抛异常）、槽位、数组维度、方法描述符
│   ├── Nullability.java         NON_NULL / NULL / UNKNOWN 与 join
│   ├── TypeIr.java              字段/方法类型 + 泛型签名分离 + 局部空值证据
│   └── TypeHierarchy.java       仅在已知类型集合内推演，三态结论
├── effect/
│   ├── SideEffectClass.java     NONE / HEAP_STATE / GLOBAL_STATE / SYNCHRONIZATION /
│   │                            EXCEPTION / IO / REFLECTION / CLASS_LOADING
│   ├── EffectKind.java          字段/静态字段读写、五种调用、分配、数组读写、
│   │                            THROW、MONITOR_ENTER/EXIT、CLASS_LITERAL_LOAD
│   ├── EffectSite.java          单个副作用点（BCI、源码行、owner/name/desc、启发式域、次序依赖）
│   └── EffectIr.java            按指令序构建副作用序列
└── identity/
    ├── EscapeState.java         NO_ESCAPE / ARG_ESCAPE / GLOBAL_ESCAPE / UNKNOWN
    ├── AllocationSite.java      分配点（种类、静态类型、所在块、逃逸状态、生命周期）
    ├── IdentityOperation.java   引用比较 / identityHashCode / IdentityHashMap /
    │                            强·软·弱·虚引用 / ReferenceQueue / monitorenter·exit
    ├── EscapeAnalysis.java      保守逃逸分析（发布汇点检测）
    ├── IdentityIr.java          分配点 + 身份操作 + 生命周期
    └── AliasAnalysis.java       Origin 推导与 MUST/MAY/MUST_NOT/UNKNOWN 别名结论
```

---

## 2. Control Flow Graph

### 2.1 分块（leader 式）

块起点集合：

1. 方法首指令；
2. 所有跳转/switch 的目标 BCI；
3. 条件跳转、`GOTO`、`switch` 之后的**下一条**指令；
4. `RETURN` / `ATHROW` 之后的下一条指令（若有）；
5. 异常处理器入口；
6. try 区间的 start / end 边界。

因此“跳转目标落在块中间”不会发生；每块满足 `startBci < endBci`，且块内指令连续。

### 2.2 边

| 边 | 产生条件 |
|---|---|
| `FALLTHROUGH` | 顺序执行进入下一块 |
| `GOTO` / `CONDITIONAL_TAKEN` / `CONDITIONAL_NOT_TAKEN` | 跳转指令（`JSR` 归类为 `GOTO`） |
| `SWITCH_CASE` / `SWITCH_DEFAULT` | `tableswitch` / `lookupswitch`（携带 `switchKey`） |
| `EXCEPTION` | 异常表项：源块与 `[start,end)` 有交集且覆盖到跳转点即连边，携带 `exceptionType`、`tryStartBci`、`tryEndBci`、`wholeBlockProtected` |

边按 `dedupeKey()` 去重（同一源、目标、种类、switchKey、异常类型只保留一条）。

### 2.3 状态与降级

`ControlFlowGraph.Status`：

| 状态 | 含义 |
|---|---|
| `OK` | 分块覆盖全部指令，边结构自洽 |
| `NO_CODE` | 抽象/native 方法，无指令 |
| `LEGACY_SUBROUTINE` | 存在 `JSR`/`RET`，图仍生成但明确记录限制 |
| `INEXACT_BCI` | P1 未给出精确 BCI（`isBciExact=false`），图不可作为语义依据 |
| `INCONSISTENT` | 块覆盖存在空洞/重叠，必须视为失败 |

`build()` **从不抛异常**：失败信息进入 `getProblems()`，调用方用 `isUsable()` 判断。

### 2.4 可达性与支配

- 可达性：从 BCI 0 起 BFS；`BasicBlock.isReachable()`、`getReachableBlockCount()`。
- 后向边：目标 RPO/BCI 不大于源的边；其目标登记为循环头（`hasLoop()` / `getLoopHeaderBlockIds()`）。
- 支配：`Dominators.compute(cfg)`，按 RPO 逆序迭代求 idom，`dominates(a,b)` 语义为“a 支配 b（含 a==b）”，`getReachableBlockCount()` 仅供健全性检查。
- 异常边参与可达性与支配计算（handler 被视为可达节点的后继）。

---

## 3. Type IR

### 3.1 `IsrType`

- `parse(String)` **不抛异常**：非法描述符 → `Sort.UNKNOWN` 并保留原始文本（区分“未知”与“缺失”）。
- 槽位：`long`/`double` 为 2，`void` 为 0，其余为 1。
- 数组：`getComponentType()` 返回**降一维**的类型（`[[I` → `[I` → `I`），`getDimensions()` 递归累加。
- `parseMethodDescriptor`：返回 `MethodDescriptor{getParameterTypes, getReturnType, isValid, getParameterSlots}`；参数中的 `V`、未闭合的 `L...;`、缺少返回描述符都判 `isValid=false`。

### 3.2 `TypeIr`

- `FieldType`：擦除后的 `IsrType` + **原样保留的泛型签名字符串**。两者严格分离：`getType()` 永远返回 JVM 描述符语义，`getGenericSignature()` 是源码级信息，不参与任何类型推演。
- `MethodType`：参数/返回的擦除类型 + 泛型签名 + `NullabilityEvidence`。
- 空值证据（方法局部，按 BCI 记录）：
  - `ACONST_NULL` → `NULL`
  - `NEW` / `NEWARRAY` / `ANEWARRAY` / `MULTIANEWARRAY` → `NON_NULL("fresh allocation")`
  - `LDC`（String 或 `asm.Type`）→ `NON_NULL("constant reference")`
  - `ALOAD` / `GETFIELD` / `CHECKCAST` / 引用返回的调用 → `UNKNOWN`
- `Nullability.join`：相同事实保持，不同事实 → `UNKNOWN`（不做乐观合并）。
- `getUnknownTypeCount()` 统计无法解析的描述符，供信息保留记录使用。

### 3.3 `TypeHierarchy`

仅在**已知类型集合**（当前 `MultiIrLink` 只加入被分析类自身）内推演：

| 结论 | 条件 |
|---|---|
| `SUBTYPE` | 沿已知父类/接口链可达目标 |
| `NOT_SUBTYPE` | 遍历完整结束仍未到达（所有父类都已知） |
| `UNKNOWN` | 遇到集合外的类型（外部父类） |

`java/lang/Object` 作为根；`Builder.getSuperName(t)` 对被分析类返回其父类名。

---

## 4. Effect IR

### 4.1 分类

`EffectKind` 自带默认 `SideEffectClass`：

| Kind | 默认副作用类 |
|---|---|
| `FIELD_READ` / `ARRAY_READ` | `HEAP_STATE` |
| `FIELD_WRITE` / `ARRAY_WRITE` | `HEAP_STATE`（写） |
| `STATIC_FIELD_READ` | `GLOBAL_STATE` |
| `STATIC_FIELD_WRITE` | `GLOBAL_STATE`（写） |
| `VIRTUAL_CALL` / `SPECIAL_CALL` / `STATIC_CALL` / `INTERFACE_CALL` / `DYNAMIC_CALL` | `GLOBAL_STATE` |
| `ALLOCATION` | `HEAP_STATE` |
| `THROW` | `EXCEPTION` |
| `MONITOR_ENTER` / `MONITOR_EXIT` | `SYNCHRONIZATION` |
| `CLASS_LITERAL_LOAD` | `CLASS_LOADING` |

### 4.2 启发式域

`EffectSite.HeuristicDomain`：`NONE` / `REFLECTION` / `METHOD_HANDLE` / `IO` / `SERIALIZATION` / `CLASS_LOADING`。
owner 映射：`java/io|java/nio|java/net` → `IO`；`ObjectInput(Output)Stream` → `SERIALIZATION`；`java/lang/reflect` → `REFLECTION`；`java/lang/invoke` → `METHOD_HANDLE`；`ClassLoader` / `Class.forName` → `CLASS_LOADING`。
存在启发式域时 `getSideEffectClass()` 以域为准（例如 `PrintStream.println` → `IO`）。

### 4.3 次序依赖

同一目标上的副作用按程序序连成链，记录在 `EffectSite.getOrderingDependencies()`（保存前驱 site id）：

| 目标 | 次序键 |
|---|---|
| 实例字段 | `instance:<owner>.<name>` |
| 静态字段 | `static:<owner>.<name>` |
| monitor | `monitor` |

### 4.4 明确限制

- `LDC` 只有在常量是 `asm.Type`（类字面量）时才产生 `CLASS_LITERAL_LOAD`，字符串/数字常量不算副作用（实现中已过滤，避免把普通常量误判为副作用）。
- 仅凭字节码无法识别 `volatile` 语义、`native` 实现、JNI 副作用；这些调用一律按 `GLOBAL_STATE` 保守记录。
- 不建模 checked/unchecked 异常差异：`mayThrow` / `getImplicitExceptions()` 来自 P1 指令模型，而非语言层异常传播。

---

## 5. Identity IR

### 5.1 分配点

`AllocationSite`：`Kind{OBJECT, PRIMITIVE_ARRAY, REFERENCE_ARRAY, MULTI_ARRAY}`、`bci`、`blockId`、静态类型、`EscapeState`、`LifetimeScope{BLOCK, METHOD, UNKNOWN}`。

生命周期推导：`NO_ESCAPE` 且分配与全部使用位于同块 → `BLOCK`；`NO_ESCAPE` 但跨块 → `METHOD`；其余 → `UNKNOWN`。

### 5.2 逃逸分析（保守、可靠优先）

`EscapeAnalysis` 检出“发布汇点”：`PUTFIELD`、`PUTSTATIC`、`AASTORE`、`ARETURN`、`ATHROW`、五种 `INVOKE*`。

- 存在任一发布汇点 → 该方法内全部分配点为 `UNKNOWN`；
- 不存在发布汇点 → 全部分配点为 `NO_ESCAPE`（方法内无任何把引用交给外部/堆的方式）。

因此 P2 **只产生 `NO_ESCAPE` / `UNKNOWN`**，`ARG_ESCAPE` / `GLOBAL_ESCAPE` 已定义但不会被 P2 赋值（如实标注，不虚报能力）。
构造器 `<init>` 被视为发布汇点（`this` 通过参数传出），这是 sound 但偏保守的选择。

### 5.3 身份操作

`IdentityOperation.Kind`：`REFERENCE_COMPARE`（`IF_ACMPEQ/NE`）、`IDENTITY_HASH_CODE`、`IDENTITY_MAP`、`REFERENCE_OBJECT`、`WEAK_REFERENCE`、`SOFT_REFERENCE`、`PHANTOM_REFERENCE`、`REFERENCE_QUEUE`、`MONITOR_ENTER`、`MONITOR_EXIT`。
`IdentityIr.isIdentitySensitive()` 表示方法内是否有任何身份相关操作；`findOperation(bci)` 支持按 BCI 查询。

### 5.4 别名分析

`AliasAnalysis.referenceOf(method, insn)` 推导 `Origin`：`ALLOCATION` / `PARAMETER` / `STATIC_FIELD` / `INSTANCE_FIELD` / `ARRAY_ELEMENT` / `CONSTANT` / `NULL` / `UNKNOWN`；参数槽位按方法描述符计算（`this` 占 slot 0）。

`mayAlias(a, b)` 只在能证明时给强结论：

| 组合 | 结论 |
|---|---|
| 同一 site | `MUST_ALIAS` |
| 两个不同新鲜分配 | `MUST_NOT_ALIAS` |
| 新鲜分配 vs `NULL` | `MUST_NOT_ALIAS` |
| `CONSTANT` vs 其它常量 / `NULL` vs `NULL` | `MUST_NOT_ALIAS` / `MUST_ALIAS`（按值） |
| 可能为 null 的引用 vs `NULL` | `MAY_ALIAS` |
| 新鲜分配 vs 参数/字段/数组元素 | `UNKNOWN`（参数局部槽可被覆盖，不做乐观判断） |
| 其余无法判定 | `UNKNOWN` |

P2 **不做 points-to**：不推导“两个参数是否指向同一对象”，也不做字段敏感分析。

---

## 6. 信息保留记录（`IrPreservation`）

字段：`inputIr`、`outputIr`、`scope`（方法键，如 `run([Ljava/lang/Object;)V`）、`preservedInformation`、`lostInformation`、`additionalMetadata`、`validationResult`。
`Status{PRESERVED, PARTIAL, FAILED}`，`format()` 输出单行可读摘要，`isUsable()` 仅 `FAILED` 为 false。

每个方法生成 3 条记录：

| 方向 | 保留 | 丢失 | 状态规则 |
|---|---|---|---|
| TYPE → EFFECT | 擦除后的参数/返回/字段描述符；副作用点原样保留 owner/name/descriptor | 无法解析的描述符（类级统计） | 无 UNKNOWN 描述符 → `PRESERVED`，否则 `PARTIAL` |
| TYPE → IDENTITY | 每个分配点的静态类型；身份操作按符号 owner 记录 | 参数/字段值的动态类型（无 points-to）；无关注解别名 | 无分配点 → `PRESERVED`，否则 `PARTIAL` |
| EFFECT → IDENTITY | 精确 BCI 共享程序序；身份相关调用与 monitor 本身是 effect site | 堆 points-to 与别名驱动的副作用次序 | 跨 IR 校验无问题 → `PRESERVED`，否则 `FAILED` |

### 6.1 跨 IR 一致性校验（`MultiIrLink`）

对每个方法：

1. 每个 `EffectSite.bci` 必须是真实指令 BCI；
2. 每个 `AllocationSite` 必须有同 BCI 的 `EffectKind.ALLOCATION` effect site；
3. 除 `REFERENCE_COMPARE`（纯比较，不产生副作用）外，每个 `IdentityOperation` 必须有对应 effect site；
4. 有代码的方法：CFG 不得为 `INEXACT_BCI` / `INCONSISTENT`；且 `isUsable()` 时块内指令总数必须等于方法指令数；
5. 类级：`TypeIr` 方法类型数必须等于前端方法数。

问题不修复、不隐藏，写入 `getConsistencyProblems()`；`isConsistent()` 与 `getFailedRecordCount()` 供上层门禁使用。

---

## 7. 测试证据（真实运行）

入口：`com.kbox.isr.analysis.IsrAnalysisSelfTest`（main + `[PASS]/[FAIL]` 计数，失败 `System.exit(1)`）。

```
ISR-X P2 SelfTest: PASS=237 FAIL=0     (exit 0)
ISR-X P1 SelfTest: PASS=124 FAIL=0     (exit 0, 回归确认 P2 未破坏 P1)
```

12 组用例：

| 用例 | 关键断言 |
|---|---|
| `type-descriptors` | 槽位、数组维度/降维组件、非法描述符降级、方法描述符参数槽位 |
| `cfg-linear` | 单块、无出边、覆盖率 100%、entry 支配自身 |
| `cfg-branch-switch-loop` | 8 块、1 条 taken + 1 条 not-taken、2 条 switch case、1 条 default、3 条 goto、后向边导致 `hasLoop()`、entry 支配全部块、BCI 映射边界 |
| `cfg-try-catch` | 1 条 `EXCEPTION` 边、handler 类型、整块受保护、边指向 handler 块、try 起点保留 |
| `cfg-legacy` | `JSR/RET` → `LEGACY_SUBROUTINE`，图仍可用且记录限制 |
| `type-ir` | 泛型签名与擦除类型分离、`NEW`/`ACONST_NULL` 空值证据、`join` 矛盾 → UNKNOWN |
| `type-hierarchy` | 已知集合内 `SUBTYPE`/`NOT_SUBTYPE`，外部父类 → `UNKNOWN` |
| `effect-ir` | 定点 14 个 site：3 分配 / 3 构造调用 / 1 静态调用 / 1 虚调用 / 1 数组读 / 1 静态读 / 2 静态写 / 1 enter / 1 exit；`println` 启发式为 `IO`；两次静态写形成次序依赖 |
| `identity-ir` | 6 个身份操作、发布汇点 → 全部 `UNKNOWN`、局部数组 `NO_ESCAPE` + 跨块 `METHOD` 生命周期 |
| `alias-analysis` | 同点 `MUST_ALIAS`、双新鲜分配 `MUST_NOT_ALIAS`、null 组合、参数 `UNKNOWN` |
| `multi-ir-link` | 3 条记录/方法、0 失败记录、EFFECT/IDENTITY 分配数一致、无一致性问题 |
| `javac-class` | 对测试类自身（真实 javac 产物）：37 个方法全部建 CFG 且全块可达、1400 个 effect site、173 个分配点、44 个身份操作、0 一致性问题 |

测试输入 = ASM 运行时生成类 + 真实 javac 编译类（测试类自身），不依赖预构建产物。

---

## 8. 构建验证

```
kbox-core (--release 8, 242 个源文件)  OK (563 class)
kbox-agent / kbox-gui / kbox-cli        OK
dist/kboxObfuscatorb3.jar               4,769,697 bytes
jar 内 com/kbox/isr/**                  107 个 class
```

已知环境噪声（与 P2 无关，P1 阶段已存在）：`kbox-core` 中的 `KotlinMetadataFixer` / `NameObfuscator` / `Packager` 使用 ASM 已废弃 API，javac 在**stderr** 输出“某些文件使用了或覆盖了已过时的 API”注释；`build.ps1` 设置了 `$ErrorActionPreference='Stop'`，PowerShell 5.1 会把该 stderr 当作终止错误。本次验证通过调用侧包装（吞掉 javac stderr、保留退出码）完成构建，**未修改 `build.ps1`**。建议后续把 `2>&1 | Out-Null` 之外的处理固化到脚本（属独立构建健壮性议题，不在 P2 范围）。

---

## 9. 已知限制（如实）

| 限制 | 影响 | 后续 |
|---|---|---|
| 无类路径解析 | `TypeHierarchy` 对外部类型只能答 `UNKNOWN` | P3 SDG 引入类集合输入 |
| 无 points-to | 别名分析只在新鲜性/常量/null 上给强结论 | P3/P4 |
| 逃逸只到 `NO_ESCAPE`/`UNKNOWN` | 不能证明参数逃逸或全局逃逸 | P4（合同层可按需细化） |
| Effect 启发式 | `volatile`、`native`、JNI 副作用不可见 | P7 Native Core |
| 异常边按“try 与块相交”连边 | 精确到指令级异常路径需后续数据流 | P3 |
| 未做数据流（reachable def-use） | P2 不提供定值到达/活跃性 | P3 前置 |

---

## 10. 状态标记

| 组件 | 状态 | 证据 |
|---|---|---|
| `analysis.cfg`（CFG + Dominators） | UNIT_TESTED | 5 组 CFG 用例 + javac 类 37 方法全块可达 |
| `analysis.type`（Type IR / nullability / hierarchy） | UNIT_TESTED | 3 组用例 + 定点断言 |
| `analysis.effect`（Effect IR） | UNIT_TESTED | 14 site 定点 + 启发式域 + 次序依赖 |
| `analysis.identity`（Identity IR / escape / alias） | UNIT_TESTED | 3 组用例 + 保守逃逸/别名断言 |
| `analysis.MultiIrLink` + `IrPreservation` | UNIT_TESTED | 跨 IR 校验 0 问题，生成类与 javac 类双路径 |
| 管线接入 / 运行时 | PLANNED | P13 |

**Next Phase Decision**：P2 的产出已满足 P3 的输入前提（精确 BCI + 分块 CFG + 支配树 + 三套 IR + 保留记录），允许进入 **P3 — Semantic Dependency Graph**。
