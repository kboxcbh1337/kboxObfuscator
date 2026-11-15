# ISR-X — PHASE 0 PROJECT AUDIT

> 审计方式：只读文件枚举 + 源码阅读 + 实际构建产物/时间戳核对。本文只陈述已由文件或命令输出确认的事实。
> 审计日期：2026-11-07
> 审计对象：`d:\kboxobf` 下的真实 kboxObf 工程

---

## 0. 结论摘要

| 项 | 结论 |
|---|---|
| 真实工程根 | `d:\kboxobf\高级先行版源码`（git 仓库，HEAD `28a4181` v3.0.3；`dist\kboxObfuscatorb3.jar`） |
| 根目录 `d:\kboxobf\kbox-*` | 2026-09-18 旧快照，非活动工程（无 `com.kbox.kx`，`ProtectionPipeline` 为 24 阶段旧版） |
| 构建系统 | `build.ps1` + `javac`（Maven 仅声明，不参与构建）；`python jarpack.py` 打包 fat jar |
| Java 目标 | `kbox-core`/`kbox-cli`/`kbox-agent` = `--release 8`；`kbox-gui` = `--release 17` |
| 唯一第三方字节码库 | ASM 9.10.1（asm / asm-tree / asm-analysis / asm-commons / asm-util） |
| 现有分析能力 | 类级引用图、反射扫描、BasicBlock 切分（Flattener 内联）、ASM `Analyzer` 栈帧、`CheckClassAdapter` 校验 |
| 缺失能力 | 显式 CFG 模型、支配树、SSA、类型格、Effect IR、Identity IR、SDG、语义合同、独立执行后端 |
| ISR-X 落点 | 源码放 `kbox-core/src/main/java/com/kbox/isr/**`（与 KX 同一集成模式），文档放 `isr-x/docs/` |
| 构建脚本改动 | P1 不需要；单次 `javac` 单元已包含全部源码 |

---

## 1. 证据来源

| 编号 | 证据 | 形式 |
|---|---|---|
| E1 | 目录枚举与文件计数 | `Get-ChildItem -Recurse` |
| E2 | `高级先行版源码\pom.xml`、`build.ps1`、`BUILD.md` | 文件内容 |
| E3 | `ProtectionPipeline.java`（88,625 B，2026-11-01 22:11） | 源码 |
| E4 | 根 `kbox-core\...\ProtectionPipeline.java`（62,749 B，2026-09-18 17:50） | 源码 + 时间戳 |
| E5 | `git rev-parse` / `git log -1` | `28a4181 release: v3.0.3 ...` |
| E6 | `dist\kboxObfuscatorb3.jar`、`kboxObfuscator-3.0.4.jar` | 文件存在 |
| E7 | `com\kbox\kx\**` 19 个源文件 + `KxSelfTest` | 源码 |
| E8 | `ProtectionPipeline.java` L1105–L1113（KX 插入点）、L1179–L1228（接入层） | 源码 |
| E9 | `Flattener.java` L218–L245（leader + `Analyzer<BasicValue>`） | 源码 |
| E10 | `KX-Integration-Environment-Report.md` 第 2–7 节 | 文档（已与源码核对） |

---

## 2. 真实工程定位

`d:\kboxobf` 根下同时存在两套 `kbox-core`：

| 位置 | 规模 | 最后修改 | 判定 |
|---|---|---|---|
| `高级先行版源码\kbox-core` | 185 个 `.java`（core 155 + runtime 30） | 2026-11-01 | **活动工程** |
| `kbox-core`（根） | 119 个 `.java`，无 `com.kbox.kx` | 2026-09-18 | 旧快照，不参与构建 |

依据：
1. 只有 `高级先行版源码` 是 git 仓库（HEAD v3.0.3）。
2. `build.ps1` 只存在于 `高级先行版源码`，其产物路径为 `dist\kboxObfuscatorb3.jar`。
3. 根 `pom.xml` 声明的 5 个模块中 `kbox-core` 版本为旧结构，且缺少活动工程已有的 `aeg`、`kx`、`sedvx`、`shield`、`otp` 等包。

**因此 ISR-X 只在 `高级先行版源码` 内实施；根目录旧树不改动。**

---

## 3. 物理结构与构建

### 3.1 模块

| 模块 | 源文件数 | 角色 |
|---|---:|---|
| `kbox-core` | 185 | 混淆引擎 + 运行时（注入受保护产物） |
| `kbox-cli` | 3 | `ProtectorCli` / 许可证工具 |
| `kbox-gui` | 2 | Swing 界面（`--release 17`） |
| `kbox-agent` | 5 | AEG Java Agent 引导 |
| `kbox-maven-plugin` | 1 | Maven Mojo（声明性质） |
| `kbox-shield` | 0 | 目录存在，PE 壳实现实际在 `core/shield` |

`kbox-core` 子包规模（活动工程）：`shield` 30、`obfu` 16、`analysis` 10、`bfvm` 8、`jnic` 8、`aeg` 7、`packaging` 7、`silentshield` 7、`controlflow` 6、`name` 6、`stringenc` 6、`sedvx` 6、`vmp` 6、`config` 5、`reflection` 4、`resource` 4、`kx` 19、`runtime` 30。

### 3.2 构建链

- 入口：`powershell -ExecutionPolicy Bypass -File .\build.ps1`
- 编译：`javac -encoding UTF-8 --release <8|17> -nowarn -d <临时classes> -cp <依赖>`，**逐模块按依赖顺序**：`kbox-core` → `kbox-agent` → `kbox-gui` → `kbox-cli`。
- 打包：`python jarpack.py` → `dist\kboxObfuscatorb3.jar`（fat jar）。
- **没有 Gradle、没有 JUnit/TestNG、没有 JSON 库**；现有“测试”载体是 `public static void main` 自检类（如 `com.kbox.kx.KxSelfTest`）与 `tools/allmax/fixtures`。
- `pom.xml` 使用 `maven.compiler.release=8`，ASM 9.10.1。

**对 ISR-X 的含义**：新增源码只要放进 `kbox-core/src/main/java`，`build.ps1` 自动编译进 fat jar；不需要修改构建脚本，也不引入任何新依赖。测试必须采用 `main` 自检类，不能用 JUnit。

---

## 4. 现有能力矩阵（实测）

| 能力 | 位置 | 真实性评估 |
|---|---|---|
| ClassFile 解析 | ASM `ClassReader` / `ClassNode`（`DependencyAnalyzer` 等） | ✅ 成熟；**未知 Attribute 默认被 ASM 丢弃** |
| jar 级依赖图 | `analysis/ClassGraph` + `DependencyAnalyzer` | ✅ 引用/继承/keep-set/原字节 |
| 反射目标扫描 | `analysis/ReflectionScanner` | ✅ 含 `Analyzer` 栈帧追踪字符串流 |
| 类/成员重命名 | `name/NameObfuscator` | ✅ |
| 字符串加密 | `stringenc/*`（AES-256-CTR + KBNL） | ✅ |
| 控制流 | `controlflow/ControlFlowObfuscator`、`AntiDecompiler`、`ExceptionJumpObfuscator` | ✅ 指令级变换 + `CheckClassAdapter` 自检 |
| 基本块切分 | `controlflow/Flattener` L218–L245 | 🟡 **仅方法内局部 leader 列表，不是可复用 CFG 模型** |
| 栈帧/栈深度 | ASM `Analyzer<BasicValue>` | 🟡 仅用于局部变换自检，未形成数据流框架 |
| 字节码校验 | `CheckClassAdapter`（24 处引用） | ✅ 结构 + 数据流校验 |
| VMP | `vmp/VmpTranslator`、`VmpOp` | ✅ 自研栈式指令流 → `byte[]`，不支持 opcode 直接回退 |
| JNIC | `jnic/*` | ✅ C 翻译 + 原生编译 + 打包 |
| BFVM / Brainfuck | `bfvm/*`、`brainfuck/*` | ✅ |
| 原生 PE 壳（x64 IR/VM） | `shield/*`（`Ir`、`IrLiveness`、`VmEngine`） | ✅ 面向 x64，与 Java 语义无关 |
| KRYPTON-X | `kx/*` 19 文件 | ✅ 独立配置/兼容门禁/IR/语义校验/grain/状态注册 |
| 自检框架 | `kx/KxSelfTest.java`（`main` + pass/fail 计数） | ✅ 可复用的测试范式 |

### 4.1 KX 集成模式（ISR-X 将沿用）

- 配置：`ProtectionConfig` + `ConfigLoader` 读取 `kryptonX.*`（`ConfigLoader` L224–L242）。
- 管线：`ProtectionPipeline.countStages()` L119 计一阶段；`run()` L1110–L1113 在“资源混淆之后、原生库打包/打包之前”调用 `runKryptonX`。
- 产物：写入 `workDir/kx/`，再由管线放进 `graph.getResources()` → `META-INF/kbox/kx/`。
- CLI：`ProtectorCli` 的 `--kx*` 参数（L88–L141、L322–L327、L602–L627）。
- 状态：`KxStatus` 枚举 + `KxRegistry` 证据注册表。

ISR-X 将复用同一套“配置 → 管线阶段 → 资源注入 → CLI”接入方式，但**不依赖 KX 的任何类**（避免两个引擎互相耦合）。

---

## 5. 缺失基础设施（ISR-X 必须自建）

1. **可复用的方法级 CFG 模型**：现有 `Flattener` 的 leader 列表是局部的、不可查询的；无前驱/后继表、无异常边。
2. **支配关系 / 支配树**：全工程无实现。
3. **SSA / 类型格 / 类型推断**：无；`KxSemanticAnalysis` 只校验栈槽位深度。
4. **Effect IR**：无副作用分类模型。
5. **Identity IR**：无对象身份/别名/逃逸分析。
6. **SDG**：无节点/边模型、无序列化、无验证器。
7. **Semantic Preservation Contract**：无摘要、无合同、无回退决策记录。
8. **独立执行后端**：`VmpInterpreter` 是 VMP 专用解释器；无 SDG 求值器，无 Native Core 的 Java 语义 ABI。
9. **JSIL 对象互操作**：无跨边界身份/弱引用/同步语义层。
10. **JVM Bridge**：现有回退是“某变换失败就保留原方法”，没有统一 Bridge API 与异常语义保证。
11. **执行规划器**：无后端选择/能力矩阵/可审计决策日志。
12. **验证框架 V1–V5**：无差分执行、无对象兼容测试集、无安全评估证据框架。
13. **未知 Attribute 保留**：ASM 默认丢弃；工程内无原始属性扫描器。

---

## 6. 可复用组件

| 组件 | 复用方式 |
|---|---|
| ASM 9.10.1（`ClassReader`/`ClassNode`/`ClassWriter`/`Analyzer`/`CheckClassAdapter`） | ISR-X Frontend 的字节码树与校验底座；**不重复实现成熟解析器** |
| `DependencyAnalyzer` / `ClassGraph` | ISR-X 分析阶段的类集合与原始字节来源 |
| `ParallelClassProcessor` | 后续 IR/SDG 构建的并行骨架 |
| `KBoxLog` | 统一日志/阶段/进度 |
| `ProtectionConfig` + `ConfigLoader` | 新增 `isr.*` 键空间 |
| `KxModule` 的“validate → apply → 报告 → 状态注册”模式 | ISR-X `IsrModule` 的接口形状（独立实现，不继承） |
| `KxSelfTest` 的 `main` 自检范式 | ISR-X 测试载体（无 JUnit） |
| `Packager` 的资源注入 | `META-INF/kbox/isr/**` 产物落盘 |
| `com.kbox.runtime.NativeLoader` | P7 Native Core 的库加载与符号注册 |

---

## 7. 依赖关系（现状）

```
kbox-cli ──> kbox-core ──> ASM / kotlinx-metadata / kotlin-stdlib
kbox-gui ──> kbox-core
kbox-agent（独立，--release 8；作为资源内嵌）
kbox-core.internal:
  ProtectionPipeline ──> analysis / controlflow / stringenc / vmp / jnic /
                         name / resource / packaging / kx / aeg / shield
  runtime（注入产物侧） ──> 仅 JDK（不依赖 core）
```

无循环依赖；`com.kbox.runtime` 不引用 `com.kbox.core`（受保护产物侧必须自包含）。

**ISR-X 新增依赖方向（计划）**：

```
com.kbox.isr.frontend  ──> ASM
com.kbox.isr.analysis  ──> isr.frontend
com.kbox.isr.sdg       ──> isr.analysis
com.kbox.isr.contract  ──> isr.sdg + isr.analysis
com.kbox.isr.runtime*  ──> （仅 JDK；受保护产物侧）
com.kbox.core.ProtectionPipeline ──> com.kbox.isr.integration（后续阶段）
```

---

## 8. 集成风险

| 风险 | 说明 | 缓解 |
|---|---|---|
| R1 单一 javac 编译单元 | 没有模块化构建，包边界即模块边界 | ISR-X 按包分层，禁止反向 import；文档记录依赖方向 |
| R2 Java 8 目标 | `kbox-core` 以 `--release 8` 编译 | ISR-X 源码禁用 Java 9+ API（无 `var`、无 `List.of`、无 `Module` API 反射） |
| R3 无 JUnit | 无法用标准测试框架 | 采用 `IsrSelfTest.main` + 退出码；真实断言 |
| R4 ASM 丢弃未知 Attribute | 语义保真风险 | 自建原始 class 文件扫描器，捕获并记录未知 Attribute |
| R5 现有混淆会破坏原始语义结构 | 重命名/平坦化后 CFG 不再等价于源码结构 | ISR-X 分析在“变换前”阶段执行；合同记录输入/输出摘要 |
| R6 VMP/JNIC/ISR 组合顺序 | 三类保护互相改写方法体 | 后续阶段定义变换顺序约束 + 每次变换后重验合同 |
| R7 自混淆（引擎保护自身） | `ProtectionPipeline` 检测 `selfObfuscation` 并关闭类加密/资源改名 | ISR-X 默认不参与自混淆模式；配置显式拒绝 |
| R8 大工程内存 | allMax 需要 `-Xmx8G` | ISR-X 分析必须支持按类并行与可丢弃缓存 |
| R9 类版本上限 | ASM 9.10.1 支持到 Java 25（major 69） | 版本门禁：>69 明确拒绝，不做静默降级 |
| R10 反射门 fail-closed | 已有 `ReflectionGateInjector` 误杀历史 | ISR-X 运行时代码加入豁免命名空间（后续阶段） |

---

## 9. 推荐集成架构（结合现有工程）

### 9.1 位置决策

ISR-X 的逻辑模块以实现为边界，物理上放在 **`kbox-core/src/main/java/com/kbox/isr/`**：

```
com.kbox.isr
├── frontend/          P1  ClassFile Frontend（常量池/原始属性/指令模型/BCI/校验）
├── analysis/          P2  Type IR / Effect IR / Identity IR / alias / lifetime
├── sdg/               P3  Semantic Dependency Graph
├── contract/          P4  Semantic Preservation Contract
├── graph/             P5  Graph Core
├── jsil/              P6  JSIL 对象互操作
├── bridge/            P8  JVM Bridge
├── planner/           P9  Execution Planner
├── runtime/           P10 Runtime Coordinator
├── nativecore/        P7  Native Core 接口与受限实现
├── verification/      P11 V1–V5
├── integration/       P13 管线/CLI/配置接入
└── IsrSelfTest.java   P11 测试入口
```

理由：
1. `build.ps1` 对 `kbox-core` 递归编译，**零构建改动**即可进入 fat jar。
2. 与既有 `com.kbox.kx` 的集成模式一致，审查成本最低。
3. 不触碰根目录旧快照，不破坏任何现有模块。
4. 将来若拆成独立 Maven 模块，包结构可原样迁移。

文档放在 **`高级先行版源码/isr-x/docs/`**（与用户要求一致）。

### 9.2 管线接入点（P13 实施，P1 不接线）

```
Stage 4  analyze (DependencyAnalyzer)
Stage 5  reflection scan
>>> ISR-X Stage A: analyze/build IR + SDG + contract + plan（原始语义）
... 现有保护变换 ...
>>> ISR-X Stage B: apply planned protection + 合同复验（KX 之后、原生库打包之前）
Stage 14 packaging → META-INF/kbox/isr/**
```

顺序约束（后续阶段固化）：
- ISR-X 语义分析必须在重命名/平坦化/VMP 之前。
- ISR-X 执行后端选择必须在保护变换之后重新验证合同。
- 合同失败 → 该模块强制走 JVM Bridge，禁止配置绕过。

### 9.3 配置与 CLI（P13）

```
isr.enabled=false
isr.mode=traditional|semantic|hybrid
isr.backend=auto|graph|native|bridge
isr.verification=v1|v2|v3|v4
isr.fallback=bridge|reject
isr.experimental.*=false
```

CLI：`--isr`、`--isr-mode`、`--isr-backend`、`--isr-verify`、`--isr-strict`；
子命令 `isr analyze|build|verify|report` 以现有 `ProtectorCli` 参数分发方式实现（不引入新框架）。

---

## 10. 文件级修改计划

### 10.1 PHASE 1（本轮实施）

**新增（全部在 `kbox-core/src/main/java/com/kbox/isr/frontend/`）**

| 文件 | 内容 |
|---|---|
| `IsrClassFormatException.java` | 解析失败异常 |
| `IsrVersionSupport.java` | major version 门禁（45–69；已测 52/61/65/69） |
| `IsrAttributePolicy.java` | 未知 Attribute 策略：`PRESERVE`/`REJECT` |
| `IsrConstantPool.java` | 自研常量池解析（tag 1–20、long/double 双槽、modified UTF-8） |
| `IsrRawAttribute.java` | 原始 Attribute（name + bytes） |
| `IsrRawClass.java` | 原始 class 扫描结果（成员偏移、Code 偏移、未知属性） |
| `IsrRawClassScanner.java` | 独立 class 文件结构扫描器（不依赖 ASM 解析） |
| `IsrInstruction.java` | 统一指令模型（opcode/操作数/BCI/栈效果/控制流/隐式异常/源码行） |
| `IsrMethod.java` | 方法模型（指令、异常表、maxs、行号、局部变量） |
| `IsrField.java` | 字段模型 |
| `IsrClassFile.java` | 类模型（版本/常量池/成员/未知属性/元数据） |
| `IsrCodeScanner.java` | 原始 Code 字节的独立指令解码 + 与 ASM 指令序列交叉校验 |
| `IsrClassParser.java` | 门面：原始扫描 + ASM 树 + 指令模型构建 |
| `IsrValidationResult.java` | 结构化校验结果 |
| `IsrValidator.java` | 结构校验 + 数据流校验（`BasicVerifier`）+ 模型一致性 |
| `IsrSelfTest.java` | 真实断言测试与退出码 |

**新增文档**

- `isr-x/docs/PROJECT-AUDIT.md`（本文）
- `isr-x/docs/CLASSFILE-FRONTEND.md`

**修改**：P1 不改动任何现有文件。

### 10.2 后续阶段（计划，未实施）

| 阶段 | 主要新增文件 | 修改文件 |
|---|---|---|
| P2 ✅ 已完成 | `isr/analysis/{MultiIrLink,IrKind,IrPreservation,IsrAnalysisSelfTest}.java` + `analysis/{cfg,type,effect,identity}/`（共 22 文件） | 无 |
| P3 ✅ 已完成 | `isr/sdg/{SdgNode,SdgEdge,SdgGraph,SdgBuilder,SdgValidator,SdgSerializer,IsrSdgSelfTest}.java` + `analysis/cfg/PostDominators.java`（共 8 文件） | 无 |
| P4 ✅ 已完成 | `isr/contract/{SemanticDigest,SemanticContract,ContractValidator,IsrContractSelfTest}.java`（共 4 文件） | 无 |
| P5 ✅ 已完成 | `isr/graph/{GraphLoader,GraphEvaluator,ExecutionState,Scheduler,ExceptionDispatcher,IsrGraphSelfTest}.java`（共 6 文件） | 无 |
| P6 ✅ 已完成 | `isr/jsil/{ObjectIdentity,ReferenceRegistry,InteropResult,ArrayBridge,SyncBridge,IsrJsailSelfTest}.java`（共 6 文件） | 无 |
| P7 | `isr/nativecore/{NativeCoreApi,NativeCoreLoader,NativeCoreRuntime}.java` | `kbox-native-src` 新增 ABI（独立编译） |
| P8 | `isr/bridge/{JvmBridge,BridgeResult,BridgeException}.java` | 无 |
| P9 | `isr/planner/{ExecutionPlanner,BackendCapabilities,CompatibilityMatrix}.java` | 无 |
| P10 | `isr/runtime/{Coordinator,Lifecycle,Recovery}.java` | 无 |
| P11 | `isr/verification/v1..v5/*` | `IsrSelfTest` |
| P13 | `isr/integration/{IsrModule,IsrPipelineHook,IsrCli}.java` | `ProtectionConfig`、`ConfigLoader`、`ProtectionPipeline`、`ProtectorCli` |

---

## 11. P1 验收标准

必须全部满足，才允许进入 P2：

1. **解析完整性**：可解析 major 52/61/65/69 的 class，返回类名、父类、接口、字段、方法、访问标志、版本。
2. **常量池**：自研解析器条目数与 ASM `ClassReader.getItemCount()` 一致；long/double 双槽正确；modified UTF-8 正确解码；未知 tag 明确报错。
3. **未知 Attribute**：能够枚举并保留原始字节；`REJECT` 策略下明确失败；不允许静默丢弃。
4. **指令模型**：每条真实指令具备 opcode、mnemonic、BCI、操作数、栈前/栈后槽位、控制流类别、隐式异常、源码行。
5. **BCI 正确性**：自研 `IsrCodeScanner` 独立解码出的偏移流与 ASM 指令序列（归一化后）逐条一致，指令数量相同，标签 BCI 取“下一真实指令”并与异常表/行号表自洽；不一致必须降级为 `bciExact=false` 并告警。
6. **校验**：合法类 → 0 ERROR；损坏类/截断类 → 明确错误；栈深度与 `maxStack` 矛盾 → ERROR。
7. **版本门禁**：major > 69 → 明确拒绝。
8. **测试证据**：`IsrSelfTest` 实际运行，全部用例 PASS，退出码 0；失败必须如实退出 1。
9. **构建**：`javac --release 8` 编译通过（无 Java 9+ API）。
10. **不破坏现有工程**：不修改既有文件，`build.ps1` 全量构建仍通过。

---

## 12. 状态标记

| 组件 | 状态 |
|---|---|
| ISR-X 架构与集成方案 | DESIGNED |
| `com.kbox.isr.frontend` | UNIT_TESTED（124 断言 PASS，构建通过；P13 接入前不宣称 INTEGRATION_TESTED/VERIFIED） |
| `com.kbox.isr.analysis`（P2：CFG / Type / Effect / Identity / MultiIrLink） | UNIT_TESTED（237 断言 PASS，P1 回归 124 PASS，全量构建通过；见 `isr-x/docs/MULTI-IR.md`） |
| `com.kbox.isr.sdg`（P3：SDG / 后支配 / 校验 / 序列化） | UNIT_TESTED（67 断言 PASS，P1 124 / P2 237 回归 PASS，全量构建通过；未接入管线，见 `isr-x/docs/SEMANTIC-DEPENDENCY-GRAPH.md`） |
| `com.kbox.isr.contract`（P4：语义摘要 / 合同 / 校验） | UNIT_TESTED（75 断言 PASS，P1 124 / P2 237 / P3 67 回归 PASS，全量构建通过；未接入管线，见 `isr-x/docs/SEMANTIC-CONTRACT.md`） |
| `com.kbox.isr.graph`（P5：图装载 / 执行状态 / 调度 / 异常派发 / 解释器） | UNIT_TESTED（107 断言 PASS，P1 124 / P2 237 / P3 67 / P4 75 回归 PASS，全量构建通过；未接入管线，见 `isr-x/docs/GRAPH-CORE.md`） |
| `com.kbox.isr.jsil`（P6：对象身份 / 引用注册表 / 数组桥 / 同步桥） | UNIT_TESTED（209 断言 PASS，P1 124 / P2 237 / P3 67 / P4 75 / P5 107 回归 PASS，全量构建通过；未接入管线，见 `isr-x/docs/JSIL.md`） |
| Native Core / JVM Bridge | PLANNED |
| V1–V5 验证 | PLANNED |
| KX 既有能力 | 维持原状态，不受 ISR-X 影响 |
