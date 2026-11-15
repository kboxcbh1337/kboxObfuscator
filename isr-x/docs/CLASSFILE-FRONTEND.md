# ISR-X — P1 CLASSFILE FRONTEND

> 状态日期：2026-11-07
> 代码位置：`kbox-core/src/main/java/com/kbox/isr/frontend/`
> 构建方式：`build.ps1`（`javac --release 8`），无新增构建脚本改动
> 本文件只陈述已由代码或命令输出确认的事实；未验证内容明确标注。

---

## 1. 状态摘要

| 组件 | 状态 | 证据 |
|---|---|---|
| `IsrClassParser` / `IsrRawClassScanner` / `IsrCodeScanner` | UNIT_TESTED | `IsrSelfTest` 10 组共 124 条断言全部 PASS |
| `IsrConstantPool` | UNIT_TESTED | 条目数与 ASM 一致；long/double 双槽；modified UTF-8 |
| `IsrRawAttribute` + `IsrAttributePolicy` | UNIT_TESTED | class/field/method 三层未知属性保留；`REJECT` 明确失败 |
| `IsrInstruction`（统一指令模型） | UNIT_TESTED | opcode/BCI/栈前栈后/控制流类别/操作数/隐式异常 |
| `IsrValidator` | UNIT_TESTED | 结构校验 + `CheckClassAdapter.verify` |
| `IsrVersionSupport` | UNIT_TESTED | 52/61/65/69 解析通过；70 拒绝 |
| 全量工程构建 | VERIFIED（构建层面） | `build.ps1` 通过，220 源文件 / 504 class / jar 4,682,470 B |
| P2 多 IR | PLANNED | 未开始 |

“UNIT_TESTED”仅表示自测通过；尚未完成 `INTEGRATION_TESTED`（P13 管线接入）与 `VERIFIED`（跨 JDK 真实项目矩阵）。

---

## 2. 文件清单

| 文件 | 职责 |
|---|---|
| `IsrClassFormatException.java` | 受检异常，强制调用方在“跳过类”与“构建失败”之间显式选择 |
| `IsrVersionSupport.java` | 版本门禁 45–69；`TESTED={52,61,65,69}`；`UNSUPPORTED/CONDITIONAL/TESTED` |
| `IsrConstantPool.java` | 独立常量池解析（tag 1–20），`utf8(int)`、`entries()`、`get(int)` |
| `IsrRawAttribute.java` | 未知属性原始负载（`getData()` 返回拷贝） |
| `IsrAttributePolicy.java` | `PRESERVE`（默认，保留并告警）/ `REJECT`（构建失败） |
| `IsrRawClass.java` | 结构扫描结果：minor/major/access/this/super/interfaces/CP/字段/方法/未知类属性 |
| `IsrRawClassScanner.java` | 不依赖 ASM 的类文件结构扫描，记录 `Code` 绝对偏移与长度 |
| `IsrCodeScanner.java` | 不依赖 ASM 的 `Code[]` 指令解码（含 switch 对齐、`wide`、分支目标边界校验） |
| `IsrInstruction.java` | 统一 JVM 指令模型 |
| `IsrField.java` | 字段模型（含 `ConstantValue`、未知属性） |
| `IsrMethod.java` | 方法模型（异常表、行号表、局部变量表、BCI 精确性、栈深可用性） |
| `IsrClassFile.java` | 不可变类模型（版本、常量池、成员、Nest/Record/PermittedSubclasses/Module 等） |
| `IsrClassParser.java` | 门面：原始扫描 → ASM 树 → 指令模型与 BCI 交叉校验 |
| `IsrValidationResult.java` | 结构化问题列表（INFO/WARNING/ERROR，机器可读 code） |
| `IsrValidator.java` | 结构/栈/跳转/异常表校验 + ASM `CheckClassAdapter` 验证 |
| `IsrSelfTest.java` | 无 JUnit 的真实断言测试入口，失败退出码 1 |

16 个源文件，均为新增；P1 **未修改任何既有文件**。

---

## 3. 解析架构

采用“双解析 + 交叉校验”，而不是只依赖 ASM 树模型：

```text
byte[]
  │
  ├─► IsrRawClassScanner ──► IsrRawClass ──┐   （结构 + 未知属性 + Code 绝对区间）
  │        └─► IsrConstantPool             │
  │                                        ├─► 一致性交叉校验（类名/CP 条目数/字段/方法数）
  └─► ASM ClassReader ──► ClassNode ───────┘
                              │
                              └─► IsrCodeScanner（对原始 Code[] 独立解码）
                                        │
                                        └─► 归一化后逐条比对 ──► bciExact
                                                  │
                                                  └─► IsrInstruction + 栈深 + 异常表/行号/局部变量 BCI
```

选择该结构的原因：

1. ASM 树模型**不保留字节码偏移**，而语义合同（P4）与 SDG（P3）需要精确 BCI。
2. ASM 会**静默丢弃**它不认识的 Attribute；保护工具不能接受信息丢失。
3. 自研解码器可以独立校验 ASM 的解析结果，任何分歧都以 `FRONTEND_WARNING` 暴露，而不是被隐藏。

### 3.1 ASM 归一化与比对策略

ASM 读取时会把部分编码形式归一化，因此比对前必须做同样映射：

| 原始编码 | ASM 呈现 |
|---|---|
| `iload_0..aload_3`（26–45） | 带显式操作数的 `ILOAD..ALOAD` |
| `istore_0..astore_3`（59–78） | 带显式操作数的 `ISTORE..ASTORE` |
| `ldc_w` / `ldc2_w`（19/20） | `ldc`（18） |
| `goto_w` / `jsr_w`（200/201） | `goto` / `jsr`（167/168） |
| `wide <op> <u2>` | `<op>`（宽度由操作数体现） |

只有在归一化后指令序列与偏移数量完全一致时，方法才标记 `bciExact=true`；否则记录 `FRONTEND_WARNING`，由 `IsrValidator` 以 `FRONTEND_WARNING` 问题项暴露。自测中 javac 编译的 31 个方法全部 `bciExact=true`。

### 3.2 标签 BCI

`labelBci` 不依赖 `Label.getOffset()`（ASM 未调用 `accept` 前该值无意义），而是取“该标签之后第一条真实指令的 BCI”；方法末尾标签取 `codeLength`。该值与异常表、行号表、局部变量表的 BCI 使用同一套映射，保证三者自洽。

### 3.3 栈深度

使用 ASM `Analyzer<BasicValue>(new BasicInterpreter())` 计算每个 BCI 的栈深（`maxLocals` 播种参数槽位）。

- 遇见 `JSR/RET`（legacy subroutine）时 `Analyzer` 抛异常：方法降级为 `stackAvailable=false`，并记录警告；不伪造栈深。
- `stackBefore` 来自分析结果；`stackAfter`：顺序/条件指令取后继指令，`GOTO` 取跳转目标，`switch` 取 default，`RETURN/THROW` 记为 `-1`。

---

## 4. 覆盖的类文件结构

| 结构 | 处理方式 |
|---|---|
| Magic / minor / major | 校验并暴露；版本门禁 45–69 |
| Constant Pool（tag 1–20） | 独立解析；long/double 双槽；未知 tag 报错 |
| access / this / super / interfaces | 完整暴露 |
| Fields | name/desc/signature/ConstantValue/未知属性 |
| Methods | 完整签名 + `Code`（maxStack/maxLocals）+ 异常表 + 行号表 + 局部变量表 + 未知属性 |
| Code | 独立解码 + ASM 交叉校验 + 栈深 |
| ExceptionTable | start/end/handler BCI + catch type |
| StackMapTable | 由 ASM 解析并参与 `CheckClassAdapter` 验证（不单独建模） |
| BootstrapMethods | 通过 `InvokeDynamicInsnNode` 暴露 bootstrap handle / name / desc |
| InnerClasses | 条目计数（`getInnerClassCount()`） |
| EnclosingMethod | 外部类 + 方法名/描述符 |
| Signature | 类/字段/方法级 |
| RuntimeVisible/InvisibleAnnotations | 计数（`getAnnotationCount()`） |
| NestHost / NestMembers | 完整暴露 |
| Record | 组件 name/descriptor/signature |
| PermittedSubclasses | 完整暴露 |
| Module | `moduleName` 暴露，`isModule()` 判定 |
| 未知 Attribute | 原始字节保留（class/field/method/code），`PRESERVE` 告警 / `REJECT` 失败 |

**不静默丢弃**：未知属性在任何层级都会被 `IsrRawClassScanner` 记录；`REJECT` 策略在解析前即失败。

---

## 5. 指令模型

`IsrInstruction` 每条真实指令包含：

- `index`（方法内序号）、`opcode`、`mnemonic`、`bci`
- `Kind`：`SEQUENTIAL / CONDITIONAL / GOTO / SWITCH / RETURN / THROW`
- `stackBefore` / `stackAfter` / `stackKnown`
- `sourceLine`（最近的行号表项）
- `implicitExceptions`（如 `IDIV` → `ArithmeticException`，`ALOAD/GETFIELD` → `NullPointerException`，数组访问 → `ArrayIndexOutOfBoundsException` 等）
- 操作数：`intOperand`、`varIndex`、`increment`、`owner/name/desc`、`constant`、`interfaceCall`、`jumpTarget`、`switchKeys/switchTargets`、`arrayDimensions`、`indyBootstrap`
- `labelBci` 映射用于把标签解析为真实 BCI

`IsrMethod` 额外提供 `hasLegacySubroutine()`、`getThrowingInstructionCount()`、`isBciExact()`、`isStackAvailable()`。

---

## 6. 校验

`IsrValidator.validate(byte[] | IsrClassFile)` 产生 `IsrValidationResult`（INFO/WARNING/ERROR + 机器可读 code）：

| code | 级别 | 含义 |
|---|---|---|
| `VERSION_CONDITIONAL` | WARNING | 版本在范围内但未被测试覆盖 |
| `CP_COUNT_MISMATCH` | ERROR | 独立常量池条目数与 ASM 不一致 |
| `UNKNOWN_ATTRIBUTE` | WARNING | 保留了未知属性（附 owner/名称） |
| `FRONTEND_WARNING` | WARNING | BCI 交叉校验分歧、分析降级等 |
| `STACK_NEGATIVE` / `MAX_STACK_TOO_SMALL` | ERROR | 栈深为负或超出 `max_stack` |
| `MAX_LOCALS_TOO_SMALL` | ERROR | 指令访问的局部变量槽超出 `max_locals`（含 long/double 双槽、隐式 `_n` 形式） |
| `JUMP_TARGET` | ERROR | 分支/switch 目标不是指令边界 |
| `TRYCATCH_RANGE` | ERROR | 异常表区间非法或 handler 非指令边界 |
| `STACK_UNAVAILABLE` | INFO | legacy `JSR/RET` 导致栈深不可用 |
| `ASM_VERIFY` | ERROR | `CheckClassAdapter.verify` 报告问题 |
| `ASM_VERIFY_SKIPPED` | INFO | legacy subroutine / module-info / 无原始字节 |

`CheckClassAdapter.verify(ClassReader, false, PrintWriter)` 使用工程既有依赖（asm-util），不引入新库。

---

## 7. 已验证证据

| 项 | 命令 / 结果 |
|---|---|
| 编译 | `javac 17 --release 8`，16 源文件，`COMPILE OK` |
| 自测 | `com.kbox.isr.frontend.IsrSelfTest` → `ISR-X P1 SelfTest: PASS=124 FAIL=0`，退出码 0 |
| 自测输入 | ASM 运行时生成（版本、常量池、未知属性、循环/switch/wide/异常表/indy/JSR-RET、损坏输入）+ 真实 javac 类 |
| 真实类证据 | `IsrSelfTest.class` 22,776 B，31 方法，2,530 条指令，全部方法 `BCI exact`；validator 0 error |
| 版本门禁 | major 52/61/65/69 解析通过；major 70 明确拒绝（`Unsupported class-file major version 70 (Java 26)`） |
| 全量构建 | `build.ps1`：kbox-core 220 源文件 → 504 class；最终 `dist\kboxObfuscatorb3.jar` 4,682,470 B |

自测用例分组（每组的真实检查）：

1. **version-gate**：四版本解析、`describe`、major 70 拒绝。
2. **constant-pool**：条目数与 ASM 一致、long/double 双槽、数值负载、`ConstantValue`。
3. **unknown-attributes**：class/field/method 三层保留、计数、告警而非错误、`REJECT` 失败。
4. **instruction-model**：循环 + `tableswitch` + `lookupswitch`、BCI 单调、`IINC`、`IRETURN`、分支目标边界。
5. **wide-locals**：`wide` 编码归一化为 `ISTORE` 且局部变量索引 300。
6. **try-catch-debug**：异常表、handler BCI、行号表映射。
7. **invokedynamic**：indy 解码 + bootstrap handle + 调用点名称。
8. **legacy-subroutine**：`JSR/RET` 识别、栈深降级、ASM verify 显式跳过。
9. **corrupted-input**：截断类与坏 magic 明确失败。
10. **javac-class**：真实编译产物全量解析、BCI 逐方法精确、validator 0 error。

---

## 8. 已知限制

1. **未知属性只保留原始字节**：P1 不提供重写/重新序列化能力；ISR-X 当前不输出 class 文件（输出属于 P13）。
2. **注解只计数**：`RuntimeVisible/InvisibleAnnotations` 的元素结构未建模；P2 若需要需扩展。
3. **Module 只取名称**：`ModulePackages`、`ModuleMainClass`、导出/打开/要求等未结构化，依赖原始属性保留机制兜底。
4. **`StackMapTable` 不单独建模**：由 ASM 解析并参与 `CheckClassAdapter` 验证。
5. **`JSR/RET` 方法无栈深**：`stackAvailable=false`，`IsrValidator` 记录 INFO 并跳过 ASM verify；这是如实降级，不是伪造通过。
6. **`iconst_m1` 等紧凑常量**：模型按 opcode 暴露，未统一折叠为 `constant` 值（P2 常量折叠时处理）。
7. **BCI 精确性依赖 ASM 归一化表**：若 ASM 未来改变归一化行为，需要更新 `IsrClassParser.normalizeAsmOpcode`；分歧会以警告暴露而非静默。
8. **未做跨 JDK 真实项目矩阵**：当前证据包含 `--release 8` 产物与 ASM 生成的多版本类；Java 17/21/25 真实工具链产物矩阵属于 P12。

---

## 9. P2 前置条件

P2（Multi-IR）可以直接消费：

- `IsrClassFile` / `IsrMethod` / `IsrInstruction` 的稳定 BCI 与栈深；
- `IsrValidator` 的结构校验结果作为 IR 构建前置门禁；
- `IsrValidationResult` 的机器可读 code 用于合同阶段的失败归因。

P2 需要新增（当前缺失）：显式 CFG 模型、支配树、SSA、类型格、Effect IR、Identity IR、别名/生命周期分析。
