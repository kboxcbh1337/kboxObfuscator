# KBox Obfuscator NextGen1219 — 源码审计（SOURCE_AUDIT）

> 审计对象：`D:\kboxobf\高级先行版源码`（git 仓库，HEAD `c805d66`，tag `NextGen20261115`，版本 3.0.6）
> 审计日期：2026-12-18
> 审计方式：只读源码/构建文件枚举 + 实际编译 + 实际运行单元测试。结论只引用可验证证据。
> 工作区状态：审计开始时仓库有 5 个未提交修改（`NativePacker`、`Packager`、`KbnlKey`、`NativeCrypto`、`NativeLoader`）与 4 个未跟踪文件（`ChaCha20Poly1305`、`KbnlCodec`、`runtime` 测试目录、`DevLog`）。本次升级未回滚这些修改。

---

## 0. 基线结论

| 项 | 事实 | 证据 |
|---|---|---|
| 真实工程根 | `D:\kboxobf\高级先行版源码` | `git log -1` → `c805d66` |
| 根目录 `D:\kboxobf\kbox-*` | 旧快照，`kbox-core` 仅 125 个文件、`kbox-core/pom.xml` 版本 1.0.0，且缺少 `com.kbox.core.aeg`、`com.kbox.kx`、`com.kbox.isr` 等目录 | 文件哈希对比 + pom |
| 构建系统 | Maven 3.9.6 + JDK 21，`--release 8`（core/cli/agent），GUI 为 `--release 17` | 根 `pom.xml`、`build.ps1` |
| 实际编译 | `mvn -s _build/settings.xml clean install` 成功（5 个模块） | 2026-12-18 22:12 构建日志 |
| 实际测试 | `mvn test`：24 个既有测试全部通过；本次新增 7 个后共 31 个通过 | surefire 报告 |
| 源码规模 | 319 个 `.java`，约 94,751 行（含测试、tools、agent、isr） | 文件统计 |
| 核心第三方库 | ASM 9.10.1（asm/analysis/commons/tree/util）、kotlinx-metadata-jvm 0.9.0、JUnit 4.13.2 | `kbox-core/pom.xml` |
| 关键构建限制 | 本机 `C:\Users\cbh12\.m2` 是失效目录联接，需用 `-s D:\kboxobf\_build\settings.xml` 指定 `D:\kboxobf\_m2repo` | 构建日志 |

---

## 1. 模块职责与依赖

| 模块 | 职责 | 依赖 | 证据 |
|---|---|---|---|
| `kbox-core` | 全部保护引擎：分析、混淆、字符串、控制流、VMP、JNIC、BFVM、资源、打包、运行时类 | ASM、kotlinx-metadata | `kbox-core/pom.xml`、`src/main/java/com/kbox/core` |
| `kbox-cli` | 命令行入口 `com.kbox.cli.ProtectorCli`，shade 成品 `kbox-protector.jar` | core、gui | `kbox-cli/pom.xml` |
| `kbox-gui` | 两套界面：`ProtectorGui`（HTML 控制台，`--gui` 入口）与 `DesktopGui`（Swing，保留但非入口） | core | `kbox-gui/src/main/java/com/kbox/gui` |
| `kbox-maven-plugin` | `kbox:protect` goal，参数 `input/output/configFile/verbose` | core | `ProtectMojo.java` |
| `kbox-agent` | AegisVM Agent 路线（`KboxAegAgent`、`AegLauncher`、`AegContainerReader`、`AegCrypto`） | 独立编译 | `kbox-agent/src/main/java/com/kbox/agent` |
| `kbox-shield` | PE32/PE32+ 加壳 C++ 源码与构建脚本 | CMake/gcc/cl | `kbox-shield/src`、`CMakeLists.txt` |
| `mobile-monitor` | Android 监控端工程；README 明确当前无后端可用 | 无 | `mobile-monitor/README.md` |
| `isr-x` | 多 IR / CFG / SDG / 语义合同研究，已 P1–P6 单元测试，未接入管线 | 纯 Java | `isr-x/docs/PROJECT-AUDIT.md` |
| `tools` | allmax 差分套件、VMP 基准脚本 | PowerShell | `tools/allmax`、`tools/vmp-eval` |

依赖方向：`cli → gui → core`、`maven-plugin → core`、`agent` 独立。无循环模块依赖。

---

## 2. 保护管线实际结构

`ProtectionPipeline.run()` 用 `synchronized (ProtectionPipeline.class)` 串行化整次构建，并通过 `BuildStateScope` 恢复构建种子、`DetRandom`、`NativeShellGuard` 与 `kbox.srox*` 系统属性。阶段顺序（`ProtectionPipeline.java` 行号为审计时）：

| 阶段 | 内容 | 位置 |
|---|---|---|
| 1 | `DependencyAnalyzer.analyze` 读取 class/resource 图 | :265 |
| 1a/1b/1d | Minecraft 适配、Mixin 配置解析、SilentShield 审计 | :398/:422/:532 |
| 2–3 | 反射扫描、自动 keep 规则 | :586/:595 |
| 5b–5g | `@Native` 扫描、JNIC/VMP 自动选例、Shrinker、调用剥离、字节码优化、byte[] 加密 | :606–:647 |
| 6 | 控制流、S2 不透明状态机、内联/抽取、注解擦除、调用图隐藏、调试信息伪造、类型混淆、SED-VX、常量、MBA、诱饵 | :653–:742 |
| 7–8 | 重命名、Kotlin `@Metadata` 修复、反射门、字符串加密（AES-CTR）、VMP、VM 原生化 | :748–:976 |
| 9–13 | 反分析、动态守卫、BFVM、K-OTP、资源混淆、KRYPTON-X、原生库打包 | :992–:1124 |
| 14 | 打包（写 jar、注入运行时、完整性哈希）、映射输出 | :1132 |

### 2.1 VMP 的真实架构

- 指令模型：`VmpOp` 单一固定字节码集，`operandBytes` 为唯一长度表（`VmpOp.java`）。
- 翻译：`VmpTranslator` 一对一映射 JVM 指令；审计时支持 145 个 opcode，明确拒绝 `TABLESWITCH`/`LOOKUPSWITCH`/`MULTIANEWARRAY`/`INVOKEDYNAMIC`/`WIDE`（`VmpTranslator.java:415` 注释）。
- 执行：`VmpInterpreter.execute` 单一共享解释器；所有方法共用 `OP_HANDLER` 语义表与同一 dispatch 循环（`VmpInterpreter.java:653` 起）。
- 每方法差异仅是**数据层**：32 字节方法密钥 K、opcode 置换、twin 掩码、micro-op 槽位置换、常量池槽位置换、ChaCha20 流加密、可选 BF 二次编码（`VmpMethodInjector.java:224` 起）。
- `VmpPassPipeline` 只保留 `bogus`（死分支注入）；`flatten`/`substitute` 因破坏语义被禁用（`VmpPassPipeline.java` 类注释）。
- 原生路径：`VmpInterpreterNative` 调用 `kbox_vmp_core.c` 的同一 ISA 解释器；异常时回退 Java 解释器（`VmpInterpreter.java:1038`）。
- 官方评估报告与代码结论一致：`docs/reports/VMP-EVALUATION-NextGen20261115.md` 明确“共享解释器、per-method 数据差异、非独立解释器”。

**结论：现有 VMP 不是异构虚拟机。** 它是“共享解释器 + 每方法密钥/置换/加密”的单架构 VM。该报告没有把 opcode 置换宣传成异构 VM，这一点是诚实的；但“异构 VMP 2.0”在审计时不存在。

### 2.2 JNIC 的真实覆盖

- `JnicOrchestrator` 按配置的 `nativeMethod` 选择方法，`JniBytecodeInterp` 序列化 JVM 指令，`kbox_jnic_interp_v3.c` 在 native 侧解释执行，`RegisterNatives` 注册。
- 明确拒绝：`JSR`、`RET`、`GOTO_W`、`JSR_W`、`INVOKEDYNAMIC`（`JnicOrchestrator.java:301`；indy 被拒是因 1.8.9 Forge 下曾 ACCESS_VIOLATION）。
- `LDC` 的 MethodHandle/ConstantDynamic/MethodType 被拒绝。
- 支持 `TABLESWITCH`/`LOOKUPSWITCH`/`MULTIANEWARRAY`/`WIDE`（C 解释器有 handler）。
- 平台：`NativeCompiler` 仅按当前 OS 选择 Windows/Linux/macOS 本地编译器；**没有** Android、Windows ARM64、Linux ARM64、macOS x86_64/ARM64 的交叉构建矩阵。
- 失败回退：`failOnNativeError=false` 时保持 Java 方法体。

### 2.3 字符串保护

- 默认路径 `AesStringEncryptor`：AES-256-CTR，密钥 `SHA-256(T)`，T 为 256 字节置换表，密钥域可进 KBNL（`AesStringEncryptor.java:38` 起）。
- 强度 1 的旧路径 `StringEncryptor` 仍存在：滚动 XOR 等（`StringEncryptor.java:52`），文档已标注 1=XOR。
- 诚实边界：AES-CTR 无完整性（`KBX-STR-07` 注释）。

### 2.4 名称/元数据

- `NameObfuscator`、`Mapping`、`MappingLoader/Writer`、`RetentionDecision`、`AutoKeepDeriver`、`ReflectionScanner`、`MixinConfigParser`、`KotlinMetadataFixer`。
- `keep`/`keepclassmembers`/`keepattributes`/`libraryjars`/`userprefix` 等 ProGuard 风格参数由 CLI 解析。

### 2.5 运行时与完整性

- `IntegrityChecker`：启动时对排序后的 class 条目算 SHA-256，支持签名链接。
- `LicVerifier`：Ed25519（JDK 15+），失败降级。
- `HardwareKeyRing`：HKDF-SHA256（注释明确 extract 非 RFC 5869）、AES-GCM 包裹；密钥根是**每构建便携种子**，不是 TPM/硬件绑定。
- `ChaCha20Poly1305`（未提交新增）：RFC 8439 AEAD，供 native blob 容器使用。
- `KbnlCodec`（未提交新增）：v2 认证容器。

---

## 3. 构建与测试基线（实际执行）

```powershell
$env:JAVA_HOME='C:\Program Files\Java\jdk-21'
D:\apache-maven-3.9.6\bin\mvn.cmd -B -ntp -s D:\kboxobf\_build\settings.xml clean install
# BUILD SUCCESS，5 模块
D:\apache-maven-3.9.6\bin\mvn.cmd -B -ntp -s D:\kboxobf\_build\settings.xml test
# Tests run: 24, Failures: 0, Errors: 0
```

既有测试文件（6 个）：

| 测试 | 覆盖 |
|---|---|
| `PackagerRegressionTest`（4） | 打包器回归 |
| `CorrectnessRegressionTest`（12） | VMP 有界证明、pass 回滚、构建状态恢复 |
| `VmpMethodInjectorRegressionTest`（5） | 密钥包裹、每方法映射差异、受限 lifting |
| `KbnlAeadRegressionTest`（3） | v2 AEAD 容器 |
| `NativeSemanticsRegression` | 原生语义（需 native 工具链） |
| 无 | 没有端到端“原始 vs 保护后程序行为”自动化测试；`tools/allmax/run-allmax.ps1` 是脚本级差分 |

**测试基线结论：** 单元级正确性有基础，**集成/差分/性能/多平台验证不足**。CI 仅 `.github/workflows/allmax.yml`（需网络与完整工具链）。

---

## 4. 审计发现（事实）

1. VMP 共享解释器；无独立 VM 实现、无版本化 ISA、无多执行策略。
2. VMP 指令矩阵缺 switch/多维数组（审计时）；已在本轮以 lowering 方式补齐 1–2 维与 switch（见 IMPLEMENTATION_STATUS）。
3. `VmpPassPipeline` 的 flatten/substitute 是死代码且被证明错误；只能算技术债。
4. JNIC 无跨平台矩阵、无 Android 支持证明。
5. 字符串默认 AES-CTR 无认证；`whiteboxStrings` 是抗静态提取的尽力而为，不是密码学保证。
6. 密钥根为便携种子；文档已撤回“硬件派生”表述。
7. `mobile-monitor` 后端不可用（README 自述）。
8. `DesktopGui` 保留但 `--gui` 走 `ProtectorGui`；两套 UI 增加维护成本。
9. `ProtectionPipeline` 单方法约 1,400 行、`Packager` 约 4,300 行，职责过载。
10. 大量配置项（`multiRep`、`polyGold`、`signalPoison` 等）在 `ProtectionConfig` 中存在，需逐项确认是否真正接入管线（部分只出现在配置/报告层）。