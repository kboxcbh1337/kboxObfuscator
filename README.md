<div align="center">
  <img src="docs/assets/kbox-logo.svg" alt="KBox Obfuscator NextGen Logo" width="320">
  <h1>KBox Obfuscator NextGen</h1>
  <p><strong>Evidence-first JVM bytecode protection and multi-architecture VM obfuscation.</strong></p>
  <p>面向 Java/JVM 应用与 Windows PE 的逐构建保护平台：字节码变换、七套独立异构 VM、kboXShield 多架构虚拟化、JNIC 原生化、UI/CLI 与可复验报告。</p>
  <p>
    <a href="https://github.com/kboxcbh1337/kboxObfuscator/actions/workflows/allmax.yml">
      <img alt="Build Status" src="https://github.com/kboxcbh1337/kboxObfuscator/actions/workflows/allmax.yml/badge.svg?branch=main">
    </a>
    <img alt="Version" src="https://img.shields.io/badge/version-NextGen20261227-0ea5e9">
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-KBox--OSS--1.0-8b5cf6"></a>
    <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-334155">
    <img alt="Language" src="https://img.shields.io/badge/language-Java%208%2B%20%7C%20GUI%2017%2B-f59e0b">
    <a href="https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261227">
      <img alt="Release" src="https://img.shields.io/badge/release-NextGen20261227-22c55e">
    </a>
    <a href="docs/JAVA-VMP-HETERO.md">
      <img alt="Code Quality" src="https://img.shields.io/badge/quality-evidence--first%20%7C%20unit%20%2B%20E2E-16a34a">
    </a>
  </p>
  <p>
    <a href="https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261227">下载 NextGen20261227</a> ·
    <a href="docs/JAVA-VMP-HETERO.md">异构 VMP 文档</a> ·
    <a href="https://kboxcbh1337.github.io/kboxobfuscator-website/">官方网站</a>
  </p>
</div>

> **核心宣传语**：**让语义留在执行路径里，让证据回到报告里。**<br>
> KBox 不以“不可破解”作为承诺；它通过逐构建随机化、七套独立执行机器、跨层状态耦合与可复验报告，提高静态理解和自动还原的成本，同时保留语义等价验证与失败闭锁。

---

## 视觉展示（Showcase）

| 展示项 | 内容 |
|---|---|
| 软件截图 / UI 展示 | ![UI Overview](docs/assets/ui-overview.svg) |
| 架构可视化 | ![KH2 Architecture](docs/assets/hetero-vm-architecture.svg) |
| GIF 动画 | 发布页 `NextGen20261227` 将附带“保护流程 → 产物运行 → 报告生成”演示 GIF；当前仓库提供静态架构和 UI 预览。 |
| 功能演示视频 | 演示脚本覆盖 CLI 保护、GUI 配置、kboXShield 多架构与异构报告；视频地址随 [NextGen20261227 Release](https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261227) 资产发布。 |
| 在线展示 | [官方网站 / 项目展示页](https://kboxcbh1337.github.io/kboxobfuscator-website/) |

> 上图 UI 为实际界面布局的静态预览；由于 Java GUI 与 kboXShield 页面依赖本地运行环境，实机截图与录屏建议以对应 Release 资产和网站演示为准。

---

## 1. 项目介绍（Introduction）

### 项目是什么

**KBox Obfuscator NextGen** 是一个面向 JVM 字节码和 Windows PE 的模块化保护工具链，包含：

- 标识符重命名、字符串加密、控制流/常量/方法拆分等 Java 字节码变换；
- VMP 1.0/2.0/3.0、Java 异构 VMP（VM-A～VM-G）和嵌套表示/状态层；
- JNIC Java→Native 翻译、原生加密层与运行期完整性检查；
- `kboXShield` 独立 PE 加壳、导出表保留、多架构 VM 镜像、动态伪装与逆向难度评估；
- CLI、内嵌 Web UI、Swing GUI、Maven 插件和机器可读报告。

### 解决什么问题

传统混淆常把目标程序压缩成几类固定模板：统一的解释器循环、固定的 opcode 表、单层的状态结构，或只提供“强度”数字而缺少可复验证据。KBox 的目标是：

1. **降低标准化还原收益**：不同方法/构建使用不同 VM 引擎、映射、操作数编码、寄存器布局、容器 magic 与密钥材料；
2. **避免单点还原**：VM 之间通过链接桥协作，调用双方状态发生跨层耦合；
3. **保留语义可验证性**：动态重构和表示迁移前后必须保持程序行为；
4. **让保护报告可审计**：记录注入覆盖率、架构分布、链接、状态耦合、完整性检查与启发式难度评分；
5. **明确安全边界**：不把启发式评分当作不可破解证明，不隐藏失败或静默回退。

### 为什么开发

KBox 面向需要在客户端增加逆向成本、但不能依赖服务端全部判定的 Java 应用、工具软件、研究样本和 Minecraft 模组。项目坚持：

- 构建可重复、产物可验证；
- 运行时失败闭锁，而不是静默回退到明文；
- 每项能力都有配置开关、实现边界、测试或明确“尚未覆盖”记录；
- 保护效果以真实目标 JAR、JDK 和负载上的测量为准。

### 与同类项目的区别

| 对比方向 | 常见方案特征 | KBox 的设计重点 |
|---|---|---|
| 压缩/重命名工具（ProGuard/R8 一类） | 以缩小体积、改名、资源裁剪为主 | 组合字节码变换、VMP、JNIC、完整性校验与异构 VM |
| 商业 JVM 混淆器（DashO/ZKM 一类） | 商业闭源、功能面广、方案因版本而异 | 源码可用、配置和报告可审计、明确记录测试边界 |
| 传统单一 VMP | 所有方法共享一套解释器和 opcode 模型 | VM-A～VM-G 七套独立引擎与完整 handler；各层独立 wire 格式、AAD 和密钥 |
| 纯原生保护 | 主要依赖壳/反调试/原生 VM | Java 字节码与 kboXShield 双路径；Java 版保留可移植的独立 JVM 引擎 |
| 漂亮 UI 但缺少证据 | 仅显示“强/弱”开关 | `vmp-coverage.txt`、`vmp-hetero-report.txt`、`protection-report.txt` 等报告 |

---

## 2. 核心功能（Features）

### 2.1 Java 异构与伪装 VMP（NextGen20261227 重点）

| VM | 执行模型 | 独立内容 | 状态 | 说明 |
|---|---|---|---|---|
| VM-A | Stack-based | 独立类、完整 handler、栈式分派帧 | ✅ 已实现 | 业务逻辑伪装入口之一 |
| VM-B | Register-based | 独立类、完整 handler、寄存器直接分派 | ✅ 已实现 | 物理寄存器布局逐构建变化 |
| VM-C | Dataflow-based | 独立类、完整 handler、数据流队列调度 | ✅ 已实现 | 数据处理器角色可伪装 |
| VM-D | Control-flow-based | 独立类、完整 handler、控制流块表调度 | ✅ 已实现 | 调度器角色可伪装 |
| VM-E | Token-based | 独立类、完整 handler、令牌化调度 | ✅ 已实现 | 状态管理器/令牌编解码角色 |
| VM-F | Hybrid | 独立类、完整 handler、栈/直接混合路由 | ✅ 已实现 | 多路径执行外观 |
| VM-G | Meta-interpreter | 独立类、完整 handler、外层 Meta + 内层 handler | ✅ 已实现 | 普通 JVM 辅助组件伪装 |

七套引擎均不是旧 `VmpInterpreter` / `VmpInterpreterV2` / `VmpInterpreterV3` 的继承、委托或别名。每套引擎拥有：

- 独立 `VmEngineA`～`VmEngineG` 类与独立 `execute` 循环；
- 完整 JVM 语义 `switch(op)` handler 与独立 `validateRecord`；
- 独立容器/program magic、version、wire opcode 映射、操作数编码；
- 独立 AEAD AAD 域、engine seed、CRC 校验与错误前缀（例如 `VM-A`）；
- 独立物理寄存器排列：pair 重排、pair 内交换、伴随槽布局由 seed 驱动；
- 独立嵌套状态类（`ARegs`/`BRegs`…）和元数据类（`AMethod`/`BMethod`…）。

**KH2 独立产物**包含七份加密处理后的方法镜像，但不包含旧解释器类。动态调度模式在 VM-A～VM-G 之间切换时，Runtime 从 KH2 中选取对应架构镜像并执行该架构的独立引擎。

### 2.2 伪装式虚拟化（Camouflaged VM）

- 7 个规范角色：`business-logic`、`data-processor`、`state-manager`、`scheduler`、`token-codec`、`hybrid-component`、`runtime-helper`；
- `vmpCamouflage = 0/1/2` 控制角色固定、偏移轮换、哈希独立选择；
- 相同外部入口外观可以对应不同的真实架构/职责；
- 报告记录 `arch`、`role`、`schedule`、`coupling` 与 `engine=KH2/independent`。

### 2.3 动态变化虚拟化（Dynamic VM）

每次构建会改变：

- VM 层级/调度关系；
- 七套镜像的 wire opcode 与操作数编码；
- 物理寄存器 pair 布局；
- token 向量、状态 layout、层级调用边；
- 七份镜像各自的密钥、nonce、wrapped key 与 AAD；
- `vmpDynamicMutation` 调度序列与运行期 mode cursor。

同一 JAR 的不同构建版本不会共享同一套虚拟化结构；同一方法重复执行时，envelope 会按 schedule 迁移到下一个架构镜像并推进 epoch/token/digest。

### 2.4 多层套嵌与跨层状态耦合（Nested VM & Coupling）

```text
VM-A (Stack)
 ├── normal business handlers
 ├── VmLinkBridge → VM-B (Register)
 │                    └── VM-C (Dataflow)
 │                         └── VM-D (Control-flow)
 │                              └── VM-E (Token)
 │                                   └── VM-F (Hybrid)
 │                                        └── VM-G (Meta)
 └── independent AMethod/ARegs/state
```

- 虚拟化方法调用另一虚拟化方法时，引擎先经过 `VmLinkBridge`；
- `VmLinkRegistry` 以 `owner#name#desc` 精确注册，virtual/interface 按真实 receiver 类、父类与接口解析；
- 链接调用不仅执行目标，还通过 `HeteroVmpRuntime.executeLinked` 耦合 caller/target 的 epoch、token vector、调度状态和 digest；
- 耦合更新分别获取 caller 与 target 的监视器，不同时持有两把锁，降低死锁风险；
- `materialize` 可在不推进状态的前提下解码并校验当前 envelope。

> “嵌套”在本版本中的严格含义是：七套独立引擎 + 链接桥可形成真实跨引擎调用链，KH2 内包含七份独立表示镜像；不会把“任意深度的 JVM 解释器递归自虚拟化”冒充为已验证事实。`vmpProtectRuntime` 仍可另行选择运行时辅助方法进入 VMP。

### 2.5 动态架构重构（Dynamic Architecture Mutation）

- 动态 schedule 可在 A–G 之间迁移；
- 迁移前后都使用同一 V3 规范化语义，分别编码为七套独立 wire 表示；
- 仅在表示/状态层面迁移，不改变原程序输入输出语义；
- 完整性校验使用 AEAD + CRC32 + state digest，任何篡改在进入 handler 前失败闭锁。

### 2.6 指令集随机化、语义等价变形与多层动态加密

- **指令集随机化**：每架构、每 seed、每条 record 的 opcode XOR mask 与 operand mask 独立可逆；
- **语义等价变形**：V3 翻译结果统一生成 KBX3，再转换为七套物理格式；handler 语义保持 JVM 行为；
- **多层动态加密**：outer hetero envelope + per-arch ChaCha20-Poly1305 镜像 + AES-GCM key wrapping + per-build seed；
- **自动逆向难度评估**：kboXShield `reverseAssessment` 输出 0–100 启发式评分与等级；Java 异构报告输出架构分布、层数、调度与耦合证据；
- **运行时完整性验证**：Java 引擎执行前验证容器/程序头、长度、CRC、AEAD 与记录约束；kboXShield 执行 stub/VM 自检与配置完整性位。

### 2.7 kboXShield 多架构 VM 与 UI 支持

- 独立 PE 加壳产品页、独立 CLI `--shield` 入口、UI 配置卡片；
- A–G 多架构选择、动态伪装、状态耦合、适配策略、动态重构、运行期完整性、难度评估；
- 导出表保留、PE 映射、payload/节加密、VM 镜像自检；
- 原生 PE 机器码后端当前验证 A/栈与 B/寄存器；C–G 由不同构建期前端/调度/令牌/Meta 表示落地，**不宣称七套原生 PE 机器码 handler 已全部完成**；
- 详见 [kboXShield 多架构 VM 文档](docs/KBOXSHEID-HETERO-VM.md)。

### 2.8 适配性提升与语言/输入边界

KBox 的适配层采用“可扩展架构 + 明确选择策略”：

- **Java/JVM**：适配字节码翻译器支持的 JVM 指令子集，所有成功翻译的方法均统一进入 V3 → KH2 七引擎路径；
- **kboXShield**：适配 x64 PE 函数、`.pdata` 边界、导入/导出与节布局；`auto`、`best-effort`、`strict` 三种策略控制覆盖率与失败行为；
- **可扩展性**：新增输入语言/字节码前端只需产出规范中间表示，再由编码器生成独立 VM 镜像；这使架构可扩展到新的 JVM/CLI/原生前端；
- **现实边界**：项目不承诺“无限种语言”“任意 C/Java 代码 100% 支持”或任意 JDK/框架无兼容问题。翻译器不支持的方法必须保留原实现并写入 coverage 报告，或由 `strict` 拒绝构建。

### 2.9 功能完成状态

| 能力 | 状态 | 证据/说明 |
|---|---|---|
| 七套独立 Java VM-A～VM-G + 完整 handler | ✅ 完成 | 源文件独立，KH2 E2E 断言旧解释器不打包 |
| VM 间链接桥与 A→…→G 链式调用 | ✅ 完成 | `HeteroVmpIntegrationTest`、`HeteroVmpPipelineIntegrationTest` |
| 跨层状态耦合 | ✅ 完成 | linked call 推进双方 epoch/token/digest |
| 动态 schedule / architecture mutation | ✅ 完成 | 逐执行切换镜像并重编码 envelope |
| 伪装角色 | ✅ 完成 | 7 角色、3 个伪装等级 |
| Java 镜像 AEAD + CRC + 记录验证 | ✅ 完成 | 篡改测试拒绝 `VM-A` 镜像 |
| kboXShield UI + 多架构配置 | ✅ 完成 | 独立 UI 页、CLI 参数、报告 |
| kboXShield 原生 A–G 全部独立机器码 | ⚠️ 未完成 | 仅 A/栈、B/寄存器原生后端为已实现；C–G 为前端/Meta 表示 |
| 任意 JVM 字节码/无限语言支持 | ⚠️ 不承诺 | 受翻译器支持矩阵约束，按覆盖率报告披露 |
| 完全不可逆向 | ❌ 不承诺 | 目标是提高成本并提供可复验保护证据 |

---

## 3. 安装与下载（Installation）

### 3.1 系统要求

| 组件 | 要求 |
|---|---|
| 操作系统 | Windows 10/11、Linux、macOS（原生壳/JNIC/PE 路径以 Windows 为主） |
| CLI / 核心 | JDK 8 或更高，推荐 JDK 17 |
| GUI / Maven 构建 | JDK 17+ |
| 可选原生链 | MinGW-w64 gcc/clang/MSVC（仅 JNIC、原生壳、原生 VMP 等） |
| 内存 | 按 JAR 大小与并行线程数调整，建议 2–8 GB |
| 磁盘 | 构建源码至少 2 GB；发布 fat JAR 与临时产物另计 |

### 3.2 环境依赖

- Java 运行时/开发工具包；
- PowerShell 5.1+（Windows 一键构建脚本）；
- Maven 3.8+（源码构建）；
- 可选：GitHub CLI、gcc/MinGW-w64。

### 3.3 下载地址

- **NextGen20261227 Release**：<https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261227>
- **仓库**：<https://github.com/kboxcbh1337/kboxObfuscator>
- **历史版本**：<https://github.com/kboxcbh1337/kboxObfuscator/releases>

发布资产通常包含：

- `kbox-obfuscator-nextgen-NextGen20261227.jar`（CLI + GUI + core fat JAR）；
- 保护报告/矩阵与示例配置（以 Release 资产为准）；
- 版本说明与校验摘要。

### 3.4 安装步骤

```powershell
# 1. 下载 Release 资产
# 2. 验证 Java 版本
java -version

# 3. 直接运行 fat JAR
java -jar .\kbox-obfuscator-nextgen-NextGen20261227.jar --help

# 4. 启动 Web UI（如果当前发行包包含 GUI 入口）
java -jar .\kbox-obfuscator-nextgen-NextGen20261227.jar --gui
```

源码安装/构建：

```powershell
git clone https://github.com/kboxcbh1337/kboxObfuscator.git
cd kboxObfuscator
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
mvn clean verify
```

### 3.5 卸载方法

KBox 不写系统级服务或驱动。卸载只需：

1. 删除下载的 fat JAR、配置文件和临时工作目录；
2. 删除 `dist/`、`kbox-work/`、`work/` 等本地产物（如存在）；
3. 若使用 Maven 插件，移除 `pom.xml` 中的插件配置并清理本地仓库缓存；
4. 若曾安装原生编译链，按操作系统方式卸载。

---

## 4. 快速开始（Quick Start）

### 4.1 最简单的运行方式

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261227.jar `
  --input app.jar `
  --output app-protected.jar
```

### 4.2 启用 Java 七引擎异构 VMP

准备 `protection.conf`：

```properties
enableVmp = true
vmpCoverage = full
vmpHetero = true
vmpArchitectures = all
vmpCamouflage = 2
vmpStateCoupling = 2
vmpDynamicMutation = true
vmpInterleave = 0
```

运行：

```powershell
java -jar kbox-obfuscator-nextgen-NextGen20261227.jar `
  --input app.jar `
  --output app-protected.jar `
  --config protection.conf `
  --work-dir work
```

### 4.3 仅保护一个方法

```properties
enableVmp = true
vmpHetero = true
vmpArchitectures = a,b,c,d,e,f,g
vmpMethod = com.example.Checks#verify#(Ljava/lang/String;)Z
```

### 4.4 第一次运行教程

1. 先用未保护 JAR 记录基准输出和关键路径；
2. 保持 `renameIdentifiers=false`、`encryptStrings=false`，先单独验证 VMP；
3. 在 `work/vmp-coverage.txt` 中确认哪些方法成功翻译/注入；
4. 在 `work/vmp-hetero-report.txt` 中确认 `summary: injected=...` 与 `arch=A/B/...`；
5. 用同一 JDK/系统运行保护产物，对比输出、异常与性能；
6. 再逐步打开控制流、字符串、JNIC、kboXShield 等更强保护层。

---

## 5. 使用文档（Documentation）

| 文档 | 内容 |
|---|---|
| [Java 异构 VMP](docs/JAVA-VMP-HETERO.md) | KH2 七引擎、wire 映射、寄存器布局、链接桥、状态耦合与完整性 |
| [kboXShield 多架构 VM](docs/KBOXSHEID-HETERO-VM.md) | PE 加壳、A–G 配置、UI、适配策略、难度评估 |
| [配置参考](docs/CONFIG.md) / [CONFIGURATION.md](docs/CONFIGURATION.md) | 全部配置键、默认值、示例 |
| [CLI 使用](docs/CLI-USAGE.md) | 命令行参数、退出码、JSON/报告 |
| [架构说明](docs/ARCHITECTURE.md) | 模块、流水线、运行时与打包器 |
| [兼容性](docs/KBOXSHEID-COMPATIBILITY.md) | 平台/输入限制与未覆盖组合 |
| [能力状态](docs/CAPABILITY-STATUS.md) | 功能实现与测试证据等级 |
| [安全策略](SECURITY.md) | 漏洞报告、支持版本与安全边界 |
| [构建说明](BUILD.md) | 一键构建、源码编译与原生链 |

### 5.1 CLI 常用参数

```text
--input <jar>                 输入 JAR
--output <jar>                输出 JAR
--config <file>               保护配置
--work-dir <dir>              工作/报告目录
--vmp-hetero                  启用 Java 异构 VMP
--vmp-arch <a,b,g|all|auto>   标记架构选择
--vmp-camouflage <0..2>       伪装等级
--vmp-state-coupling <0..2>   跨层状态耦合
--vmp-mutation                开启动态表示/架构迁移
--shield <in.exe> <out.exe>   kboXShield 独立 PE 加壳
--shield-vm-arch <all|...>    kboXShield 多架构 VM
--shield-vm-compat <auto|best-effort|strict>
--help / --version            帮助与版本
```

> 具体参数名以当前 CLI `--help` 输出为准；`vmpArchitectures` 本身不会自动开启 VMP，仍需 `enableVmp=true` 与 `vmpHetero=true`。

### 5.2 报告与 API 入口

- `vmp-coverage.txt`：方法级翻译/注入覆盖；
- `vmp-hetero-report.txt`：架构、角色、调度、耦合与 `engine=KH2/independent handlers=7`；
- `protection-report.txt`：流水线阶段指标；
- CLI JSON：GUI/自动化可读取 `vmpHeteroReport`、`vmpCoverage`、`reverseDifficulty` 等字段；
- Maven 插件：在 `pom.xml` 中调用 `kbox-maven-plugin` 执行同一保护流水线。

### 5.3 常见使用场景

- 客户端许可证/校验逻辑加固；
- JAR 分发前的 VMP/JNIC/资源保护；
- 多种构建版本生成不同虚拟化结构；
- Windows PE 导出函数/加载器加壳；
- 需要机器可读覆盖报告的 CI 安全门禁。

---

## 6. 技术架构（Architecture）

![KH2 architecture](docs/assets/hetero-vm-architecture.svg)

### 6.1 系统模块

```text
kbox-core
 ├─ bytecode transforms / config / coverage / reports
 ├─ core.vmp          V1/V2/V3 translators + HeteroVmp + KH2 encoder
 ├─ runtime           VmEngineA..G + HeteroVmpRuntime + VmLinkBridge/Registry
 ├─ packaging         runtime class collection + JAR/PE protection
 ├─ shield            kboXShield client + multi-arch VM planner/encoder
 └─ jnic/native       typed ABI + native translation + crypto layers

kbox-cli              CLI entry + ALLMAX/config coverage
kbox-gui              Web UI + Swing GUI
kbox-maven-plugin     Maven build integration
kbox-agent            optional Java agent seam
```

### 6.2 技术栈

- Java 8 target（kbox-core/cli/agent），Java 17（GUI）；
- Maven 3.8+；
- ASM 9.x 字节码树/访问器；
- ChaCha20-Poly1305、AES-GCM、CRC32、HKDF 派生；
- PowerShell 构建与矩阵测试脚本；
- JUnit 4 + E2E JAR/类加载测试；
- kboXShield：x64 PE 解析、stub、节加密、VM/Meta 镜像、导出表保留。

### 6.3 核心运行机制

```text
VmpTranslatorV3
   ↓  KBX3 canonical container
HeteroVmImageEncoder
   ├─ VM-A image: own magic/version/opcode/operand/reg-layout/AAD/key/nonce
   ├─ VM-B image
   ├─ ...
   └─ VM-G image
   ↓  canonical KH2 bundle
HeteroVmpRuntime.prepareIndependent
   ↓  dynamic outer envelope (mode/epoch/token/stateDigest)
injected method stub
   ↓  execute<Role>
state lock → decode envelope → advance epoch/schedule → select image → re-encode
   ↓
VmEngineA..G independent handler machine
   ↓  virtualized call
VmLinkBridge → VmLinkRegistry → target engine + two-side state coupling
```

### 6.4 数据流与安全性

1. 明文逻辑只在构建侧 V3 容器中短暂存在；
2. 每个架构镜像独立加密，key 由硬件/构建密钥包裹；
3. 运行期先验证 envelope digest，再 AEAD + CRC + 记录规则；
4. 跨 VM 调用只暴露注册表中的语义目标，不暴露共享指令表；
5. 所有失败（篡改、缺镜像、状态不一致、BrainfuckShield 与异构混用）都显式抛出异常而非回退明文。

---

## 7. 项目路线图（Roadmap）

### 已完成

- ✅ Java V3 寄存器机与 KH2 七独立引擎（A–G）；
- ✅ 七套 wire opcode/operand/magic/version/register layout/AAD 差异；
- ✅ `VmLinkRegistry` / `VmLinkBridge` 与 A→…→G 跨引擎执行；
- ✅ 双向跨层状态耦合与无死锁锁序；
- ✅ KH2 独立产物去除旧 V1/V2/V3 解释器链接；
- ✅ BrainfuckShield + 异构 VMP 明确拒绝；
- ✅ 异构报告与 UI/CLI 配置；
- ✅ kboXShield UI、多架构配置、动态伪装、完整性、难度评估。

### 开发中

- 🚧 kboXShield C–G 原生 PE handler 机器码独立化（当前 A/栈、B/寄存器已验证，C–G 为不同前端/Meta 表示）；
- 🚧 更细粒度的 64-bit 寄存器布局随机化与宽值物理槽验证；
- 🚧 运行时架构迁移压力测试、多线程递归调用与异常路径耦合覆盖；
- 🚧 更丰富的 JVM 指令子集自动适配矩阵。

### 计划实现

- 🧭 可插拔 IR 前端适配层，统一接入更多字节码/CLI/原生输入；
- 🧭 公开的 VMP lifting 评估基准与盲测数据集；
- 🧭 Release 自动附带 GIF/演示视频与可复现实验报告；
- 🧭 更完整的插件 API 与 SDK 文档。

### 长期目标

- 形成“可验证、可测量、可扩展”的多语言保护平台；
- 让每个保护结论都有源码、测试、报告和兼容性矩阵支撑；
- 在不虚假宣称“不可破解”的前提下持续提高自动还原成本。

---

## 8. 开发者指南（Development）

### 8.1 源码构建

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
mvn -B clean verify
```

生成自包含 CLI/fat JAR：

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# 产物：dist/kbox-obfuscator-nextgen-NextGen20261227.jar
```

### 8.2 开发环境配置

```powershell
# 推荐：JDK 17 构建，JDK 8 用于兼容性验证
$env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
$env:MAVEN_OPTS = '-Dmaven.repo.local=D:\kboxobf\_m2repo'
```

项目默认编译目标：

- `kbox-core` / `kbox-cli` / `kbox-agent`：`--release 8`；
- `kbox-gui`：`--release 17`。

### 8.3 项目目录结构

| 路径 | 说明 |
|---|---|
| `kbox-core/src/main/java/com/kbox/runtime/` | `VmEngineA..G`、`HeteroVmpRuntime`、`VmLink*`、加密/完整性运行时 |
| `kbox-core/src/main/java/com/kbox/core/vmp/` | V3 翻译器、异构规划、KH2 编码器、注入器 |
| `kbox-core/src/main/java/com/kbox/core/shield/` | kboXShield 与多架构 VM |
| `kbox-core/src/test/` | JUnit 单元测试与端到端保护测试 |
| `kbox-cli/` | CLI 入口、配置覆盖与 JSON |
| `kbox-gui/` | Web UI 资源与 Swing GUI |
| `docs/` | 架构、配置、兼容性、评估与资产 |
| `tools/` | ALLMAX、兼容矩阵、差分与 VMP 评估脚本 |

### 8.4 测试方法

```powershell
# 异构 VMP 单元测试
mvn -pl kbox-core test -Dtest=HeteroVmpRuntimeTest

# 七引擎与跨 VM 链路
mvn -pl kbox-core test -Dtest=HeteroVmpIntegrationTest

# 保护 JAR E2E + 无旧解释器断言
mvn -pl kbox-core test -Dtest=HeteroVmpPipelineIntegrationTest

# 全模块验证
mvn -B clean verify
```

### 8.5 调试方式

- 设置 `-Dkbox.debug.v3=true` 查看 V3 翻译/翻译器异常；
- 检查 `work/vmp-coverage.txt`、`vmp-hetero-report.txt`、`protection-report.txt`；
- 使用 `git diff --check` 检查空白错误；
- 验证源码不包含旧解释器引用：
  ```powershell
  rg -n "VmpInterpreter|VmpOpV3|CompiledV3|V3Alloc" `
    kbox-core/src/main/java/com/kbox/runtime/VmEngineA.java `
    kbox-core/src/main/java/com/kbox/runtime/VmEngineG.java
  ```
  预期在七套独立引擎中无匹配。

---

## 9. 贡献指南（Contributing）

### 9.1 如何提交贡献

1. 先开 Issue 描述问题/需求、目标 JDK、OS 与最小复现；
2. Fork 仓库并从 `main` 创建功能分支；
3. 保持变更聚焦，不覆盖仓库已有未提交改动；
4. 添加测试并更新相关文档/报告；
5. 提交 PR 前运行 `mvn -B clean verify` 与 `git diff --check`。

### 9.2 Issue 规范

请附：

- 环境：JDK、Maven、OS、CPU、KBox 版本；
- 输入：最小 JAR/类/配置（避免上传客户密钥）；
- 复现命令与完整异常链；
- 期望行为、实际行为；
- 涉及模块：`kbox-core` / `kbox-cli` / `kbox-gui` / `kbox-shield` / `kbox-maven-plugin`。

### 9.3 Pull Request 规范

- 一个 PR 解决一个主题；
- 公共 API/配置/报告格式变化必须同步文档；
- 安全相关修复需要添加失败用例与回归用例；
- 不引入新的未声明二进制依赖；
- 不删除许可证、水印、署名或安全声明。

### 9.4 代码风格

- Java 8 源码目标，避免 Java 9+ API（GUI 模块除外）；
- 4 空格缩进，异常消息包含可定位组件与上下文；
- 保持失败闭锁：不能解析/验证/解密时不得静默回退；
- 运行时 class 进入产物前必须确认其嵌套类与依赖完整；
- 避免在持有多把状态锁时跨对象调用。

---

## 10. 项目质量与安全（Quality & Security）

### 10.1 测试覆盖情况

当前验证重点：

- `HeteroVmpRuntimeTest`：KH1 状态迁移、篡改拒绝、动态调度；
- `HeteroVmpIntegrationTest`：
  - 七个独立引擎逐一执行；
  - 独立 wire opcode / container magic / AAD 域差异；
  - A→B→C→D→E→F→G 真实跨 VM 调用；
  - 跨层 epoch/token/digest 耦合；
  - 篡改 VM-A 镜像 AEAD 拒绝；
- `HeteroVmpPipelineIntegrationTest`：
  - 打包 JAR 多次输出一致；
  - `chainA..chainG` 跨 VM 链路；
  - JAR 含 `VmEngineA..G`、`VmLinkRegistry`、`VmLinkBridge`；
  - JAR 不含 `VmpInterpreter` / `VmpInterpreterV2` / `VmpInterpreterV3`；
  - BrainfuckShield + 异构 VMP 明确抛出 `KBoxException`。

> 测试覆盖率不是“安全性证明”；发布前仍应对真实目标 JAR、JDK 和操作系统做回归。

### 10.2 安全策略

- 遵循 [SECURITY.md](SECURITY.md)；
- 不要在公开 Issue 中披露可利用细节、客户程序或密钥；
- 高价值授权/密钥/风控判定应放在服务端或可信硬件边界；
- 客户端保护只能增加成本，无法在攻击者完全控制设备时保证秘密永久保密。

### 10.3 已知问题与边界

- V3 只支持其翻译器支持的 JVM 指令子集，不支持的方法会保留原实现并记录 coverage；
- 动态重构是表示/状态/调度等价迁移，不是任意 JVM 语义重写；
- kboXShield C–G 当前不是七套独立原生 PE handler 机器码；
- 混用 BrainfuckShield 与 Java 异构 VMP 会明确失败，而非静默选择其中一种；
- 原生链依赖本地 C 编译器/工具链，缺失时会按配置回退或报告；
- GUI 需要 JDK 17+，CLI/core 保持 JDK 8 字节码兼容。

### 10.4 漏洞报告方式

使用 GitHub Security Advisory（仓库 “Report a vulnerability”）或按 [SECURITY.md](SECURITY.md) 私下联系维护者，不要在公开 Issue 发布 PoC 或客户数据。

---

## 11. 法律与声明（Legal）

### License

本项目采用 **KBox-OSS-1.0** 自定义源码可用许可。完整条款以 [LICENSE](LICENSE) 英文正文为准；中文摘要仅用于说明：

- 个人、教育、研究和其他非商业用途可依许可使用；
- 商业用途需预先取得商业授权；
- 再分发/展示/网站需保留项目与共同开发者署名；
- 必须保留代码中的 `kboxcbh1337` 与 `kboxStudio` 水印；
- 该许可不是 OSI 批准的开源许可证。

### Copyright

Copyright © 2026 **kboxcbh1337** and **kboxStudio**. All rights reserved under the applicable license terms.

### Third-party Licenses

仓库及其构建依赖可能包含 ASM、Kotlin 元数据/标准库、Maven 插件依赖等第三方组件。发布和再分发时应保留对应组件的许可证与声明；以各依赖的 `pom.xml`/发布包内声明为准。

### Disclaimer

本软件按“现状”提供，不提供任何明示或默示担保。KBox 不保证产物“不可破解”、不保证任意输入兼容、不对因使用保护产物造成的直接或间接损失承担责任。使用本项目进行软件保护时，应遵守目标软件、平台和适用法律的全部授权要求；不得用于恶意软件免杀、未授权加壳或规避安全产品。

---

## 12. 社区与联系方式（Community）

- **GitHub Repository**：<https://github.com/kboxcbh1337/kboxObfuscator>
- **GitHub Issues**：<https://github.com/kboxcbh1337/kboxObfuscator/issues>
- **GitHub Discussions**：<https://github.com/kboxcbh1337/kboxObfuscator/discussions>
- **Release**：<https://github.com/kboxcbh1337/kboxObfuscator/releases/tag/NextGen20261227>
- **官方网站**：<https://kboxcbh1337.github.io/kboxobfuscator-website/>
- **Discord / Telegram**：尚未建立官方频道；如后续创建，将在仓库首页和 Release 中同步公布。

提交问题前请先查阅 [docs/](docs/) 与 [SECURITY.md](SECURITY.md)。安全漏洞请走私密报告渠道，不要在公开 Issue 中附带客户程序、密钥或可利用细节。

---

<div align="center">
  <sub>KBox Obfuscator NextGen20261227 · Built by kboxcbh1337 and kboxStudio</sub><br>
  <sub>Evidence-first protection: reproducible builds, explicit limits, fail-closed runtime.</sub>
</div>
