# Java 七独立异构虚拟机（VM-A～VM-G）

> 适用版本：`NextGen20261227`｜模块：`kbox-core` / `com.kbox.core.vmp` / `com.kbox.runtime`｜更新：2026-12-27

## 1. 结论先行

`vmpHetero = true` 的 Java 保护路径不再把 A–G 当作共享 V1/V2/V3 的“外层表示标签”。当前实现为 **七套互不继承、互不委托、各自拥有完整 handler 机器码的独立 VM**：

| VM | 执行模型 | 运行时类 | 完整 handler | 独立 wire 格式 | 状态布局 |
|---|---|---|---|---|---|
| VM-A | Stack-based | `VmEngineA` | ✅ | ✅ | `ARegs` |
| VM-B | Register-based | `VmEngineB` | ✅ | ✅ | `BRegs` |
| VM-C | Dataflow-based | `VmEngineC` | ✅ | ✅ | `CRegs` |
| VM-D | Control-flow-based | `VmEngineD` | ✅ | ✅ | `DRegs` |
| VM-E | Token-based | `VmEngineE` | ✅ | ✅ | `ERegs` |
| VM-F | Hybrid | `VmEngineF` | ✅ | ✅ | `FRegs` |
| VM-G | Meta-interpreter | `VmEngineG` | ✅ | ✅ | `GRegs` |

七套引擎均不引用：

- `VmpInterpreter`
- `VmpInterpreterV2`
- `VmpInterpreterV3`
- `VmpOpV3`
- `CompiledV3` / `V3Alloc`

每个引擎仍执行同一套 JVM 语义 handler（由 V3 翻译结果规范化而来），但物理实现、分派结构、wire opcode、操作数编码、容器 magic/version、AAD 域、密钥/密钥包裹、寄存器布局和 MAC 计算都是独立代码与独立镜像。

## 2. 构建与运行流程

```text
VmpTranslatorV3.translate(...)
        ↓
VmpV3Container.encode(result)                 KBX3 规范化容器
        ↓
HeteroVmImageEncoder.encode(...)
        ├─ 对 7 个 arch 克隆容器并改 magic/version
        ├─ 逐条 record 做独立 wire opcode 映射
        ├─ 逐字段做独立 operand 编码
        ├─ 重算 wire 区域 CRC32
        ├─ 生成独立 engineSeed / 32B key / 12B nonce / wrapped key
        ├─ 用 VmEngineX.buildAad(..., engineSeed) 构造 AAD
        └─ ChaCha20-Poly1305 seal
        ↓
KH2 canonical bundle（7 份加密镜像）
        ↓
HeteroVmpRuntime.prepareIndependent(...)
        ↓
外层动态 envelope（magic/mode/epoch/digest + 多层表示变换）
        ↓
VmpMethodInjector.injectHetero(...) 写入 $vmphet_* / $vmphetm_* 字段与 stub
```

运行期：

1. 注入方法 stub 调用对应角色入口（`executeBusiness`/`executeData`/...）；
2. Runtime 校验 state digest；
3. 解外层 envelope，读取当前 `schedule[modeCursor]` 对应架构；
4. 推进 `epoch`、`tokens`、`modeCursor`，按下一模式重编码 envelope；
5. 把 canonical KH2 交给 `executeIndependent`；
6. 选择该架构的加密镜像，由 `VmEngineA..G` 独立完成 AEAD、解析、CRC 与记录验证；
7. 执行完整 `switch(op)` handler；遇到虚拟化方法调用时进入 `VmLinkBridge`。

任何一步失败都抛出异常并拒绝执行，不会回退到旧解释器或明文方法。

## 3. 七种独立执行模型

### VM-A：Stack-based

- 独立 `VmEngineA` 类；
- 使用固定栈帧将 opcode 压栈再弹出分派；
- 完整 JVM handler switch 与独立 `ARegs`；
- 典型伪装角色：`business-logic`。

### VM-B：Register-based

- 独立 `VmEngineB` 类；
- 直接对寄存器机逻辑 opcode 分派；
- 独立物理寄存器 pair 重排、pair 内交换与伴生槽；
- 典型伪装角色：`state-manager`。

### VM-C：Dataflow-based

- 独立 `VmEngineC` 类；
- 使用数据流队列保持操作进入/取出的调度外观；
- 独立操作数 scramble 与 `CRegs`；
- 典型伪装角色：`data-processor`。

### VM-D：Control-flow-based

- 独立 `VmEngineD` 类；
- 使用控制流块表进行调度；
- 与 V3 branch target 语义保持一致；
- 典型伪装角色：`scheduler`。

### VM-E：Token-based

- 独立 `VmEngineE` 类；
- 每条操作经过 token 派生/反派生后进入 handler；
- 独立 token 状态向量与 `ERegs`；
- 典型伪装角色：`token-codec`。

### VM-F：Hybrid

- 独立 `VmEngineF` 类；
- 根据 PC/seed 选择栈式或直接分派路径；
- 独立 `hybridFrame` 与 `FRegs`；
- 典型伪装角色：`hybrid-component`。

### VM-G：Meta-interpreter

- 独立 `VmEngineG` 类；
- 外层 Meta 步骤包裹完整内层 handler；
- 独立 `GProgram`/`GHandler`/`GRegs`；
- 典型伪装角色：`runtime-helper`。

> “执行模型差异”是调度与物理布局差异，不是七套不相容的 JVM 语义。所有引擎仍必须产生相同的原方法行为，才能满足语义等价要求。

## 4. 每架构独立差异

### 4.1 容器与程序 magic / version

| VM | Program magic | Container magic | Version | AAD domain |
|---|---|---|---|---|
| A | `0x4B564D41` | `0x4B584D41` | `0x4101` | `0x564D4101` |
| B | `0x4B564D42` | `0x4B584D42` | `0x4201` | `0x564D4201` |
| C | `0x4B564D43` | `0x4B584D43` | `0x4301` | `0x564D4301` |
| D | `0x4B564D44` | `0x4B584D44` | `0x4401` | `0x564D4401` |
| E | `0x4B564D45` | `0x4B584D45` | `0x4501` | `0x564D4501` |
| F | `0x4B564D46` | `0x4B584D46` | `0x4601` | `0x564D4601` |
| G | `0x4B564D47` | `0x4B584D47` | `0x4701` | `0x564D4701` |

程序头 CRC32 对 **wire record 区** 计算；运行期在解码 opcode 前先校验 CRC，再反解记录并验证 `END`、寄存器、CP 与异常表。

### 4.2 Opcode 与操作数编码

每个引擎暴露可逆函数：

```java
public static int wireOpcode(int logicalOpcode, int seed, int recordIndex);
public static int logicalOpcode(int wireOpcode, int seed, int recordIndex);
public static int wireOperand(int logical, int logicalOpcode, int seed,
                              int recordIndex, int field);
public static int logicalOperand(int wire, int logicalOpcode, int seed,
                                 int recordIndex, int field);
```

映射由 `seed`、`recordIndex`、`field`、逻辑 opcode 与 engine `AAD_DOMAIN` 经 SplitMix64 派生。不同架构即使得到相同 seed，也会得到不同 wire 值；同一架构不同 record 的同一逻辑 opcode 也会得到不同 wire 值。

### 4.3 物理寄存器布局

每个 `XRegs` 使用：

- `logicalCount = registerCount`；
- pair 数 `ceil(logicalCount / 2)`；
- 由 seed/domain 决定的 pair shift；
- 由 seed/domain 决定的 pair 反向标志；
- 每个 pair 由 seed/domain 决定的 pair 内槽交换；
- category-2 寄存器的 companion 槽验证。

所有逻辑寄存器访问都经 `slot(reg)` 映射；宿主 JVM 的 `maxLocals + maxStack + SCRATCH_REGISTERS` 逻辑尺寸保持不变，语义不变。

### 4.4 错误前缀与失败闭锁

七套引擎的错误前缀分别为 `VM-A`～`VM-G`，例如：

- `VM-A AEAD authentication failed`
- `VM-B program CRC mismatch`
- `VM-C register out of range`
- `VM-G program frame metadata mismatch`

篡改任意镜像、错误 AAD、错误 wire CRC、错误 magic/version、非法记录或错误寄存器布局都会在 handler 执行前失败。

## 5. KH2 canonical bundle

`HeteroVmImageEncoder.encode(...)` 输出二进制 KH2：

```text
int  KH2_MAGIC = 0x4B483242 ("KH2B")
int  KH2_VERSION = 2
int  archCount = 7
utf  owner
utf  name
utf  desc

repeat 7 times:
  int    archId (1..7)
  int    engineSeed
  int    maxLocals
  int    maxStack
  int    argCount
  int    retSort
  int    registerCount
  int    argSortCount
  int[]  argSorts
  byte[] cipher
  byte[] wrappedKey
  byte[] nonce
  byte[] tag
```

每个 `cipher` 是独立加密的、该架构专属的 KBX3-like 容器：容器头、程序头、wire records、CP section、exception section 均被密钥与 AAD 保护。key 通过 `HardwareKeyRing.aesGcmEncrypt(vmpMaster(), key)` 包裹。

## 6. 跨 VM 链接与跨层状态耦合

### 6.1 注册表

`VmLinkRegistry` 维护：

```text
key = internalOwner#methodName#methodDescriptor
```

- 普通 virtual/interface 调用按真实 receiver 类、父类、接口递归解析；
- static/special 调用按 CP owner 精确解析；
- 注入方法 `<clinit>` 通过六参数 `HeteroVmpRuntime.bindOwner(m, owner, internalName, lookup, name, desc)` 注册。

### 6.2 调用桥

七套引擎在 `INVOKEVIRTUAL` / `INVOKEINTERFACE` / `INVOKESTATIC` / `INVOKESPECIAL` 中先调用：

```java
VmLinkBridge.invoke(
    callerOwner, callerName, callerDesc, callerState,
    invokeKind, cpOwner, targetName, targetDesc, receiver, args);
```

未命中时返回 identity sentinel `VmLinkBridge.NOT_HANDLED`，引擎才走原 JVM 反射 `Method.invoke` 路径。命中时：

1. 执行目标 `HeteroVmpRuntime.executeLinked`；
2. 目标 Runtime 正常推进自身 epoch/token/envelope；
3. 返回后依次更新 caller 与 target 的耦合状态；
4. 分别 `synchronized(caller)` 与 `synchronized(target)`，不持有双锁。

### 6.3 状态耦合语义

每次 linked call 后，两侧都会：

- `epoch += 1`；
- 按角色槽与耦合边更新 token vector；
- 重新计算 `stateDigest`；
- 用当前 schedule 模式重新包 envelope。

因此只还原一个 VM 无法得到完整调用语义：真实业务路径会跨多个独立引擎，且调用双方状态共同变化。

## 7. 动态架构重构

`HeteroVmp.plan(...)` 生成主架构与 schedule：

- `vmpDynamicMutation = false`：schedule 只有主架构；
- `true`：在 enabled 架构池中选 2–3 个额外模式；
- 每次执行后 `modeCursor` 前进，下一次执行使用 schedule 中的下一架构镜像；
- KH2 已携带七份镜像，因此动态切换不使用旧解释器，也不需要运行期重加密程序；
- envelope 每次按新 mode/epoch/token 重编码，旧表示无法直接复用。

该机制保证不同表示之间语义等价：无论本次是 A、B 还是 G，执行的均是同一 V3 规范化程序。

## 8. 伪装角色与动态伪装

七种角色：

`business-logic`、`data-processor`、`state-manager`、`scheduler`、`token-codec`、`hybrid-component`、`runtime-helper`。

`vmpCamouflage` 等级：

- `0`：架构规范角色；
- `1`：规范角色加构建/方法哈希偏移；
- `2`：由构建/方法哈希独立选择，外观角色与真实引擎解耦。

UI 和报告展示 `arch`、`role`、`layers`、`schedule`、`coupling`，但角色名只表示注入入口外观，不等于该 VM 的真实代码语义。

## 9. 完整性验证与失败策略

Java KH2 路径包含：

1. 外层动态 envelope magic/digest 验证；
2. 每架构 AEAD 验证（ChaCha20-Poly1305）；
3. 容器长度、section 长度、flags/reserved 验证；
4. program magic/version 与元数据交叉验证；
5. wire record CRC32；
6. 反解后的 `END`、CP、异常表、寄存器/分支/调用记录规则验证；
7. 运行期 state digest 与 token vector 验证；
8. BrainfuckShield + 异构 VMP：直接抛出 `KBoxException`，不允许静默降级。

`vmpProtectRuntime` 与独立 `integrityCheck` 仍可叠加；前者把选定运行时辅助方法纳入 VMP，后者覆盖更完整的运行时完整性检查。

## 10. 配置、CLI 与 UI

最小 Java 配置：

```properties
enableVmp = true
vmpCoverage = full
vmpHetero = true
vmpArchitectures = a,b,c,d,e,f,g
vmpCamouflage = 2
vmpStateCoupling = 2
vmpDynamicMutation = true
```

CLI 关键参数：

```text
--vmp-hetero
--no-vmp-hetero
--vmp-arch all|auto|a,b,g
--vmp-camouflage 0..2
--vmp-state-coupling 0..2
--vmp-mutation
```

UI 包含：

- 启用异构 VMP 开关；
- A–G 架构选择；
- 伪装等级、状态耦合、动态变化；
- kboXShield 独立产品页的多架构 VM、适配策略、完整性与难度评估；
- `vmpHeteroReport` 实时展示。

## 11. 产物打包约束

当 `cfg.isVmpHetero()` 时，Packager 只收集：

- `HeteroVmpRuntime` 及其嵌套类；
- `VmEngineA..G` 及各自全部嵌套类；
- `VmLinkRegistry`、`VmLinkBridge`；
- `ChaCha20`、`ChaCha20Poly1305` 及其必要嵌套类；
- `HardwareKeyRing`、`JnicIndy`、`KbnlCodec` 等实际运行依赖。

**不会收集** `VmpInterpreter`、`VmpInterpreterV2`、`VmpInterpreterV3`。端到端测试会直接检查保护 JAR 条目，确保独立产物中不存在旧解释器链接。

## 12. 测试证据

已实现并通过的测试：

- `HeteroVmpIntegrationTest`
  - 七架构逐一独立编码与执行；
  - wire opcode / container magic / AAD 域快速差异断言；
  - A→B→C→D→E→F→G 真实跨引擎调用与结果验证；
  - 调用后每个 HeteroMethod 的 epoch 增长与 `materialize`；
  - 篡改首个 VM-A 密文后 AEAD 拒绝；
  - 旧 V1/V2/V3 KH1 兼容路径保留。
- `HeteroVmpPipelineIntegrationTest`
  - 生成保护 JAR，重复调用与原始 JAR 输出一致；
  - JAR 含 `VmEngineA..G`、`VmLinkRegistry`、`VmLinkBridge`；
  - JAR 不含旧 `VmpInterpreter*`；
  - `chainA..chainG` 在打包 JAR 中实际通过链接桥运行；
  - 异构报告含 `engine=KH2/independent handlers=7 integrity=aead+crc`；
  - BrainfuckShield + 异构 VMP 明确抛出 `KBoxException`。
- `HeteroVmpRuntimeTest`：状态迁移、篡改拒绝、确定性调度。

尚未覆盖：真实生产应用的完整指令子集、跨 JDK 24/25 的 GUI、高并发压力、恶意分析者盲测和 C–G 在 kboXShield 的独立原生 PE handler 机器码。

## 13. 边界与限制

- Java 异构 VMP 处理的是 JVM 字节码，不是直接编译 C/C++；
- V3 翻译器不支持的指令不会被假装“无限支持”，会记录为 coverage 失败/保留原实现；
- 动态架构重构仍保持同一 JVM 语义，不改变原程序行为；
- kboXShield 的 C–G 仍处于“不同构建期前端/调度/令牌/Meta 表示”阶段，不能与 Java 七独立引擎的宣传混淆；
- 任何“难度评分”都是启发式指标，不是不可破解证明。
