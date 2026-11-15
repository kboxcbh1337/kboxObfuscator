# ISR-X P6 — JSIL 对象互操作

> 阶段：P6（JSIL Object Interoperability）
> 状态：**UNIT_TESTED**（209 条断言 PASS / 0 FAIL；P1 124、P2 237、P3 67、P4 75、P5 107 回归全部 PASS；全量构建通过。尚未接入混淆管线，因此不宣称 INTEGRATION_TESTED / VERIFIED）
> 依赖方向：`com.kbox.isr.jsil` → `com.kbox.isr.graph`（仅复用 `ExecutionState.Value`）+ `com.kbox.isr.analysis.type`（`IsrType`）→ 单向
> 本阶段不创建 P7+ 任何模块，不修改 `build.ps1`，不触碰 `ProtectionPipeline` / `ProtectorCli` / `ProtectionConfig`。

---

## 1. 范围与产出

P6 的职责是为跨 ISR 边界的对象提供**显式身份、确定性生命周期与真实宿主语义**：对象身份句柄、强/弱引用注册表、真实 JDK 数组读写/复制桥、监视器所有权与重入桥，以及统一的“故障即值”结果模型。

新增 6 个源文件（源码位于 `kbox-core/src/main/java/com/kbox/isr/jsil/`）：

| 文件 | 职责 |
|---|---|
| `ObjectIdentity.java` | 不可变对象身份（registryId + handle + 静态类型 + 分配 BCI），身份等价与确定性排序 |
| `ReferenceRegistry.java` | 强/弱引用句柄表：规范化身份、解析、释放、弱引用回收、全量失效 |
| `InteropResult.java` | 操作结果与故障分类（JVM 异常名映射，故障不抛异常） |
| `ArrayBridge.java` | 真实数组分配、长度、元素读写、批量复制；原始类型拓宽/窄化；引用元素身份规范化 |
| `SyncBridge.java` | 监视器所有权、重入、非法退出；非阻塞竞争返回 `WOULD_BLOCK` |
| `IsrJsailSelfTest.java` | P6 自测（17 组、209 项断言；真实 JDK 对象/数组/线程） |

本阶段**不**宣称的能力（明确边界）：

- 不实现字段读写、对象创建、方法调用；这些仍由 P5 返回 `UNSUPPORTED`，等待 P8 JVM Bridge。
- 不修改 `GraphEvaluator`，不把数组/监视器桥接进 P5 执行循环；桥以独立 API 形式供 P8/P9/P10 使用。
- 不模拟 GC：弱引用使用真实 `java.lang.ref.WeakReference`，`dropWeak` 是显式的宿主放弃引用操作，`reapCollected` 回收已失效弱句柄。
- 不提供阻塞等待/唤醒：竞争返回 `WOULD_BLOCK`，由上层决定等待、重试或回退。
- 不接入混淆管线，不产生 `META-INF/kbox/isr/**` 产物。

---

## 2. 对象身份（`ObjectIdentity`）

```
ObjectIdentity {
    long registryId;      // 所属注册表序列号
    long handle;          // 注册表内单调句柄（从 1 开始）
    IsrType type;         // 注册时记录的静态类型
    int allocationBci;    // 分配点 BCI，未知为 -1
}
```

- **身份只由 `(registryId, handle)` 决定**：`equals/hashCode/sameIdentity` 均不比较类型或内容；两个内容相同的对象仍是不同身份。
- `compareTo` 先按注册表、再按句柄排序，保证同一注册表内输出确定。
- `isArray()` 由 `IsrType.isArray()` 推导；`toString` 形如 `obj#3@r1:[I`。
- 规范身份可直接作为 `ExecutionState.Value.ofRef` 的 token，使 P5 的 `if_acmpeq`（`Value.sameReference`）在跨边界对象上保持 JVM 语义。

---

## 3. 引用注册表（`ReferenceRegistry`）

### 3.1 注册与解析

| 操作 | 语义 |
|---|---|
| `register(type, host)` | 强引用注册；同一宿主对象已存在强句柄时返回**原句柄**（按 `IdentityHashMap` 宿主身份规范化） |
| `register(type, host, STRONG/WEAK, bci)` | 指定强度与分配 BCI；`null` 宿主被拒绝 |
| `intern(type, host)` | 已有强句柄则复用，否则强注册 |
| `identityOf(host)` | 仅强句柄可反查；弱句柄不进入强映射，避免意外延长生命周期 |
| `resolve(identity)` | 返回宿主；已释放/已回收/外来/未知句柄返回 `null` |
| `isAlive(identity)` / `getState(identity)` | `ALIVE / RELEASED / COLLECTED / UNKNOWN` |
| `contains(identity)` | 句柄是否仍被登记 |

### 3.2 生命周期

- `release(identity)`：移除记录、清空强/弱引用、状态置 `RELEASED`；重复释放返回 `false`。
- `dropWeak(identity)`：仅弱句柄可用，显式清除注册表持有的 `WeakReference` 并标记 `COLLECTED`；强句柄返回 `false`。这是“宿主主动放弃弱引用”的真实操作，不是 GC 模拟。
- `reapCollected()`：扫描弱句柄，`WeakReference.get() == null`（JVM GC 或 `dropWeak`）时标记 `COLLECTED`、移除记录并按句柄顺序返回；强句柄永远保留。
- `invalidateAll()`：释放全部句柄并清空强映射，返回移除数量。

所有公开方法均 `synchronized`，可被解释器与宿主回调共享。

---

## 4. 结果模型（`InteropResult`）

故障是**返回值**，不是异常；桥不抛 `NullPointerException` 等 JVM 异常。调用方（P8/P9/P10）决定故障转为抛出值、回退还是中止。

| FaultKind | JVM 异常名 | 触发场景 |
|---|---|---|
| `NULL_REFERENCE` | `java/lang/NullPointerException` | 空数组/空监视器 |
| `INDEX_OUT_OF_BOUNDS` | `java/lang/ArrayIndexOutOfBoundsException`（元素访问）/ `java/lang/IndexOutOfBoundsException`（复制） | 下标或复制范围越界 |
| `ARRAY_STORE` | `java/lang/ArrayStoreException` | 引用元素类型不兼容；原始数组种类不兼容 |
| `NEGATIVE_SIZE` | `java/lang/NegativeArraySizeException` | 负长度分配 |
| `INVALID_HANDLE` | `java/lang/IllegalStateException` | 已释放/已回收/外来句柄 |
| `ILLEGAL_MONITOR_STATE` | `java/lang/IllegalMonitorStateException` | 非持有者退出、未持有退出 |
| `TYPE_MISMATCH` | `java/lang/IllegalArgumentException` | 组件类型/值种类/宿主类型不符 |
| `UNSUPPORTED_TYPE` | `null`（无 JVM 等价物） | 无法解析的数组组件类型 |
| `WOULD_BLOCK` | `null`（JVM 会阻塞，无异常） | 监视器被其他 owner 持有 |

`InteropResult` 同时承载 `Value`（load/length）或 `ObjectIdentity`（allocate）；`isFault(kind)` 提供精确判定。

---

## 5. 数组桥（`ArrayBridge`）

### 5.1 API

```
ArrayBridge(ReferenceRegistry)
ArrayBridge(ReferenceRegistry, ComponentResolver)

allocate(IsrType arrayType, int length[, int allocationBci]) -> identity
length(Object host) / lengthOf(ObjectIdentity)
load(Object host, int index, IsrType component)
loadByHandle(ObjectIdentity, int index, IsrType component)
store(Object host, int index, IsrType component, Value)
storeByHandle(ObjectIdentity, int index, IsrType component, Value)
copy(Object src, int srcPos, Object dst, int dstPos, int length)
copyByHandle(ObjectIdentity src, int srcPos, ObjectIdentity dst, int dstPos, int length)
```

- 句柄版方法使用 `ByHandle`/`Of` 后缀，避免 `null` 实参在 `Object` 与 `ObjectIdentity` 重载间产生歧义（自测覆盖 `load(null, ...)`）。
- `ComponentResolver.resolve(descriptor)` 只用于分配非常规对象/多维数组；`java/lang/Object` 组件无需 resolver。

### 5.2 真实语义

| 操作 | 实现语义 |
|---|---|
| 分配 | `java.lang.reflect.Array.newInstance`；负长度 → `NEGATIVE_SIZE`；无法解析组件 → `UNSUPPORTED_TYPE`；成功后强注册身份 |
| 长度 | `Array.getLength`；空 → NPE；非数组 → `TYPE_MISMATCH` |
| 原始读取 | `boolean/byte/short/char` 拓宽为 `int`（byte/short 符号扩展、char 零扩展），`long/float/double` 保持原类型；组件类必须与数组实际组件一致 |
| 原始写入 | `byte/char/short` 按 JVM 窄化截断；`boolean` 非零为 `true`；值种类不符 → `TYPE_MISMATCH` |
| 引用读取 | `Array.get`；`null` → `Value.nullValue()`；非空元素经 `registry.intern` 规范化身份，返回 `Value.ofRef(identity, runtimeDescriptor)` |
| 引用写入 | `null` 允许；`ObjectIdentity` token 经注册表解析，已释放 → `INVALID_HANDLE`；原始宿主 token 也接受；`componentClass.isInstance(element)` 判定，失败 → `ARRAY_STORE` |
| 批量复制 | `System.arraycopy`；原始种类不一致或原始/引用混用 → `ARRAY_STORE`；范围越界 → `INDEX_OUT_OF_BOUNDS`；重叠复制遵循 JDK 语义 |

引用数组写入使用宿主组件的 `Class.isInstance`，因此子类赋值（如 `String` 写入 `Object[]`、`Integer` 写入 `Object[]`）无需额外类层次 oracle；写入 `String[]` 的 `Integer` 正确抛 `ArrayStoreException`。

---

## 6. 同步桥（`SyncBridge`）

```
SyncBridge(ReferenceRegistry)
currentThreadToken()                        // Thread.getId()
enter(monitor[, owner]) / exit(monitor[, owner])
isHeld / getHoldCount / getOwner
getMonitorCount / getOwnedMonitorCount(owner)
releaseAll(owner)
```

- **所有权**：每个监视器记录 `owner` 与重入计数；同一 owner 再次 `enter` 递增计数，`exit` 递减，归零后释放。
- **非法退出**：未持有或 owner 不符 → `ILLEGAL_MONITOR_STATE`（`java/lang/IllegalMonitorStateException`）。
- **竞争**：其他 owner 持有时返回 `WOULD_BLOCK`，**不阻塞**、不抢占、不改变持有状态；异常类型为 `null`，消息包含当前 owner 与递归深度。
- **句柄校验**：已释放/已回收身份 → `INVALID_HANDLE`。
- **线程安全**：所有实例方法 `synchronized`；默认 owner 为当前线程 id，也可传合成 token 做确定性验证。
- `releaseAll(owner)` 清理某 owner 的全部监视器（用于线程终止），返回释放的**不同监视器数**（非递归深度）。

---

## 7. 测试证据（真实运行）

入口：`com.kbox.isr.jsil.IsrJsailSelfTest`（`main` + `[PASS]/[FAIL]`，失败 `System.exit(1)`）。夹具全部为真实 JDK 对象/数组，原始类型读写与 `System.arraycopy` 直接对比，故障类型与真实 JVM 异常名对照。

```
ISR-X P6 SelfTest: PASS=209 FAIL=0     (exit 0)
ISR-X P5 SelfTest: PASS=107 FAIL=0     (exit 0, 回归)
ISR-X P4 SelfTest: PASS=75  FAIL=0     (exit 0, 回归)
ISR-X P3 SelfTest: PASS=67  FAIL=0     (exit 0, 回归)
ISR-X P2 SelfTest: PASS=237 FAIL=0     (exit 0, 回归)
ISR-X P1 SelfTest: PASS=124 FAIL=0     (exit 0, 回归)
```

| # | 用例 | 关键断言（实际观测值） |
|---|---|---|
| 1 | `jsil-identity` | 同宿主强注册返回同句柄；handle 从 1 单调；身份等价/哈希/排序一致；类型与分配 BCI 保留；数组身份 `[I` |
| 2 | `jsil-identity-determinism` | 两个注册表序列号不同；同一宿主跨注册表身份不相等；各自 handle 从 1 开始；跨注册表排序稳定 |
| 3 | `jsil-registry-lifetime` | 注册→解析→`identityOf`；释放后 `UNKNOWN`、解析为 null、重复释放拒绝；`invalidateAll` 计数 |
| 4 | `jsil-registry-weak` | 弱句柄不进入强映射、`reap` 不误收；`dropWeak` → `COLLECTED`、`reap` 返回该句柄；强句柄不受影响且不可弱丢弃 |
| 5 | `jsil-registry-intern` | `intern` 复用规范句柄、不重复登记；不同宿主不同句柄；`invalidateAll` 全部失效 |
| 6 | `array-allocate` | `[I` 分配长度/BCI/宿主类型正确；负长度 → `NEGATIVE_SIZE`；非数组 → `TYPE_MISMATCH`；无 resolver 的对象数组 → `UNSUPPORTED_TYPE`；resolver 下成功分配 `String[]` |
| 7 | `array-load-primitive` | int/byte/char/short/boolean/long/float/double 读取与宿主逐值一致（含 byte/short 符号扩展、char 零扩展、boolean 1/0） |
| 8 | `array-store-primitive` | int 写入；byte 300→44；char 65→`A`；short 70000 截断；boolean 非零→true/0→false；long/float/double 写回；错误值种类 → `TYPE_MISMATCH` |
| 9 | `array-faults` | 空数组 → NPE；非数组 → `TYPE_MISMATCH`；-1 与 length → `ArrayIndexOutOfBoundsException`；组件类型不符；null Value；`length` 非数组 |
| 10 | `array-reference` | 引用读取 token 解析回宿主元素；同元素重复读取身份相同且不重复登记；引用写入/写入 null/读取 null；`Integer` 写入 `String[]` → `ARRAY_STORE` 且数组不变；`Object[]` 接受任意引用；已释放 token → `INVALID_HANDLE` |
| 11 | `array-copy` | int 复制与 `System.arraycopy` 一致；重叠复制结果 `{1,1,2,3,4}`；空源 → NPE；原始种类不符 → `ARRAY_STORE`；越界 → `IndexOutOfBoundsException`；`String[]`→`Object[]` 成功；混合 `Object[]`→`String[]` → `ARRAY_STORE`；按身份复制写回目标数组 |
| 12 | `sync-basic` | 初始未持有；首次进入计数 1/owner 记录；重入计数 2；逐次退出归零；未持有退出 → `IllegalMonitorStateException`；空监视器 → NPE |
| 13 | `sync-contention` | owner 2 竞争返回 `WOULD_BLOCK`（无异常名、消息含 owner 1、不抢占不递归）；释放后 owner 2 获取；`getOwnedMonitorCount`/`releaseAll` 计数正确；`releaseAll` 后退出 → 非法监视器状态 |
| 14 | `sync-handle` | 已释放句柄 enter/exit → `INVALID_HANDLE`（`IllegalStateException`）；已回收弱句柄同样拒绝 |
| 15 | `sync-thread` | `currentThreadToken()>0`；默认 enter 记录当前线程；重入计数 2；默认 exit 两次释放 |
| 16 | `value-identity` | 同一规范身份的两个 `Value.sameReference` 为真；token/类型元数据保留；不同身份不别名；null 与引用的别名语义正确 |
| 17 | `result-model` | 空 OK/值 OK/身份 OK；故障 kind、JVM 异常名、消息保留；`toString` 含故障分类 |

---

## 8. 构建验证

```
kbox-core (--release 8, 266 个源文件)   OK (累计 695 个 class)
kbox-agent / kbox-gui / kbox-cli        OK (累计 728 个 class)
dist/kboxObfuscatorb3.jar               4,956,303 bytes
jar 内 com/kbox/isr/**                  239 个 class
  其中 com/kbox/isr/jsil/**             33 个 class
```

`build.ps1` 未被修改。构建噪声与 P1–P5 相同：既有类使用 ASM 已废弃 API，javac 在 stderr 输出“已过时的 API”注释，`$ErrorActionPreference='Stop'` 会把它当作终止错误，因此在**调用侧**包装（吞掉 javac stderr、保留退出码）完成验证。该问题与 P6 无关。

---

## 9. 已知限制（如实）

| 限制 | 影响 | 后续 |
|---|---|---|
| 仅覆盖数组与监视器 | 字段/对象创建/方法调用仍不在 P6 | P8 JVM Bridge |
| 对象数组分配需 resolver | 无名组件类型无法分配，返回 `UNSUPPORTED_TYPE` | P8/P9 提供类解析 |
| 弱引用回收依赖 GC 或显式 `dropWeak` | 不强行触发 GC，测试通过显式放弃验证回收路径 | 真实运行期由 JVM 回收 + `reapCollected` |
| 引用读取会强注册元素 | 元素在注册期间被注册表保持存活 | 使用 `release`/`invalidateAll` 管理生命周期 |
| 复制中途 `ArrayStoreException` 不回滚 | 与 `System.arraycopy` 的真实部分复制行为一致 | 不做补偿 |
| 监视器不阻塞 | 竞争返回 `WOULD_BLOCK`；无 wait/notify、无死锁检测 | P10 Runtime Coordinator |
| 释放对象身份不会自动清理其监视器 | 需先 `releaseAll`/`exit` | P10 生命周期协调 |
| 注册表序列号为进程级 | 跨进程/跨构建不保证字面一致 | 仅要求注册表内部确定性 |
| 未接入管线 | 无管线阶段、无产物、无 CLI | P13 |

---

## 10. 状态标记

| 组件 | 状态 | 证据 |
|---|---|---|
| `com.kbox.isr.jsil`（P6） | **UNIT_TESTED** | 209 断言 PASS；P1–P5 回归 PASS；全量构建通过；未接入管线 |
| P7 Native Core | PLANNED | 尚未创建 `com.kbox.isr.nativecore` |

---

## PHASE REPORT — P6

| 项 | 内容 |
|---|---|
| Phase ID | P6 — JSIL Object Interoperability |
| Implemented | 不可变对象身份（规范句柄 + 类型 + 分配 BCI）、强/弱引用注册表（规范化/解析/释放/回收/失效）、真实 JDK 数组桥（分配/长度/读写/批量复制、原始拓宽与窄化、引用身份规范化）、监视器桥（所有权/重入/非法退出/非阻塞竞争）、故障即值结果模型 |
| Modified | 无既有源文件；`PROJECT-AUDIT.md` 仅更新 §10.2 与 §12 状态标记 |
| New Files | `isr/jsil/{ObjectIdentity,ReferenceRegistry,InteropResult,ArrayBridge,SyncBridge}.java`、`isr/jsil/IsrJsailSelfTest.java`；`isr-x/docs/JSIL.md` |
| Build | `build.ps1` 全量通过：kbox-core 266 源文件 → 累计 728 class；fat jar 4,956,303 bytes；既有工程文件未改动 |
| Unit Test | `IsrJsailSelfTest`：PASS=209 FAIL=0（exit 0）；P1 124 / P2 237 / P3 67 / P4 75 / P5 107 回归 PASS |
| Integration Test | 未实施（P6 不接入管线，按阶段规范不创建集成点） |
| Semantic Validation | 原始类型读写与 JDK 逐值一致；数组故障与真实 JVM 异常名一致；引用身份规范化与 `Value.sameReference` 一致；监视器重入/非法退出/竞争矩阵均有真实断言 |
| Compatibility | `--release 8` 编译通过；未引入新依赖；未修改既有工程文件；ASM 9.10.1 |
| Known Limitations | 见 §9（仅数组/监视器、对象数组需 resolver、弱回收不强制 GC、不阻塞、未接入管线） |
| Remaining Work | P7 Native Core；后续阶段按计划推进 |
| Next Phase Decision | **允许进入 P7（Native Core）**，待用户确认后开始；P6 未产生任何管线副作用 |

---

## 11. 兼容性与后续约束（留给 P7+）

1. 数组/监视器故障必须保持“故障即值”，不得在桥内部抛出 JVM 异常；P8 JVM Bridge 以 `FaultKind` 作为回退决策输入。
2. 所有跨边界引用应使用注册表规范身份作为 `Value` token，禁止同时混用宿主对象 token 与身份 token 做身份比较。
3. P8 接入数组/字段/调用时，必须继续使用 `ArrayBridge` 的边界校验，不得绕过组件类型/句柄存活检查。
4. 若 P9/P10 引入阻塞式监视器，必须新增独立开关与超时语义，不得改变当前 `WOULD_BLOCK` 的非阻塞契约。
5. 任何新增 `FaultKind` 必须同步更新本文档 §4 与 P8/P9 的能力矩阵。
